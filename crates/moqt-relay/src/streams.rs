//! Objects on their way through: datagrams and subgroup streams, from a
//! track's publisher to its subscribers. The hot path of the relay.

use crate::sessions::Open;
use crate::{add, Hub};
use bytes::Bytes;
use moqt::{reset, Location, ObjectDatagram, SubgroupHeader};
use moqt_quic::{Error, Session, SubgroupStream, SubgroupWriter};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::task::spawn_local;

/// How long a track whose publisher ended it waits for the subgroup
/// streams its PUBLISH_DONE counts and that have not come in: those sent
/// before it may still be on their way (9.9). A count that is never met
/// (a stream reset before its header, or 2^62-1 from a publisher that
/// cannot count) ends the track this much later.
const DONE_STREAMS_WAIT: Duration = Duration::from_secs(2);

pub(crate) type ArrivalCounts = Rc<RefCell<HashMap<(u64, u64), watch::Sender<u64>>>>;

/// The subgroup streams that came in on one uplink, counted from before
/// the first can arrive for as long as this lives: its track ends only
/// once those that PUBLISH_DONE counts are in, so a subscriber gets the
/// last objects and the count of what it got.
pub(crate) struct Arrivals {
    counts: ArrivalCounts,
    uplink: (u64, u64),
    count: watch::Receiver<u64>,
}

impl Arrivals {
    pub(crate) fn count(hub: &Hub, uplink: (u64, u64)) -> Arrivals {
        let (counter, count) = watch::channel(0);
        hub.arrivals.borrow_mut().insert(uplink, counter);
        Arrivals {
            counts: hub.arrivals.clone(),
            uplink,
            count,
        }
    }

    /// Waits until `expected` streams have come in, `DONE_STREAMS_WAIT`
    /// at most.
    pub(crate) async fn all_in(&mut self, expected: u64) {
        let arrived = self.count.wait_for(|count| *count >= expected);
        let _ = tokio::time::timeout(DONE_STREAMS_WAIT, arrived).await;
    }
}

impl Drop for Arrivals {
    fn drop(&mut self) {
        self.counts.borrow_mut().remove(&self.uplink);
    }
}

/// How long a subgroup waits for a free stream to a subscriber. A session
/// starts with few, and the other end allows twice as many each round trip
/// while they are in use: a burst is through long before.
const STREAM_WAIT: Duration = Duration::from_secs(2);

/// How many subgroups may wait so for one session, and how many bytes of
/// their objects: one of the largest, or a thousand small ones.
const STREAMS_LATE: u32 = 1024;

const LATE_BYTES: usize = moqt_quic::MAX_OBJECT_BYTES;

/// What waits for free streams to one session.
#[derive(Default)]
pub(crate) struct LateLoad {
    subgroups: u32,
    bytes: usize,
}

/// A subgroup for a subscriber whose session had no free stream when it came.
#[derive(Default)]
struct Late {
    /// What came of it and is not sent yet.
    objects: RefCell<Vec<u8>>,
    end: Cell<Option<LateEnd>>,
    changed: Notify,
}

/// How a late subgroup ended.
#[derive(Clone, Copy)]
enum LateEnd {
    /// Every object of it was kept or sent.
    Whole,
    /// Its publisher reset it, with a code.
    Reset(u64),
    /// Not all of it was kept.
    GivenUp,
}

/// Where the objects of a late subgroup go. Dropped without an end, as when
/// it is given up, its stream is reset.
struct LateStream {
    late: Rc<Late>,
    /// The connection, in `Hub::streams_late`.
    connection: usize,
}

impl Drop for LateStream {
    fn drop(&mut self) {
        let end = self.late.end.get().unwrap_or(LateEnd::GivenUp);
        self.late.end.set(Some(end));
        self.late.changed.notify_one();
    }
}

impl Hub {
    /// Passes one datagram from a publisher to the track's subscribers. An
    /// error means the datagram broke the draft's rules: the publisher's
    /// session must close, and nothing was passed on (7.7).
    pub(crate) fn datagram(&self, session_id: u64, datagram: &[u8]) -> Result<(), moqt::Error> {
        let object = ObjectDatagram::decode(datagram)?;
        add(&self.datagrams_in, 1);
        let mut state = self.state.borrow_mut();
        let found = state
            .uplinks
            .get(&(session_id, object.track_alias))
            .copied();
        let at = Location {
            group: object.group,
            object: object.object,
        };
        // While the track moves, the same object may come both ways. Taken
        // without the ledger's guard: an object changes nobody's load.
        let taken =
            found.and_then(|id| state.tracks.take(id, (session_id, object.track_alias), at));
        let Some((taken, track)) = taken else {
            add(&self.datagrams_dropped, 1);
            return Ok(());
        };
        if !taken {
            add(&self.duplicates_dropped, 1);
            return Ok(());
        }
        if track.largest < Some(at) {
            track.largest = Some(at);
        }
        // Voice passes: one count, and the ledger only when it begins.
        let began = match &mut track.voice {
            Some(voice) => {
                voice.heard = voice.heard.wrapping_add(1);
                false
            }
            None => true,
        };
        // Every subscriber knows the track by our ID, so one rewrite
        // serves them all.
        let out = rewrite(
            &mut self.scratch.borrow_mut(),
            ObjectDatagram {
                track_alias: found.unwrap_or_default(),
                ..object
            },
        )?;
        let now = tokio::time::Instant::now().into_std();
        for subscriber in &track.subscribers {
            if subscriber.live && !subscriber.paused {
                let wait = subscriber.datagram_wait.min(track.datagram_wait);
                let drop_after = now + Duration::from_millis(wait.into());
                let sent = subscriber
                    .session
                    .send_datagram(out.clone(), Some(drop_after));
                match sent {
                    Ok(()) => add(&self.datagrams_out, 1),
                    Err(_) => add(&self.datagrams_dropped, 1),
                }
            }
        }
        if began {
            // A call began: a mobile relay wants its standby at once if
            // it runs over its link.
            let mut over: Vec<u64> = track
                .subscribers
                .iter()
                .map(|subscriber| subscriber.session_id)
                .collect();
            over.push(session_id);
            let id = found.expect("a track was found");
            state.tracks.voice_began(id);
            drop(state);
            for session in over {
                self.call_over(session);
            }
        }
        Ok(())
    }

    /// Sends a subgroup to a subscriber whose session has no free stream
    /// now, once one is free, and counts it in `streams`. None if too many
    /// wait there already.
    fn open_late(
        self: &Rc<Self>,
        session: Session,
        header: SubgroupHeader,
        streams: Rc<Cell<u64>>,
    ) -> Option<LateStream> {
        let connection = session.connection().stable_id();
        {
            let mut loads = self.streams_late.borrow_mut();
            let load = loads.entry(connection).or_default();
            if load.subgroups >= STREAMS_LATE {
                return None;
            }
            load.subgroups += 1;
        }
        streams.set(streams.get() + 1);
        let late = Rc::new(Late::default());
        let stream = LateStream {
            late: late.clone(),
            connection,
        };
        let hub = self.clone();
        spawn_local(async move {
            let nothing_to_send = async {
                while !matches!(late.end.get(), Some(LateEnd::Reset(_) | LateEnd::GivenUp)) {
                    late.changed.notified().await;
                }
            };
            let opening = tokio::time::timeout(STREAM_WAIT, session.open_subgroup(header));
            let opened = tokio::select! {
                opened = opening => opened.ok().and_then(Result::ok),
                () = nothing_to_send => None,
            };
            let sent = match opened {
                Some(writer) => {
                    add(&hub.streams_out, 1);
                    hub.send_late(writer, &late, connection).await
                }
                None => {
                    streams.set(streams.get() - 1);
                    matches!(late.end.get(), Some(LateEnd::Reset(_)))
                }
            };
            if !sent {
                add(&hub.streams_dropped, 1);
                late.end.set(Some(LateEnd::GivenUp));
            }
            let mut loads = hub.streams_late.borrow_mut();
            if let Some(load) = loads.get_mut(&connection) {
                load.bytes -= late.objects.borrow().len();
                load.subgroups -= 1;
                if load.subgroups == 0 {
                    loads.remove(&connection);
                }
            }
        });
        Some(stream)
    }

    /// Keeps an object of a late subgroup until its stream is there. False
    /// if the stream did not come, or too much waits for this session: what
    /// was kept of it goes too.
    fn keep_late(&self, stream: &LateStream, object: &[u8]) -> bool {
        if stream.late.end.get().is_some() {
            return false;
        }
        let mut loads = self.streams_late.borrow_mut();
        let Some(load) = loads.get_mut(&stream.connection) else {
            return false;
        };
        if load.bytes + object.len() > LATE_BYTES {
            load.bytes -= stream.late.objects.take().len();
            return false;
        }
        load.bytes += object.len();
        stream.late.objects.borrow_mut().extend_from_slice(object);
        stream.late.changed.notify_one();
        true
    }

    /// Writes a late subgroup to its stream. False if not all of it was
    /// kept, or the subscriber takes it too slowly or is gone.
    async fn send_late(&self, mut writer: SubgroupWriter, late: &Late, connection: usize) -> bool {
        loop {
            let objects = late.objects.take();
            if !objects.is_empty() {
                if let Some(load) = self.streams_late.borrow_mut().get_mut(&connection) {
                    load.bytes -= objects.len();
                }
                if !matches!(writer.try_write_raw(&objects), Ok(true)) {
                    writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                    return false;
                }
            }
            match late.end.get() {
                None => late.changed.notified().await,
                Some(LateEnd::Whole) => {
                    writer.finish();
                    return true;
                }
                Some(LateEnd::Reset(code)) => {
                    writer.reset(code);
                    return true;
                }
                Some(LateEnd::GivenUp) => {
                    writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                    return false;
                }
            }
        }
    }
}

/// The bytes of a datagram to send, built in `scratch`, the core's buffer.
/// Copied out at their exact size, they take one allocation: bytes taken
/// over from a vector with room to spare would take another for their
/// count of owners.
fn rewrite(scratch: &mut Vec<u8>, object: ObjectDatagram<'_>) -> Result<Bytes, moqt::Error> {
    scratch.clear();
    object.encode(scratch)?;
    Ok(Bytes::copy_from_slice(scratch))
}

/// One subgroup stream from a publisher, passed to the track's subscribers.
pub(crate) async fn subgroup(
    hub: Rc<Hub>,
    session_id: u64,
    mut stream: SubgroupStream,
    _open: Open,
) {
    add(&hub.streams_in, 1);
    let uplink = (session_id, stream.header.track_alias);
    if !hub.knows(uplink) {
        // Boxed: few streams wait, and every stream's task is this one.
        Box::pin(hub.learn(uplink)).await;
    }
    // Counted for the track's end. Nothing below waits before the stream
    // is passed on, so a task waiting for this count sees it passed on.
    if let Some(counter) = hub
        .arrivals
        .borrow()
        .get(&(session_id, stream.header.track_alias))
    {
        counter.send_modify(|count| *count += 1);
    }
    let intake = hub
        .intakes
        .borrow()
        .get(&(session_id, stream.header.track_alias))
        .cloned();
    if let Some(intake) = intake {
        let _ = intake.send(stream).await;
        return;
    }
    let found = {
        let mut state = hub.state.borrow_mut();
        let uplink = (session_id, stream.header.track_alias);
        let id = state.uplinks.get(&uplink).copied();
        let start = Location {
            group: stream.header.group,
            object: 0,
        };
        // While the track moves, the same group may come both ways. Taken
        // without the ledger's guard: a stream changes nobody's load.
        let taken = id.and_then(|id| state.tracks.take(id, uplink, start));
        if let Some((false, _)) = taken {
            add(&hub.duplicates_dropped, 1);
            stream.stop(reset::CANCELLED);
            return;
        }
        id.and_then(|id| state.tracks.get(&id)).map(|track| {
            let targets: Vec<(Session, Rc<Cell<u64>>)> = track
                .subscribers
                .iter()
                .filter(|subscriber| subscriber.live && !subscriber.paused)
                .map(|subscriber| (subscriber.session.clone(), subscriber.streams.clone()))
                .collect();
            (id.unwrap_or_default(), targets)
        })
    };
    let Some((track_id, targets)) = found else {
        stream.stop(reset::CANCELLED);
        return;
    };
    let header = SubgroupHeader {
        track_alias: track_id,
        ..stream.header
    };
    let mut writers: Vec<SubgroupWriter> = Vec::with_capacity(targets.len());
    let mut late: Vec<LateStream> = Vec::new();
    for (session, streams) in targets {
        match session.try_open_subgroup(header) {
            Ok(Some(writer)) => {
                streams.set(streams.get() + 1);
                add(&hub.streams_out, 1);
                writers.push(writer);
            }
            Ok(None) => match hub.open_late(session, header, streams) {
                Some(stream) => late.push(stream),
                None => add(&hub.streams_dropped, 1),
            },
            Err(_) => add(&hub.streams_dropped, 1),
        }
    }
    let group = stream.header.group;
    loop {
        if writers.is_empty() && late.is_empty() {
            // Nobody is left to take this subgroup.
            stream.stop(reset::CANCELLED);
            return;
        }
        match stream.next().await {
            Ok(Some(received)) => {
                {
                    let at = Some(Location {
                        group,
                        object: received.object.object,
                    });
                    if let Some(at) = at {
                        hub.state.borrow_mut().tracks.saw(track_id, at);
                    }
                }
                // The object as sent: nothing in it depends on the session.
                let mut index = 0;
                while index < writers.len() {
                    if let Ok(true) = writers[index].try_write_raw(received.raw) {
                        index += 1;
                    } else {
                        // Too far behind, or gone: this subscriber loses
                        // the stream and the others go on.
                        let writer = writers.swap_remove(index);
                        writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                        add(&hub.streams_dropped, 1);
                    }
                }
                late.retain(|stream| hub.keep_late(stream, received.raw));
            }
            Ok(None) => {
                for writer in writers {
                    writer.finish();
                }
                for stream in late {
                    stream.late.end.set(Some(LateEnd::Whole));
                }
                return;
            }
            Err(error) => {
                let code = match error {
                    Error::Reset(code) => code,
                    _ => u64::from(reset::INTERNAL_ERROR),
                };
                for writer in writers {
                    writer.reset(code);
                }
                for stream in late {
                    stream.late.end.set(Some(LateEnd::Reset(code)));
                }
                return;
            }
        }
    }
}

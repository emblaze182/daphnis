//! Sending a table that changes as a track: a relay's devices to what is
//! above it, and a location server's whole table to another.

use crate::hash::PARTS;
use crate::MAX_PAYLOAD;
use moqt::{ObjectContent, SubgroupHeader, SubgroupId, SubgroupObject};
use moqt_quic::{Error, Publication, RequestEnd, Responder, Session, SubgroupWriter};
use std::time::Duration;
use tokio::sync::mpsc::{self, error::TryRecvError};

/// The Track Alias of a track sent to or by a location server: the only
/// one on its session.
pub(crate) const TRACK_ALIAS: u64 = 1;

/// Changes waiting for one subscriber. One that falls further behind loses
/// its group and starts again from a snapshot.
pub(crate) const BACKLOG: usize = 1 << 16;

/// Objects to send, one behind the other.
#[derive(Default)]
pub(crate) struct Objects {
    pub(crate) bytes: Vec<u8>,
    /// Where each complete one ends.
    ends: Vec<usize>,
}

impl Objects {
    /// The length of the object being written; 0 while none is begun.
    pub(crate) fn open(&self) -> usize {
        self.bytes.len() - self.ends.last().copied().unwrap_or(0)
    }

    /// Completes the object being written, if one is begun.
    pub(crate) fn close(&mut self) {
        if self.open() > 0 {
            self.ends.push(self.bytes.len());
        }
    }

    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    /// The complete ones.
    pub(crate) fn each(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends.iter().map(move |&end| {
            let object = &self.bytes[start..end];
            start = end;
            object
        })
    }

    /// Completes the one being written, then sends all in order, as the
    /// group's objects from `next` on.
    async fn write(&mut self, writer: &mut SubgroupWriter, next: &mut u64) -> Result<(), Error> {
        self.close();
        for payload in self.each() {
            let object = SubgroupObject {
                object: *next,
                properties: None,
                content: ObjectContent::Payload(payload),
            };
            writer.write(&object).await?;
            *next += 1;
        }
        Ok(())
    }
}

/// How the receiver of a track ends it.
pub(crate) enum Ending<'a> {
    Publish(&'a mut Publication),
    Subscribe(&'a mut Responder),
}

impl Ending<'_> {
    async fn ended(&mut self) -> RequestEnd {
        match self {
            Ending::Publish(publication) => publication.ended().await,
            Ending::Subscribe(responder) => responder.ended().await,
        }
    }
}

/// A track to be sent on a session.
pub(crate) struct Track<'a> {
    pub(crate) session: &'a Session,
    pub(crate) alias: u64,
    pub(crate) ending: Ending<'a>,
    /// The number of its first group.
    pub(crate) group: u64,
    /// How long changes behind the snapshot wait for others, where they fill
    /// no payload.
    pub(crate) gather: Duration,
}

/// Sends a table as a track of groups, each a snapshot and the changes,
/// until the receiver ends it. `listen` gives the changes from now on;
/// `portion` writes one portion of the table from a part on and gives the
/// part to go on from, and after the last one says that the snapshot is
/// complete; `put` writes one change.
///
/// Everything else on the thread has its turn after each portion and each
/// full payload; with nothing else to do the next follows at once.
pub(crate) async fn send<Line>(
    track: Track<'_>,
    listen: impl Fn() -> mpsc::Receiver<Line>,
    mut portion: impl FnMut(usize, &mut Objects) -> usize,
    mut put: impl FnMut(Line, &mut Objects),
) {
    let Track {
        session,
        alias,
        mut ending,
        mut group,
        gather,
    } = track;
    let mut out = Objects {
        bytes: Vec::with_capacity(MAX_PAYLOAD + 256),
        ends: Vec::new(),
    };
    loop {
        // The changes are kept from before the snapshot is read and go out
        // in order, those so far before each portion. One may be older than
        // what a portion said, never newer than what is still to come. So
        // whatever the table did meanwhile, in a part already read or not,
        // the receiver ends where the table is.
        let mut changes = listen();
        let header = SubgroupHeader {
            track_alias: alias,
            group,
            subgroup: SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: false,
            first_object: true,
        };
        let mut writer = tokio::select! {
            opened = session.open_subgroup(header) => match opened {
                Ok(writer) => writer,
                Err(_) => return,
            },
            _ = ending.ended() => return,
        };
        let (mut object, mut part) = (0, 0);
        loop {
            out.clear();
            if part == PARTS {
                let first = tokio::select! {
                    change = changes.recv() => change,
                    _ = ending.ended() => return,
                };
                // Dropped for being too far behind: a new group follows.
                let Some(first) = first else { break };
                put(first, &mut out);
            }
            let mut take_waiting = |out: &mut Objects| {
                let mut last = Ok(());
                while out.bytes.len() < MAX_PAYLOAD && last.is_ok() {
                    last = changes.try_recv().map(|change| put(change, out));
                }
                last
            };
            let last = take_waiting(&mut out);
            if part == PARTS && !gather.is_zero() && out.bytes.len() < MAX_PAYLOAD {
                tokio::time::sleep(gather).await;
                let _ = take_waiting(&mut out);
            }
            if part < PARTS {
                if last == Err(TryRecvError::Disconnected) {
                    break;
                }
                out.close();
                part = portion(part, &mut out);
            }
            if out.write(&mut writer, &mut object).await.is_err() {
                return;
            }
            if part < PARTS || out.bytes.len() >= MAX_PAYLOAD {
                tokio::task::yield_now().await;
            }
        }
        writer.finish();
        group += 1;
    }
}

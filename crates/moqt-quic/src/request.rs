//! Requests: one bidirectional stream each (6.4.2), as requester and as
//! responder.

use crate::fetch::{self, Data, Expected, Fetch, FetchWriter};
use crate::{code, Error, Shared, READ_CHUNK, STREAM_TIMEOUT};
use moqt::session::{Admission, Close, MessageBuffer, RequestKind, Role, NOT_ON_THIS_REQUEST};
use moqt::{
    request_error, reset, session_error, Filter, KeyValue, Location, Message, Namespace,
    Parameters, RequestError,
};
use quinn::{RecvStream, SendStream};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::oneshot;

/// A REQUEST_ERROR with no retry and no details.
pub fn refusal(error_code: u64, reason: &str) -> RequestError {
    RequestError {
        code: error_code,
        retry_interval: 0,
        reason: reason.to_string(),
        details: Vec::new(),
    }
}

/// What a request stream gave next. Held only until it is matched, so the
/// message is not boxed.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Next {
    Message(Message),
    /// A request the wire crate does not decode, still in the buffer.
    Unsupported,
    /// The peer finished its side.
    End,
    /// The peer reset its side.
    Reset,
}

/// One request stream. Dropping it before it finished cancels the request
/// in both directions (6.4.2.3); `quinn` alone would end it cleanly instead.
pub(crate) struct Stream {
    shared: Arc<Shared>,
    /// Who may send GOAWAY for this request alone (9.2).
    goaway: Goaway,
    send: SendStream,
    recv: RecvStream,
    buffer: MessageBuffer,
    /// Bytes of messages not sent yet: a write that was given up sends
    /// them first the next time, so no message goes out in part.
    unsent: Vec<u8>,
    finished: bool,
}

/// Whether the peer may send GOAWAY on a request stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goaway {
    /// Never: it made the request.
    Never,
    /// We made it: once, after its answer.
    Once,
    /// Not yet answered, or sent already.
    NotNow,
}

impl Stream {
    fn new(shared: Arc<Shared>, send: SendStream, recv: RecvStream, goaway: Goaway) -> Stream {
        Stream {
            shared,
            goaway,
            send,
            recv,
            buffer: MessageBuffer::new(),
            unsent: Vec::new(),
            finished: false,
        }
    }

    /// The next message from the peer. Cancel-safe: bytes read so far stay
    /// in the buffer.
    pub(crate) async fn next(&mut self) -> Result<Next, Error> {
        loop {
            match self.buffer.pop() {
                Ok(Some(Message::Goaway { .. })) => match self.goaway {
                    // It wants this request somewhere else: nothing moves
                    // yet.
                    Goaway::Once => {
                        self.goaway = Goaway::NotNow;
                        continue;
                    }
                    Goaway::NotNow => return Err(self.shared.close(NOT_ON_THIS_REQUEST)),
                    Goaway::Never => {
                        return Err(self.shared.close(Close::new(
                            session_error::PROTOCOL_VIOLATION,
                            "GOAWAY from the side that made the request",
                        )))
                    }
                },
                Ok(Some(message)) => return Ok(Next::Message(message)),
                Ok(None) => {}
                Err(moqt::Error::NotImplemented(_)) => return Ok(Next::Unsupported),
                Err(error) => return Err(self.shared.close(error.into())),
            }
            match self.recv.read_chunk(READ_CHUNK, true).await {
                Ok(Some(chunk)) => self.buffer.push(&chunk.bytes),
                Ok(None) if self.buffer.is_empty() => return Ok(Next::End),
                Ok(None) => {
                    return Err(self.shared.close(Close::new(
                        session_error::MALFORMED_MESSAGE,
                        "stream ended inside a message",
                    )))
                }
                Err(quinn::ReadError::Reset(_)) => return Ok(Next::Reset),
                Err(_) => return Err(self.shared.lost()),
            }
        }
    }

    /// Writes a message. Cancel-safe: what is not sent stays for the next
    /// write or [`Stream::flush`].
    async fn write(&mut self, message: &Message) -> Result<(), Error> {
        self.queue(message)?;
        self.flush().await
    }

    /// Puts a message behind the bytes not sent yet.
    fn queue(&mut self, message: &Message) -> Result<(), Error> {
        let at = self.unsent.len();
        let encoded = message.encode(&mut self.unsent);
        if encoded.is_err() {
            self.unsent.truncate(at);
        }
        encoded.map_err(Error::Wire)
    }

    /// Sends the bytes not sent yet. Cancel-safe: `quinn` writes nothing
    /// of a write it does not finish.
    async fn flush(&mut self) -> Result<(), Error> {
        while !self.unsent.is_empty() {
            match self.send.write(&self.unsent).await {
                Ok(written) => drop(self.unsent.drain(..written)),
                Err(quinn::WriteError::Stopped(_)) => return Err(Error::Cancelled),
                Err(_) => return Err(self.shared.lost()),
            }
        }
        // A request stream writes seldom: nothing is kept between messages.
        self.unsent = Vec::new();
        Ok(())
    }

    /// Ends our side cleanly.
    pub(crate) fn finish(&mut self) {
        self.finished = true;
        let _ = self.send.finish();
    }

    /// Counts a Request ID the peer used, and ends the session if it is
    /// not valid.
    fn admit(&self, id: u64) -> Result<Admission, Error> {
        let admission = self.shared.state().peer_request(id);
        admission.map_err(|close| self.shared.close(close))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.finished {
            let cancelled = code(u64::from(reset::CANCELLED));
            let _ = self.send.reset(cancelled);
            let _ = self.recv.stop(cancelled);
        }
    }
}

/// A request stream the peer opened, before its request is read.
pub struct Incoming {
    stream: Stream,
}

impl Incoming {
    pub(crate) fn new(shared: Arc<Shared>, send: SendStream, recv: RecvStream) -> Incoming {
        Incoming {
            stream: Stream::new(shared, send, recv, Goaway::Never),
        }
    }

    /// Reads the request. `None` means there is nothing to answer: the peer
    /// gave the stream up, or the request was one this code refuses by
    /// itself (one it does not know, with range filters or a fill, or any
    /// while we are going away).
    pub async fn request(mut self) -> Result<Option<Request>, Error> {
        let stream = &mut self.stream;
        let next = match tokio::time::timeout(STREAM_TIMEOUT, stream.next()).await {
            Ok(next) => next?,
            Err(_) => {
                return Err(stream.shared.close(Close::new(
                    session_error::CONTROL_MESSAGE_TIMEOUT,
                    "request stream without a request",
                )))
            }
        };
        let refused = match next {
            Next::End | Next::Reset => return Ok(None),
            Next::Unsupported => {
                let Some(id) = stream.buffer.skip() else {
                    return Err(stream.shared.close(Close::new(
                        session_error::MALFORMED_MESSAGE,
                        "request without an ID",
                    )));
                };
                stream.admit(id)?;
                refusal(request_error::NOT_SUPPORTED, "request not supported")
            }
            Next::Message(message) => {
                let (Some(kind), Some((id, asked))) =
                    (RequestKind::of(&message), message.request())
                else {
                    return Err(stream.shared.close(Close::new(
                        session_error::UNEXPECTED_MESSAGE,
                        "request stream starts with another message",
                    )));
                };
                if stream.admit(id)? == Admission::GoingAway {
                    refusal(request_error::GOING_AWAY, "going away")
                } else if asked.range_filters {
                    // We allow none in SETUP (9.1.6).
                    refusal(request_error::INVALID_FILTER, "no range filters here")
                } else if asked.fill.is_some() {
                    refusal(request_error::NOT_SUPPORTED, "fill not supported")
                } else {
                    return Ok(Some(Request {
                        message,
                        kind,
                        stream: self.stream,
                    }));
                }
            }
        };
        stream.write(&Message::RequestError(refused)).await?;
        stream.finish();
        Ok(None)
    }
}

/// A request from the peer, waiting for its answer. Dropping it cancels
/// the request.
pub struct Request {
    /// SUBSCRIBE, PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE, PUBLISH,
    /// SUBSCRIBE_TRACKS or FETCH.
    pub message: Message,
    kind: RequestKind,
    stream: Stream,
}

impl Request {
    pub fn kind(&self) -> RequestKind {
        self.kind
    }

    /// Waits until the requester gives the request up before it is
    /// answered, or the session is over. For a request that is held for a
    /// while, such as a SUBSCRIBE waiting for a publisher (9.19.6).
    pub async fn cancelled(&mut self) {
        let stopped = self.stream.send.stopped();
        let next = tokio::select! {
            _ = stopped => return,
            next = self.stream.next() => next,
        };
        match next {
            // Only its side finished: it still waits for the answer, and
            // cancels with STOP_SENDING.
            Ok(Next::End) => {
                let _ = self.stream.send.stopped().await;
            }
            Ok(Next::Reset) | Err(_) => {}
            // Nothing may follow a request that has no answer yet.
            Ok(Next::Message(_) | Next::Unsupported) => {
                self.stream.shared.close(Close::new(
                    session_error::UNEXPECTED_MESSAGE,
                    "message before the request was answered",
                ));
            }
        }
    }

    /// Accepts the request: `response` is SUBSCRIBE_OK for a SUBSCRIBE and
    /// REQUEST_OK for the others. A PUBLISH is accepted with
    /// [`Request::accept_publish`] instead.
    pub async fn accept(mut self, mut response: Message) -> Result<Responder, Error> {
        let role = self.stream.shared.state().role();
        let fits = !matches!(response, Message::RequestError(_))
            && self.kind != RequestKind::Publish
            && self.kind != RequestKind::Fetch
            && self.kind.check_first_response(&response, role).is_ok();
        if !fits {
            return Err(misuse("wrong response for this request"));
        }
        if let Message::SubscribeOk { properties, .. } = &mut response {
            self.trim(properties);
        }
        self.stream.write(&response).await?;
        Ok(Responder {
            kind: self.kind,
            stream: self.stream,
        })
    }

    /// Leaves the track's properties out for a requester that does not
    /// want them (9.19.22).
    fn trim(&self, properties: &mut Vec<KeyValue>) {
        let asked = self.message.request();
        if asked.is_some_and(|(_, asked)| asked.include_properties == Some(false)) {
            properties.clear();
        }
    }

    /// Accepts a PUBLISH with PUBLISH_OK (3.1): we are now subscribed to
    /// the track, under the alias the publisher chose. One that came paused
    /// stays so until [`Subscription::update`] resumes it (3.1.1).
    pub async fn accept_publish(self) -> Result<Subscription, Error> {
        let Message::Publish {
            track_alias,
            parameters: offered,
            properties,
            ..
        } = self.message
        else {
            return Err(misuse("not a PUBLISH"));
        };
        let added = self.stream.shared.state().alias_add(track_alias);
        if let Err(close) = added {
            return Err(self.stream.shared.close(close));
        }
        // From here on the alias is released when the subscription drops.
        let paused = offered.paused == Some(true);
        let mut subscription = Subscription {
            track_alias,
            parameters: offered,
            properties,
            stream: self.stream,
            paused,
            updates: 0,
            refused: false,
        };
        let accepted = Message::RequestOk {
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        subscription.stream.write(&accepted).await?;
        Ok(subscription)
    }

    /// Accepts a FETCH with FETCH_OK (3.2) and opens its data stream, on
    /// which the objects follow. `largest` is the track's largest object
    /// when it is in the range asked for: the answer ends there.
    pub async fn accept_fetch(
        mut self,
        largest: Option<Location>,
        mut properties: Vec<KeyValue>,
    ) -> Result<FetchWriter, Error> {
        self.trim(&mut properties);
        let Message::Fetch {
            request_id,
            parameters: asked,
            ..
        } = &self.message
        else {
            return Err(misuse("not a FETCH"));
        };
        let (request_id, descending) = (*request_id, fetch::descending(asked));
        let accepted = Message::RequestOk {
            parameters: Parameters {
                largest_object: largest,
                ..Parameters::default()
            },
            properties,
        };
        self.stream.write(&accepted).await?;
        let shared = self.stream.shared.clone();
        FetchWriter::open(&shared, request_id, descending, self.stream).await
    }

    /// Refuses the request with REQUEST_ERROR and ends the stream
    /// (6.4.2.3). A server may not be sent to another URI (9.4.2.1), so one
    /// passed on from elsewhere becomes DOES_NOT_EXIST.
    pub async fn reject(mut self, mut error: RequestError) -> Result<(), Error> {
        let elsewhere = matches!(error.redirect(), Ok(Some(to)) if !to.uri.is_empty());
        if elsewhere && self.stream.shared.state().role() == Role::Client {
            error = refusal(request_error::DOES_NOT_EXIST, "to be asked elsewhere");
        }
        self.stream.write(&Message::RequestError(error)).await?;
        self.stream.finish();
        Ok(())
    }
}

/// How the requester ended an accepted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestEnd {
    /// The requester cancelled, or the session is over.
    Cancelled,
    /// The requester sent REQUEST_UPDATE, which was refused. The request
    /// must now be ended: PUBLISH_DONE with UPDATE_FAILED for a
    /// subscription, closing the stream for the others (9.5.1).
    UpdateRefused,
}

/// An accepted request, held by the side that answers it. Dropping it
/// resets the stream.
pub struct Responder {
    kind: RequestKind,
    stream: Stream,
}

impl Responder {
    /// Sends a later message on the request: NAMESPACE or NAMESPACE_DONE on
    /// a SUBSCRIBE_NAMESPACE, PUBLISH_SKIPPED on a SUBSCRIBE_TRACKS,
    /// PUBLISH_STATE_NOTIFY on a SUBSCRIBE.
    pub async fn send(&mut self, message: &Message) -> Result<(), Error> {
        if self.kind.check_later_response(message).is_err() {
            return Err(misuse("message not allowed on this request"));
        }
        self.stream.write(message).await
    }

    /// Waits until the requester ends the request. A REQUEST_UPDATE is
    /// refused, which ends it too ([`Responder::serve`] takes them).
    pub async fn ended(&mut self) -> RequestEnd {
        self.serve(|_| {
            Err(refusal(
                request_error::NOT_SUPPORTED,
                "update not supported",
            ))
        })
        .await
    }

    /// Waits until the requester ends the request. Each REQUEST_UPDATE
    /// (9.5) goes to `update`, in order, and is answered with REQUEST_OK
    /// once `update` took it, so nothing it stops is sent after the answer;
    /// one it refuses is answered with that REQUEST_ERROR, and ends the
    /// request.
    pub async fn serve(
        &mut self,
        mut update: impl FnMut(&Parameters) -> Result<(), RequestError>,
    ) -> RequestEnd {
        loop {
            let stopped = self.stream.send.stopped();
            let next = tokio::select! {
                _ = stopped => return RequestEnd::Cancelled,
                next = self.stream.next() => next,
            };
            let close = match next {
                Ok(Next::Message(Message::RequestUpdate {
                    request_id,
                    parameters,
                })) => {
                    if self.stream.admit(request_id).is_err() {
                        return RequestEnd::Cancelled;
                    }
                    let Err(refused) = update(&parameters) else {
                        let taken = Message::RequestOk {
                            parameters: Parameters::default(),
                            properties: Vec::new(),
                        };
                        if self.stream.write(&taken).await.is_err() {
                            return RequestEnd::Cancelled;
                        }
                        continue;
                    };
                    let _ = self.stream.write(&Message::RequestError(refused)).await;
                    return RequestEnd::UpdateRefused;
                }
                // A requester that only finishes its side has nothing more
                // to ask; it cancels with STOP_SENDING (6.4.2.2).
                Ok(Next::End) => {
                    let _ = self.stream.send.stopped().await;
                    return RequestEnd::Cancelled;
                }
                Ok(Next::Reset) | Err(_) => return RequestEnd::Cancelled,
                Ok(Next::Message(message)) => match (self.kind, message) {
                    (RequestKind::Subscribe, Message::PublishStateNotify { .. }) => Close::new(
                        session_error::ROLE_VIOLATION,
                        "PUBLISH_STATE_NOTIFY to the publisher",
                    ),
                    _ => NOT_ON_THIS_REQUEST,
                },
                Ok(Next::Unsupported) => NOT_ON_THIS_REQUEST,
            };
            self.stream.shared.close(close);
            return RequestEnd::Cancelled;
        }
    }

    /// Ends a subscription from the publisher's side: PUBLISH_DONE, then
    /// the stream is finished (9.9). `stream_count` is the number of
    /// subgroup streams opened for it.
    pub async fn done(mut self, status: u64, stream_count: u64, reason: &str) -> Result<(), Error> {
        let done = Message::PublishDone {
            status,
            stream_count,
            reason: reason.to_string(),
        };
        self.send(&done).await?;
        self.stream.finish();
        Ok(())
    }

    /// Ends the request by finishing the stream.
    pub fn finish(mut self) {
        self.stream.finish();
    }
}

/// Something asked of this code that the draft does not allow.
fn misuse(why: &'static str) -> Error {
    Error::Wire(moqt::Error::Protocol(session_error::INTERNAL_ERROR, why))
}

/// Opens a request stream, sends the request and reads its first response.
async fn request(
    shared: &Arc<Shared>,
    build: impl FnOnce(u64) -> Message,
) -> Result<(Message, Stream), Error> {
    let (send, recv) = shared
        .connection
        .open_bi()
        .await
        .map_err(|_| shared.lost())?;
    let mut stream = Stream::new(shared.clone(), send, recv, Goaway::NotNow);
    // A request that cannot be encoded must not use up a Request ID, or the
    // peer would see a gap.
    let kind = {
        let mut state = shared.state();
        let message = build(state.peek_request_id());
        stream.queue(&message)?;
        state.next_request_id();
        RequestKind::of(&message)
    };
    let Some(kind) = kind else {
        return Err(misuse("not a request"));
    };
    stream.flush().await?;
    match stream.next().await? {
        Next::Message(response) => {
            let role = shared.state().role();
            if let Err(close) = kind.check_first_response(&response, role) {
                return Err(shared.close(close));
            }
            if let Message::RequestError(error) = response {
                stream.finish();
                return Err(Error::Refused(error));
            }
            stream.goaway = Goaway::Once;
            Ok((response, stream))
        }
        Next::Unsupported => Err(shared.close(NOT_ON_THIS_REQUEST)),
        Next::End | Next::Reset => Err(Error::Cancelled),
    }
}

pub(crate) async fn fetch(
    shared: &Arc<Shared>,
    namespace: Namespace,
    name: Vec<u8>,
    parameters: Parameters,
) -> Result<Fetch, Error> {
    let descending = fetch::descending(&parameters);
    let start = match parameters.location_filter {
        Some(Filter::From(start) | Filter::ToGroup(start, _) | Filter::To(start, _)) => start,
        _ => Location::default(),
    };
    let (data_tx, data_rx) = oneshot::channel();
    let mut expected = None;
    let answered = request(shared, |request_id| {
        // Known before the request goes out, as its objects may come
        // before its answer.
        shared.fetches().insert(request_id, data_tx);
        expected = Some(Expected {
            shared: shared.clone(),
            request_id,
        });
        Message::Fetch {
            request_id,
            namespace,
            name,
            parameters,
        }
    })
    .await;
    let (response, stream) = answered?;
    let expected = expected.expect("made with the request");
    let Message::RequestOk {
        parameters,
        properties,
    } = response
    else {
        unreachable!("the first response was checked");
    };
    // Nothing that far: it had to refuse (3.2).
    if parameters.largest_object.is_some_and(|last| last < start) {
        return Err(shared.close(Close::new(
            session_error::PROTOCOL_VIOLATION,
            "FETCH_OK for a range past the largest object",
        )));
    }
    Ok(Fetch {
        largest: parameters.largest_object,
        properties,
        descending,
        shared: shared.clone(),
        _expected: expected,
        stream,
        data: Data::Waiting(data_rx),
    })
}

/// How a publisher ended a subscription (9.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub status: u64,
    /// Subgroup streams the publisher opened for the subscription.
    pub stream_count: u64,
    pub reason: String,
}

/// What a publisher says on a subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The largest object of the track, as the publisher knows it now
    /// (9.10).
    Largest(Location),
    /// The publisher answered our oldest REQUEST_UPDATE not yet answered.
    /// After a refusal it ends the subscription (9.5.1).
    Updated,
    /// The subscription is over.
    Done(Done),
}

/// A subscription we hold as subscriber, made by our SUBSCRIBE or by the
/// publisher's PUBLISH. Dropping it cancels it.
pub struct Subscription {
    /// The alias the publisher's datagrams and subgroup streams carry for
    /// this track (3.1.3).
    pub track_alias: u64,
    /// The parameters of SUBSCRIBE_OK, or of the PUBLISH.
    pub parameters: Parameters,
    /// The track's properties.
    pub properties: Vec<KeyValue>,
    stream: Stream,
    /// Whether we asked for it paused, last (3.1.1).
    paused: bool,
    /// Our REQUEST_UPDATEs not answered yet.
    updates: u32,
    /// One was refused: the publisher ends the subscription next (9.5.1).
    refused: bool,
}

pub(crate) async fn subscribe(
    shared: &Arc<Shared>,
    namespace: Namespace,
    name: Vec<u8>,
    parameters: Parameters,
) -> Result<Subscription, Error> {
    let paused = parameters.paused == Some(true);
    let (response, stream) = request(shared, |request_id| Message::Subscribe {
        request_id,
        namespace,
        name,
        parameters,
    })
    .await?;
    let Message::SubscribeOk {
        track_alias,
        parameters,
        properties,
    } = response
    else {
        unreachable!("the first response was checked");
    };
    let added = shared.state().alias_add(track_alias);
    if let Err(close) = added {
        return Err(shared.close(close));
    }
    Ok(Subscription {
        track_alias,
        parameters,
        properties,
        stream,
        paused,
        updates: 0,
        refused: false,
    })
}

impl Subscription {
    /// Waits until the publisher ends the subscription with PUBLISH_DONE.
    /// `Error::Cancelled` means it ended the stream without one.
    pub async fn done(&mut self) -> Result<Done, Error> {
        loop {
            if let Event::Done(done) = self.next().await? {
                return Ok(done);
            }
        }
    }

    /// Whether it is paused, as we asked last (3.1.1).
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Whether a REQUEST_UPDATE of ours is not answered yet, or was
    /// refused: then the subscription ends, and nothing more is asked.
    pub fn updating(&self) -> bool {
        self.updates > 0 || self.refused
    }

    /// Asks the publisher to change the subscription with REQUEST_UPDATE
    /// (9.5), as PAUSED pauses or resumes it (3.1.1). It goes out with the
    /// next [`Subscription::next`], which tells its answer as
    /// [`Event::Updated`]. A peer may limit how many are not answered yet
    /// (9.1.7); one at a time is within any limit.
    pub fn update(&mut self, parameters: Parameters) -> Result<(), Error> {
        let paused = parameters.paused;
        let shared = self.stream.shared.clone();
        // A Request ID of its own (6.4.2.1), used up only once written.
        let mut state = shared.state();
        let update = Message::RequestUpdate {
            request_id: state.peek_request_id(),
            parameters,
        };
        self.stream.queue(&update)?;
        state.next_request_id();
        self.updates += 1;
        self.paused = paused.unwrap_or(self.paused);
        Ok(())
    }

    /// The next thing the publisher says. Nothing comes after
    /// [`Event::Done`], or an error as for [`Subscription::done`].
    /// Cancel-safe.
    pub async fn next(&mut self) -> Result<Event, Error> {
        self.stream.flush().await?;
        loop {
            match self.stream.next().await? {
                Next::Message(Message::PublishDone {
                    status,
                    stream_count,
                    reason,
                }) => {
                    self.stream.finish();
                    return Ok(Event::Done(Done {
                        status,
                        stream_count,
                        reason,
                    }));
                }
                // Whether it is paused and what it is filtered by we know:
                // only we change that.
                Next::Message(Message::PublishStateNotify { parameters }) => {
                    if let Some(largest) = parameters.largest_object {
                        return Ok(Event::Largest(largest));
                    }
                }
                // Of its own PUBLISH (9.5); one it did not make is not
                // changed by the publisher.
                Next::Message(Message::RequestUpdate { request_id, .. })
                    if self.stream.goaway == Goaway::Never =>
                {
                    self.stream.admit(request_id)?;
                    let refused = refusal(request_error::NOT_SUPPORTED, "update not supported");
                    self.stream.write(&Message::RequestError(refused)).await?;
                }
                // Refused, it ends the subscription next (9.5.1).
                Next::Message(message @ (Message::RequestOk { .. } | Message::RequestError(_)))
                    if self.updates > 0 =>
                {
                    self.updates -= 1;
                    self.refused |= matches!(message, Message::RequestError(_));
                    return Ok(Event::Updated);
                }
                Next::Message(_) | Next::Unsupported => {
                    return Err(self.stream.shared.close(NOT_ON_THIS_REQUEST))
                }
                Next::End | Next::Reset => return Err(Error::Cancelled),
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.stream.shared.state().alias_remove(self.track_alias);
    }
}

/// A subscription we started as publisher, with PUBLISH (9.8). Dropping
/// it resets the stream; end it with [`Publication::done`].
pub struct Publication {
    responder: Responder,
}

pub(crate) async fn publish(
    shared: &Arc<Shared>,
    namespace: Namespace,
    name: Vec<u8>,
    track_alias: u64,
    parameters: Parameters,
    properties: Vec<KeyValue>,
) -> Result<Publication, Error> {
    let (_, stream) = request(shared, |request_id| Message::Publish {
        request_id,
        namespace,
        name,
        track_alias,
        parameters,
        properties,
    })
    .await?;
    // From here on we are the publisher of a subscription, as after
    // answering a SUBSCRIBE.
    Ok(Publication {
        responder: Responder {
            kind: RequestKind::Subscribe,
            stream,
        },
    })
}

impl Publication {
    /// Waits until the subscriber ends the subscription.
    pub async fn ended(&mut self) -> RequestEnd {
        self.responder.ended().await
    }

    /// Waits until the subscriber ends the subscription, giving each
    /// REQUEST_UPDATE to `update` as [`Responder::serve`] does.
    pub async fn serve(
        &mut self,
        update: impl FnMut(&Parameters) -> Result<(), RequestError>,
    ) -> RequestEnd {
        self.responder.serve(update).await
    }

    /// Ends the subscription with PUBLISH_DONE (9.9). `stream_count` is
    /// the number of subgroup streams opened for it.
    pub async fn done(self, status: u64, stream_count: u64, reason: &str) -> Result<(), Error> {
        self.responder.done(status, stream_count, reason).await
    }
}

/// A SUBSCRIBE_TRACKS we hold (9.17). The tracks themselves arrive as
/// PUBLISH requests. Dropping it cancels it.
pub struct TrackWatch {
    prefix: Namespace,
    stream: Stream,
}

pub(crate) async fn subscribe_tracks(
    shared: &Arc<Shared>,
    prefix: Namespace,
    parameters: Parameters,
) -> Result<TrackWatch, Error> {
    let sent_prefix = prefix.clone();
    let (_, stream) = request(shared, |request_id| Message::SubscribeTracks {
        request_id,
        prefix: sent_prefix,
        parameters,
    })
    .await?;
    Ok(TrackWatch { prefix, stream })
}

impl TrackWatch {
    /// The next track the publisher sends no PUBLISH for, as
    /// namespace and name: subscribe to it with SUBSCRIBE instead (3.6.3).
    /// `Error::Cancelled` means the publisher ended the request.
    pub async fn skipped(&mut self) -> Result<(Namespace, Vec<u8>), Error> {
        match self.stream.next().await? {
            Next::Message(Message::PublishSkipped { suffix, name }) => {
                Ok((Namespace::join(&self.prefix, &suffix), name))
            }
            Next::Message(_) | Next::Unsupported => {
                Err(self.stream.shared.close(NOT_ON_THIS_REQUEST))
            }
            Next::End | Next::Reset => Err(Error::Cancelled),
        }
    }
}

/// A namespace we announced. Dropping it withdraws the announcement.
pub struct Announcement {
    stream: Stream,
}

pub(crate) async fn publish_namespace(
    shared: &Arc<Shared>,
    namespace: Namespace,
    parameters: Parameters,
) -> Result<Announcement, Error> {
    let (_, stream) = request(shared, |request_id| Message::PublishNamespace {
        request_id,
        namespace,
        parameters,
    })
    .await?;
    Ok(Announcement { stream })
}

impl Announcement {
    /// Waits until the peer revokes its acceptance, or the session is over.
    pub async fn ended(&mut self) {
        let stopped = self.stream.send.stopped();
        let next = tokio::select! {
            _ = stopped => return,
            next = self.stream.next() => next,
        };
        if let Ok(Next::Message(_) | Next::Unsupported) = next {
            self.stream.shared.close(NOT_ON_THIS_REQUEST);
        }
    }
}

/// A change in the namespaces under a prefix, with the whole namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceEvent {
    Published(Namespace),
    Withdrawn(Namespace),
}

/// A namespace subscription we hold. Dropping it cancels it.
pub struct NamespaceWatch {
    prefix: Namespace,
    /// Suffixes announced and not withdrawn.
    active: HashSet<Namespace>,
    stream: Stream,
}

pub(crate) async fn subscribe_namespace(
    shared: &Arc<Shared>,
    prefix: Namespace,
    parameters: Parameters,
) -> Result<NamespaceWatch, Error> {
    let sent_prefix = prefix.clone();
    let (_, stream) = request(shared, |request_id| Message::SubscribeNamespace {
        request_id,
        prefix: sent_prefix,
        parameters,
    })
    .await?;
    Ok(NamespaceWatch {
        prefix,
        active: HashSet::new(),
        stream,
    })
}

impl NamespaceWatch {
    /// The next change. `Error::Cancelled` means the publisher ended the
    /// stream: every namespace still in [`NamespaceWatch::active`] counts
    /// as withdrawn (4.2.2).
    pub async fn next(&mut self) -> Result<NamespaceEvent, Error> {
        loop {
            match self.stream.next().await? {
                Next::Message(Message::Namespace { suffix }) => {
                    // Announced again by another publisher: no change.
                    if self.active.insert(suffix.clone()) {
                        let whole = Namespace::join(&self.prefix, &suffix);
                        return Ok(NamespaceEvent::Published(whole));
                    }
                }
                Next::Message(Message::NamespaceDone { suffix }) => {
                    if !self.active.remove(&suffix) {
                        return Err(self.stream.shared.close(Close::new(
                            session_error::UNEXPECTED_MESSAGE,
                            "NAMESPACE_DONE before its NAMESPACE",
                        )));
                    }
                    let whole = Namespace::join(&self.prefix, &suffix);
                    return Ok(NamespaceEvent::Withdrawn(whole));
                }
                Next::Message(_) | Next::Unsupported => {
                    return Err(self.stream.shared.close(NOT_ON_THIS_REQUEST))
                }
                Next::End | Next::Reset => return Err(Error::Cancelled),
            }
        }
    }

    /// The namespaces announced and not withdrawn, as suffixes of the
    /// prefix.
    pub fn active(&self) -> impl Iterator<Item = &Namespace> {
        self.active.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{client_config, server_config, transport, Session};
    use moqt::session::Role;
    use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use quinn::rustls::RootCertStore;
    use quinn::Endpoint;
    use std::net::SocketAddr;
    use std::time::Duration;

    /// A client session and a server session over one connection on
    /// loopback.
    async fn pair() -> (Session, Session, (Endpoint, Endpoint)) {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let limits = || transport(64, 64, Duration::from_secs(10), None).unwrap();
        let server = server_config(vec![certificate.clone()], key, limits()).unwrap();
        let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
        let server_endpoint = Endpoint::server(server, loopback).unwrap();
        let address = server_endpoint.local_addr().unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut client_endpoint = Endpoint::client(loopback).unwrap();
        client_endpoint.set_default_client_config(client_config(roots, limits()).unwrap());
        let connecting = client_endpoint.connect(address, "localhost").unwrap();
        let accepting = async { server_endpoint.accept().await.unwrap().await.unwrap() };
        let (client, server) = tokio::join!(connecting, accepting);
        let (client, server) = tokio::join!(
            Session::start(client.unwrap(), Role::Client, vec![]),
            Session::start(server, Role::Server, vec![]),
        );
        (
            client.unwrap(),
            server.unwrap(),
            (client_endpoint, server_endpoint),
        )
    }

    /// The publisher answers FETCH_OK and ends its side of the
    /// request, the data stream never comes, and the session ends. The
    /// public API always opens the data stream with FETCH_OK, so the
    /// publisher here writes on the request stream itself.
    #[tokio::test]
    async fn a_fetch_whose_data_stream_never_comes_ends_with_the_session() {
        let (client, server, _endpoints) = pair().await;
        let (answered_tx, answered_rx) = oneshot::channel();
        let serving = server.clone();
        tokio::spawn(async move {
            let incoming = serving.accept_request().await.unwrap();
            let mut request = incoming.request().await.unwrap().expect("a request");
            let accepted = Message::RequestOk {
                parameters: Parameters::default(),
                properties: Vec::new(),
            };
            request.stream.write(&accepted).await.unwrap();
            request.stream.finish();
            let _ = answered_tx.send(());
            // The request is kept, so nothing is reset.
            std::future::pending::<()>().await;
            drop(request);
        });
        let namespace = Namespace::new(["fw", "model-a"]);
        let mut fetch = client
            .fetch(namespace, b"2.4.1".to_vec(), Parameters::default())
            .await
            .unwrap();
        answered_rx.await.unwrap();
        // Long enough for `next` to read the end of the request side.
        let closing = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            server.close(0, "gone");
        };
        let next = async {
            let next = tokio::time::timeout(Duration::from_secs(5), fetch.next()).await;
            next.map(|result| result.map(|item| item.is_some()))
        };
        let (next, ()) = tokio::join!(next, closing);
        let result = next.expect("the fetch ends when its session does");
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    }

    /// A FETCH given up before its answer leaves nothing behind for the
    /// rest of the session.
    #[tokio::test]
    async fn a_fetch_given_up_before_its_answer_is_forgotten() {
        let (client, server, _endpoints) = pair().await;
        let namespace = Namespace::new(["fw", "model-a"]);
        let asking = client.fetch(namespace, b"2.4.1".to_vec(), Parameters::default());
        // The publisher has it and does not answer.
        let _asked = tokio::select! {
            _ = asking => panic!("answered"),
            incoming = server.accept_request() => incoming.unwrap(),
        };
        assert_eq!(client.shared().fetches().len(), 0);
    }
}

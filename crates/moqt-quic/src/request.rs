//! Requests: one bidirectional stream each (3.3), as requester and as
//! responder.

use crate::fetch::{self, Data, Fetch, FetchWriter};
use crate::{code, Error, Shared, READ_CHUNK, STREAM_TIMEOUT};
use moqt::session::{self as rules, Admission, Close, MessageBuffer, RequestKind};
use moqt::{
    request_error, reset, session_error, FetchKind, KeyValue, Location, Message, Namespace,
    Parameters, RequestError,
};
use quinn::{RecvStream, SendStream};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::oneshot;

/// A REQUEST_ERROR with no retry and no redirect.
pub fn refusal(error_code: u64, reason: &str) -> RequestError {
    RequestError {
        code: error_code,
        retry_interval: 0,
        reason: reason.to_string(),
        redirect: Vec::new(),
    }
}

/// What a request stream gave next. Held only until it is matched, so the
/// message is not boxed.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Next {
    Message(Message),
    /// A message the wire crate does not decode, still in the buffer.
    Unsupported(u64),
    /// The peer finished its side.
    End,
    /// The peer reset its side.
    Reset,
}

/// One request stream. Dropping it before it finished cancels the request
/// in both directions (3.3.2); `quinn` alone would end it cleanly instead.
pub(crate) struct Stream {
    shared: Arc<Shared>,
    send: SendStream,
    recv: RecvStream,
    buffer: MessageBuffer,
    finished: bool,
}

impl Stream {
    fn new(shared: Arc<Shared>, send: SendStream, recv: RecvStream) -> Stream {
        Stream {
            shared,
            send,
            recv,
            buffer: MessageBuffer::new(),
            finished: false,
        }
    }

    /// The next message from the peer. Cancel-safe: bytes read so far stay
    /// in the buffer.
    pub(crate) async fn next(&mut self) -> Result<Next, Error> {
        loop {
            match self.buffer.pop() {
                Ok(Some(message)) => return Ok(Next::Message(message)),
                Ok(None) => {}
                Err(moqt::Error::NotImplemented(kind)) => return Ok(Next::Unsupported(kind)),
                Err(error) => return Err(self.shared.close(error.into())),
            }
            match self.recv.read_chunk(READ_CHUNK, true).await {
                Ok(Some(chunk)) => self.buffer.push(&chunk.bytes),
                Ok(None) if self.buffer.is_empty() => return Ok(Next::End),
                Ok(None) => {
                    return Err(self
                        .shared
                        .close(Close::violation("stream ended inside a message")))
                }
                Err(quinn::ReadError::Reset(_)) => return Ok(Next::Reset),
                Err(_) => return Err(self.shared.lost()),
            }
        }
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self.send.write_all(bytes).await {
            Ok(()) => Ok(()),
            Err(quinn::WriteError::Stopped(_)) => Err(Error::Cancelled),
            Err(_) => Err(self.shared.lost()),
        }
    }

    async fn write(&mut self, message: &Message) -> Result<(), Error> {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).map_err(Error::Wire)?;
        self.write_bytes(&bytes).await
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
            stream: Stream::new(shared, send, recv),
        }
    }

    /// Reads the request. `None` means there is nothing to answer: the peer
    /// gave the stream up, or the request was one this code refuses by
    /// itself (not supported, or we are going away).
    pub async fn request(mut self) -> Result<Option<Request>, Error> {
        let stream = &mut self.stream;
        let next = match tokio::time::timeout(STREAM_TIMEOUT, stream.next()).await {
            Ok(next) => next?,
            Err(_) => {
                return Err(stream.shared.close(Close {
                    code: session_error::CONTROL_MESSAGE_TIMEOUT,
                    reason: "request stream without a request",
                }))
            }
        };
        let wrong_start = Close::violation("request stream starts with another message");
        match next {
            Next::End | Next::Reset => Ok(None),
            Next::Unsupported(kind) if rules::is_unsupported_request(kind) => {
                let Some(id) = stream.buffer.skip() else {
                    return Err(stream
                        .shared
                        .close(Close::violation("request without an ID")));
                };
                stream.admit(id)?;
                let refused = refusal(request_error::NOT_SUPPORTED, "request not supported");
                stream.write(&Message::RequestError(refused)).await?;
                stream.finish();
                Ok(None)
            }
            Next::Unsupported(_) => Err(stream.shared.close(wrong_start)),
            Next::Message(message) => {
                let (Some(kind), Some(id)) = (RequestKind::of(&message), message.request_id())
                else {
                    return Err(stream.shared.close(wrong_start));
                };
                match stream.admit(id)? {
                    Admission::Process => Ok(Some(Request {
                        message,
                        kind,
                        stream: self.stream,
                    })),
                    Admission::GoingAway => {
                        let refused = refusal(request_error::GOING_AWAY, "going away");
                        stream.write(&Message::RequestError(refused)).await?;
                        stream.finish();
                        Ok(None)
                    }
                }
            }
        }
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
    /// while, such as a SUBSCRIBE waiting for a publisher (10.2.6).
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
            Ok(Next::Message(_) | Next::Unsupported(_)) => {
                self.stream
                    .shared
                    .close(Close::violation("message before the request was answered"));
            }
        }
    }

    /// Accepts the request: `response` is SUBSCRIBE_OK for a SUBSCRIBE and
    /// REQUEST_OK for the others. A PUBLISH is accepted with
    /// [`Request::accept_publish`] instead.
    pub async fn accept(mut self, response: Message) -> Result<Responder, Error> {
        let fits = !matches!(response, Message::RequestError(_))
            && self.kind != RequestKind::Publish
            && self.kind != RequestKind::Fetch
            && self.kind.check_first_response(&response).is_ok();
        if !fits {
            return Err(Error::Wire(moqt::Error::Protocol(
                "wrong response for this request",
            )));
        }
        self.stream.write(&response).await?;
        Ok(Responder {
            kind: self.kind,
            stream: self.stream,
        })
    }

    /// Accepts a PUBLISH with PUBLISH_OK (5.1): we are now subscribed to
    /// the track, under the alias the publisher chose.
    pub async fn accept_publish(self, parameters: Parameters) -> Result<Subscription, Error> {
        let Message::Publish {
            track_alias,
            parameters: offered,
            properties,
            ..
        } = self.message
        else {
            return Err(Error::Wire(moqt::Error::Protocol("not a PUBLISH")));
        };
        let added = self.stream.shared.state().alias_add(track_alias);
        if let Err(close) = added {
            return Err(self.stream.shared.close(close));
        }
        // From here on the alias is released when the subscription drops.
        let mut subscription = Subscription {
            track_alias,
            parameters: offered,
            properties,
            stream: self.stream,
        };
        let accepted = Message::RequestOk {
            parameters,
            properties: Vec::new(),
        };
        subscription.stream.write(&accepted).await?;
        Ok(subscription)
    }

    /// Accepts a FETCH with FETCH_OK (10.13) and opens its data stream, on
    /// which the objects follow. `end` is where the answer ends, as FETCH_OK
    /// says it: the last object plus one, or object 0 for the whole group.
    pub async fn accept_fetch(
        mut self,
        end_of_track: bool,
        end: Location,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    ) -> Result<FetchWriter, Error> {
        let Message::Fetch {
            request_id,
            parameters: asked,
            ..
        } = &self.message
        else {
            return Err(Error::Wire(moqt::Error::Protocol("not a FETCH")));
        };
        let (request_id, descending) = (*request_id, fetch::descending(asked));
        let accepted = Message::FetchOk {
            end_of_track,
            end,
            parameters,
            properties,
        };
        self.stream.write(&accepted).await?;
        let shared = self.stream.shared.clone();
        FetchWriter::open(&shared, request_id, descending, self.stream).await
    }

    /// Refuses the request with REQUEST_ERROR and ends the stream (3.3.2).
    pub async fn reject(mut self, error: RequestError) -> Result<(), Error> {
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
    /// subscription, closing the stream for the others (10.9.1).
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
    /// a SUBSCRIBE_NAMESPACE, PUBLISH_BLOCKED on a SUBSCRIBE_TRACKS.
    pub async fn send(&mut self, message: &Message) -> Result<(), Error> {
        if self.kind.check_later_response(message).is_err() {
            return Err(Error::Wire(moqt::Error::Protocol(
                "message not allowed on this request",
            )));
        }
        self.stream.write(message).await
    }

    /// Waits until the requester ends the request.
    pub async fn ended(&mut self) -> RequestEnd {
        let stopped = self.stream.send.stopped();
        let next = tokio::select! {
            _ = stopped => return RequestEnd::Cancelled,
            next = self.stream.next() => next,
        };
        match next {
            Ok(Next::Unsupported(rules::REQUEST_UPDATE)) => {
                let admitted = match self.stream.buffer.skip() {
                    Some(id) => self.stream.admit(id).is_ok(),
                    None => false,
                };
                if !admitted {
                    return RequestEnd::Cancelled;
                }
                let refused = refusal(request_error::NOT_SUPPORTED, "update not supported");
                let _ = self.stream.write(&Message::RequestError(refused)).await;
                RequestEnd::UpdateRefused
            }
            // A subscriber that only finishes its side has nothing more to
            // ask; it cancels with STOP_SENDING (5.1). A namespace or
            // tracks subscription is cancelled by finishing too (6.1).
            Ok(Next::End)
                if !matches!(
                    self.kind,
                    RequestKind::SubscribeNamespace | RequestKind::SubscribeTracks
                ) =>
            {
                let _ = self.stream.send.stopped().await;
                RequestEnd::Cancelled
            }
            Ok(Next::End | Next::Reset) | Err(_) => RequestEnd::Cancelled,
            Ok(Next::Message(_) | Next::Unsupported(_)) => {
                self.stream
                    .shared
                    .close(Close::violation("message not allowed on this request"));
                RequestEnd::Cancelled
            }
        }
    }

    /// Ends a subscription from the publisher's side: PUBLISH_DONE, then
    /// the stream is finished (10.11). `stream_count` is the number of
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
    let mut stream = Stream::new(shared.clone(), send, recv);
    // A request that cannot be written must not use up a Request ID, or the
    // peer would see a gap.
    let (kind, bytes) = {
        let mut state = shared.state();
        let message = build(state.peek_request_id());
        let mut bytes = Vec::new();
        message.encode(&mut bytes).map_err(Error::Wire)?;
        state.next_request_id();
        (RequestKind::of(&message), bytes)
    };
    let Some(kind) = kind else {
        return Err(Error::Wire(moqt::Error::Protocol("not a request")));
    };
    stream.write_bytes(&bytes).await?;
    match stream.next().await? {
        Next::Message(response) => {
            if let Err(close) = kind.check_first_response(&response) {
                return Err(shared.close(close));
            }
            if let Message::RequestError(error) = response {
                stream.finish();
                return Err(Error::Refused(error));
            }
            Ok((response, stream))
        }
        Next::Unsupported(_) => {
            Err(shared.close(Close::violation("wrong first response to a request")))
        }
        Next::End | Next::Reset => Err(Error::Cancelled),
    }
}

pub(crate) async fn fetch(
    shared: &Arc<Shared>,
    kind: FetchKind,
    parameters: Parameters,
) -> Result<Fetch, Error> {
    let descending = fetch::descending(&parameters);
    let start = match &kind {
        FetchKind::Standalone { start, .. } => Some(*start),
        _ => None,
    };
    let (data_tx, data_rx) = oneshot::channel();
    let mut asked = None;
    let answered = request(shared, |request_id| {
        // Known before the request goes out, as its objects may come
        // before its answer.
        shared.expect_fetch(request_id, data_tx);
        asked = Some(request_id);
        Message::Fetch {
            request_id,
            kind,
            parameters,
        }
    })
    .await;
    let request_id = asked.unwrap_or_default();
    let (response, stream) = match answered {
        Ok(answered) => answered,
        Err(error) => {
            shared.forget_fetch(request_id);
            return Err(error);
        }
    };
    let Message::FetchOk {
        end_of_track,
        end,
        parameters,
        properties,
    } = response
    else {
        shared.forget_fetch(request_id);
        return Err(shared.close(Close::violation("wrong first response to a request")));
    };
    let last = if end.object == 0 {
        Location {
            group: end.group,
            object: u64::MAX,
        }
    } else {
        Location {
            group: end.group,
            object: end.object - 1,
        }
    };
    if start.is_some_and(|start| last < start) {
        shared.forget_fetch(request_id);
        return Err(shared.close(Close::violation("FETCH_OK ends before the fetch starts")));
    }
    Ok(Fetch {
        end_of_track,
        end,
        parameters,
        properties,
        request_id,
        descending,
        shared: shared.clone(),
        stream,
        data: Data::Waiting(data_rx),
    })
}

/// How a publisher ended a subscription (10.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub status: u64,
    /// Subgroup streams the publisher opened for the subscription.
    pub stream_count: u64,
    pub reason: String,
}

/// A subscription we hold as subscriber, made by our SUBSCRIBE or by the
/// publisher's PUBLISH. Dropping it cancels it.
pub struct Subscription {
    /// The alias the publisher's datagrams and subgroup streams carry for
    /// this track (11.1).
    pub track_alias: u64,
    /// The parameters of SUBSCRIBE_OK, or of the PUBLISH.
    pub parameters: Parameters,
    /// The track's properties.
    pub properties: Vec<KeyValue>,
    stream: Stream,
}

pub(crate) async fn subscribe(
    shared: &Arc<Shared>,
    namespace: Namespace,
    name: Vec<u8>,
    parameters: Parameters,
) -> Result<Subscription, Error> {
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
        return Err(shared.close(Close::violation("wrong first response to a request")));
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
    })
}

impl Subscription {
    /// Waits until the publisher ends the subscription with PUBLISH_DONE.
    /// `Error::Cancelled` means it ended the stream without one.
    pub async fn done(&mut self) -> Result<Done, Error> {
        loop {
            match self.stream.next().await? {
                Next::Message(Message::PublishDone {
                    status,
                    stream_count,
                    reason,
                }) => {
                    self.stream.finish();
                    return Ok(Done {
                        status,
                        stream_count,
                        reason,
                    });
                }
                // A GOAWAY for this request alone: nothing moves yet.
                Next::Message(Message::Goaway {
                    request_id: None, ..
                }) => {}
                Next::Message(_) | Next::Unsupported(_) => {
                    return Err(self
                        .stream
                        .shared
                        .close(Close::violation("message not allowed on this request")))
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

/// A subscription we started as publisher, with PUBLISH (10.10). Dropping
/// it resets the stream; end it with [`Publication::done`].
pub struct Publication {
    /// The parameters of PUBLISH_OK.
    pub parameters: Parameters,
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
    let (response, stream) = request(shared, |request_id| Message::Publish {
        request_id,
        namespace,
        name,
        track_alias,
        parameters,
        properties,
    })
    .await?;
    let Message::RequestOk { parameters, .. } = response else {
        return Err(shared.close(Close::violation("wrong first response to a request")));
    };
    // From here on we are the publisher of a subscription, as after
    // answering a SUBSCRIBE.
    Ok(Publication {
        parameters,
        responder: Responder {
            kind: RequestKind::Subscribe,
            stream,
        },
    })
}

impl Publication {
    /// What the subscriber asked for in its answer.
    pub fn parameters(&self) -> &Parameters {
        &self.parameters
    }

    /// The subscriber's Forward State: false means it wants no objects yet
    /// (5.1).
    pub fn forward(&self) -> bool {
        self.parameters.forward.unwrap_or(true)
    }

    /// Waits until the subscriber ends the subscription.
    pub async fn ended(&mut self) -> RequestEnd {
        self.responder.ended().await
    }

    /// Ends the subscription with PUBLISH_DONE (10.11). `stream_count` is
    /// the number of subgroup streams opened for it.
    pub async fn done(self, status: u64, stream_count: u64, reason: &str) -> Result<(), Error> {
        self.responder.done(status, stream_count, reason).await
    }
}

/// A SUBSCRIBE_TRACKS we hold (10.19). The tracks themselves arrive as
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
    /// The next track the publisher could not send a PUBLISH for, as
    /// namespace and name: subscribe to it with SUBSCRIBE instead (6.1).
    /// `Error::Cancelled` means the publisher ended the request.
    pub async fn blocked(&mut self) -> Result<(Namespace, Vec<u8>), Error> {
        loop {
            match self.stream.next().await? {
                Next::Message(Message::PublishBlocked { suffix, name }) => {
                    return Ok((Namespace::join(&self.prefix, &suffix), name));
                }
                Next::Message(Message::Goaway {
                    request_id: None, ..
                }) => {}
                Next::Message(_) | Next::Unsupported(_) => {
                    return Err(self
                        .stream
                        .shared
                        .close(Close::violation("message not allowed on this request")))
                }
                Next::End | Next::Reset => return Err(Error::Cancelled),
            }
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
        tokio::pin!(stopped);
        loop {
            let next = tokio::select! {
                _ = &mut stopped => return,
                next = self.stream.next() => next,
            };
            match next {
                Ok(Next::Message(Message::Goaway {
                    request_id: None, ..
                })) => {}
                Ok(Next::Message(_) | Next::Unsupported(_)) => {
                    self.stream
                        .shared
                        .close(Close::violation("message not allowed on this request"));
                    return;
                }
                Ok(Next::End | Next::Reset) | Err(_) => return,
            }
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
    /// as withdrawn (10.18).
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
                        return Err(self
                            .stream
                            .shared
                            .close(Close::violation("NAMESPACE_DONE before its NAMESPACE")));
                    }
                    let whole = Namespace::join(&self.prefix, &suffix);
                    return Ok(NamespaceEvent::Withdrawn(whole));
                }
                Next::Message(Message::Goaway {
                    request_id: None, ..
                }) => {}
                Next::Message(_) | Next::Unsupported(_) => {
                    return Err(self
                        .stream
                        .shared
                        .close(Close::violation("message not allowed on this request")))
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
            let accepted = Message::FetchOk {
                end_of_track: false,
                end: Location {
                    group: 10,
                    object: 0,
                },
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
        let kind = FetchKind::Standalone {
            namespace: moqt::Namespace::new(["fw", "model-a"]),
            name: b"2.4.1".to_vec(),
            start: Location {
                group: 0,
                object: 0,
            },
            end: Location {
                group: 10,
                object: 0,
            },
        };
        let mut fetch = client.fetch(kind, Parameters::default()).await.unwrap();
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
}

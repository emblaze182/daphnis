//! Session rules without I/O: what a session must remember and check,
//! whatever carries its streams (3.1, 6.3, 6.4, 9.2 to 9.5).
//!
//! The session over QUIC feeds these with what arrives and acts on the
//! answers. A [`Close`] means the session ends with that code.

use crate::codec::{Error, Reader};
use crate::message::{setup_option, Message, Redirect, SetupOption};
use crate::session_error as code;
use crate::varint;
use std::collections::{BTreeMap, HashSet};

/// Unidirectional stream type of a padding stream (11.5.1).
pub const PADDING_STREAM: u64 = 0x132B_3E28;
/// Datagram type of a padding datagram (11.5.2).
pub const PADDING_DATAGRAM: u64 = 0x132B_3E29;
/// Unidirectional stream type of a FETCH data stream (6.4.1).
pub const FETCH_STREAM: u64 = 0x05;

/// Gaps kept in the Request IDs seen. Streams arrive out of order, so an ID
/// may still come; one whose request was given up before we read it never
/// does, and leaves its gap for good. Past this many the oldest gap is
/// closed: its IDs count as seen. A relay that sends thousands of requests
/// at once over one link, as when a link fails over, saw them arrive more
/// than 1,024 apart; no peer is further ahead than the request streams it
/// holds open. At this bound a peer that skips IDs costs a few MB.
const MAX_REQUEST_GAPS: usize = 1 << 16;

/// Which side of the connection we are (6.4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    /// The low bit of the Request IDs this side generates.
    fn parity(self) -> u64 {
        match self {
            Role::Client => 0,
            Role::Server => 1,
        }
    }

    fn peer(self) -> Role {
        match self {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        }
    }
}

/// The session must end: the code and reason for closing it (12.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Close {
    pub code: u64,
    pub reason: &'static str,
}

impl Close {
    pub const fn new(code: u64, reason: &'static str) -> Close {
        Close { code, reason }
    }
}

impl From<Error> for Close {
    fn from(error: Error) -> Close {
        match error {
            Error::Incomplete => Close::new(code::MALFORMED_MESSAGE, "message cut short"),
            Error::Protocol(code, why) => Close::new(code, why),
            // Where such a request cannot be refused.
            Error::NotImplemented(_) => {
                Close::new(code::UNEXPECTED_MESSAGE, "message not expected here")
            }
        }
    }
}

/// A GOAWAY received on the control stream (9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goaway {
    /// Where to continue; empty means the same URI.
    pub uri: Vec<u8>,
    /// Milliseconds the peer will wait; 0 means no specific time.
    pub timeout: u64,
}

/// What a message on the peer's control stream means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    /// The peer's SETUP, with its options. Unknown options are kept, to be
    /// ignored by whoever does not know them (9.1).
    Setup(Vec<SetupOption>),
    Goaway(Goaway),
    Reach(Reach),
}

/// A REACH from the relay above: whether it reaches the core, and
/// if not, how long ago it was cut off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    pub core: bool,
    pub cut_off_ms: u64,
}

/// What to do with a request the peer opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Process,
    /// We sent GOAWAY: refuse with REQUEST_ERROR GOING_AWAY (9.2).
    GoingAway,
}

/// The state of one session.
#[derive(Debug)]
pub struct State {
    role: Role,
    next_request: u64,
    /// The peer's next Request ID, if it skips none.
    peer_next: u64,
    /// The peer's Request IDs below that one and not seen: the first of
    /// each gap, and the first seen after it.
    peer_gaps: BTreeMap<u64, u64>,
    setup_received: bool,
    goaway_received: bool,
    goaway_sent: bool,
    /// Track Aliases of the subscriptions we hold as subscriber.
    aliases: HashSet<u64>,
}

impl State {
    pub fn new(role: Role) -> State {
        State {
            role,
            next_request: role.parity(),
            peer_next: role.peer().parity(),
            peer_gaps: BTreeMap::new(),
            setup_received: false,
            goaway_received: false,
            goaway_sent: false,
            aliases: HashSet::new(),
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// The Request ID our next request will get, without using it up.
    pub fn peek_request_id(&self) -> u64 {
        self.next_request
    }

    /// The Request ID for our next request (6.4.2.1).
    pub fn next_request_id(&mut self) -> u64 {
        let id = self.next_request;
        self.next_request += 2;
        id
    }

    /// True once the peer's GOAWAY arrived: no new requests should start.
    pub fn going_away(&self) -> bool {
        self.goaway_received
    }

    /// Checks the Request ID of a request of the peer's (6.4.2.1): the
    /// right parity and never seen before.
    pub fn peer_request(&mut self, id: u64) -> Result<Admission, Close> {
        let invalid = |reason| Close::new(code::INVALID_REQUEST_ID, reason);
        if id & 1 != self.role.peer().parity() {
            return Err(invalid("request ID with the wrong parity"));
        }
        let Some(next) = id.checked_add(2) else {
            return Err(invalid("request ID without a next one"));
        };
        // The gap the ID lies in: up to it if it is ahead of all seen, and
        // empty if it is the next one.
        let gap = if id >= self.peer_next {
            let start = std::mem::replace(&mut self.peer_next, next);
            Some((start, id))
        } else {
            let before = self.peer_gaps.range(..=id).next_back();
            before
                .map(|(start, end)| (*start, *end))
                .filter(|(_, end)| id < *end)
        };
        let Some((start, end)) = gap else {
            return Err(invalid("request ID used twice"));
        };
        if id < end {
            self.peer_gaps.remove(&start);
            if next < end {
                self.peer_gaps.insert(next, end);
            }
        }
        if start < id {
            self.peer_gaps.insert(start, id);
        }
        if self.peer_gaps.len() > MAX_REQUEST_GAPS {
            self.peer_gaps.pop_first();
        }
        Ok(if self.goaway_sent {
            Admission::GoingAway
        } else {
            Admission::Process
        })
    }

    /// Marks that we send GOAWAY on the control stream. False when one was
    /// already sent.
    pub fn start_goaway(&mut self) -> bool {
        !std::mem::replace(&mut self.goaway_sent, true)
    }

    /// Takes one message from the peer's control stream (6.3, 9.1, 9.2).
    pub fn control(&mut self, message: Message) -> Result<ControlEvent, Close> {
        match message {
            Message::Setup { options } if !self.setup_received => {
                self.setup_received = true;
                if self.role == Role::Client {
                    // Only a client may name a path or an authority.
                    for option in &options {
                        let wrong = match option.kind() {
                            setup_option::PATH => {
                                Close::new(code::INVALID_PATH, "PATH sent by a server")
                            }
                            setup_option::AUTHORITY => {
                                Close::new(code::INVALID_AUTHORITY, "AUTHORITY sent by a server")
                            }
                            _ => continue,
                        };
                        return Err(wrong);
                    }
                }
                Ok(ControlEvent::Setup(options))
            }
            Message::Setup { .. } => Err(Close::new(code::UNEXPECTED_MESSAGE, "second SETUP")),
            _ if !self.setup_received => Err(Close::new(
                code::UNEXPECTED_MESSAGE,
                "control stream without SETUP",
            )),
            Message::Goaway { uri, timeout } => {
                if self.goaway_received {
                    return Err(Close::new(code::UNEXPECTED_MESSAGE, "second GOAWAY"));
                }
                if self.role == Role::Server && !uri.is_empty() {
                    return Err(Close::new(
                        code::ROLE_VIOLATION,
                        "GOAWAY with a URI from a client",
                    ));
                }
                self.goaway_received = true;
                Ok(ControlEvent::Goaway(Goaway { uri, timeout }))
            }
            // From the relay above only, as often as its path changes.
            Message::Reach { .. } if self.role == Role::Server => {
                Err(Close::new(code::ROLE_VIOLATION, "REACH from a client"))
            }
            Message::Reach { core, cut_off_ms } => {
                Ok(ControlEvent::Reach(Reach { core, cut_off_ms }))
            }
            _ => Err(Close::new(
                code::UNEXPECTED_MESSAGE,
                "message not allowed on a control stream",
            )),
        }
    }

    /// Records the Track Alias of a subscription the peer accepted. We hold
    /// a track once at most, so an alias in use is another track's, and
    /// ends the session (3.1.3).
    pub fn alias_add(&mut self, alias: u64) -> Result<(), Close> {
        match self.aliases.insert(alias) {
            true => Ok(()),
            false => Err(Close::new(
                code::DUPLICATE_TRACK_ALIAS,
                "track alias already in use",
            )),
        }
    }

    pub fn alias_remove(&mut self, alias: u64) {
        self.aliases.remove(&alias);
    }
}

/// The requests this crate can make and answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Subscribe,
    PublishNamespace,
    SubscribeNamespace,
    Publish,
    SubscribeTracks,
    Fetch,
}

impl RequestKind {
    pub fn of(message: &Message) -> Option<RequestKind> {
        match message {
            Message::Subscribe { .. } => Some(RequestKind::Subscribe),
            Message::PublishNamespace { .. } => Some(RequestKind::PublishNamespace),
            Message::SubscribeNamespace { .. } => Some(RequestKind::SubscribeNamespace),
            Message::Publish { .. } => Some(RequestKind::Publish),
            Message::SubscribeTracks { .. } => Some(RequestKind::SubscribeTracks),
            Message::Fetch { .. } => Some(RequestKind::Fetch),
            _ => None,
        }
    }

    /// Checks the first message of the answer to a request: exactly one
    /// success or REQUEST_ERROR (3.1, 3.2, 3.6, 4.1, 4.2). `role` is ours.
    pub fn check_first_response(self, message: &Message, role: Role) -> Result<(), Close> {
        match (self, message) {
            (_, Message::RequestError(error)) => {
                let Some(Redirect { uri, name, .. }) = error.redirect()? else {
                    return Ok(());
                };
                if role == Role::Server && !uri.is_empty() {
                    return Err(Close::new(
                        code::ROLE_VIOLATION,
                        "REDIRECT with a URI from a client",
                    ));
                }
                let one_track = matches!(
                    self,
                    RequestKind::Subscribe | RequestKind::Publish | RequestKind::Fetch
                );
                if !one_track && !name.is_empty() {
                    return Err(Close::new(
                        code::INVALID_FIELD,
                        "REDIRECT of a namespace to a track",
                    ));
                }
                Ok(())
            }
            (RequestKind::Subscribe, Message::SubscribeOk { .. })
            | (RequestKind::Fetch, Message::RequestOk { .. }) => Ok(()),
            (
                RequestKind::PublishNamespace
                | RequestKind::SubscribeNamespace
                | RequestKind::Publish
                | RequestKind::SubscribeTracks,
                Message::RequestOk {
                    parameters,
                    properties,
                },
            ) => {
                if !properties.is_empty() {
                    return Err(Close::new(
                        code::INVALID_FIELD,
                        "track properties in REQUEST_OK",
                    ));
                }
                if parameters.largest_object.is_some() {
                    return Err(Close::new(
                        code::INVALID_PARAMETER,
                        "LARGEST_OBJECT in REQUEST_OK",
                    ));
                }
                Ok(())
            }
            _ => Err(Close::new(
                code::UNEXPECTED_MESSAGE,
                "wrong first response to a request",
            )),
        }
    }

    /// Checks a message we send after a successful first response, as the
    /// side that answered. PUBLISH_DONE for a PUBLISH comes from the side
    /// that asked, so it is not here.
    pub fn check_later_response(self, message: &Message) -> Result<(), Close> {
        match (self, message) {
            (
                RequestKind::Subscribe,
                Message::PublishDone { .. } | Message::PublishStateNotify { .. },
            )
            | (
                RequestKind::SubscribeNamespace,
                Message::Namespace { .. } | Message::NamespaceDone { .. },
            )
            | (RequestKind::SubscribeTracks, Message::PublishSkipped { .. }) => Ok(()),
            _ => Err(NOT_ON_THIS_REQUEST),
        }
    }
}

/// A message that has no place on the request stream it came on.
pub const NOT_ON_THIS_REQUEST: Close = Close::new(
    code::UNEXPECTED_MESSAGE,
    "message not allowed on this request",
);

/// True for a first namespace field the draft reserves (2.4.3): it starts
/// with a period. Requests under it are refused with DOES_NOT_EXIST unless
/// an extension defines them, and none is implemented here.
pub fn is_reserved(namespace: &crate::Namespace) -> bool {
    namespace
        .fields()
        .first()
        .is_some_and(|field| field.first() == Some(&b'.'))
}

/// Collects the bytes of a control or request stream and gives whole
/// messages back.
#[derive(Debug, Default)]
pub struct MessageBuffer {
    bytes: Vec<u8>,
    start: usize,
}

impl MessageBuffer {
    pub fn new() -> MessageBuffer {
        MessageBuffer::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
        self.bytes.extend_from_slice(bytes);
    }

    /// True when no unread byte is left: a stream may end here cleanly.
    pub fn is_empty(&self) -> bool {
        self.start == self.bytes.len()
    }

    /// The type of the next message, once its first bytes are here. On a
    /// unidirectional stream this is also the stream type (6.4.1).
    pub fn peek_type(&self) -> Option<u64> {
        varint::get(&self.bytes[self.start..]).map(|(kind, _)| kind)
    }

    /// The unread bytes, for a stream that turns out not to carry messages.
    pub fn take(&mut self) -> Vec<u8> {
        let rest = self.bytes.split_off(self.start);
        self.bytes.clear();
        self.start = 0;
        rest
    }

    /// The next whole message, or `None` when more bytes are needed. After
    /// `Error::NotImplemented` the message is still in the buffer, for
    /// [`MessageBuffer::skip`].
    pub fn pop(&mut self) -> Result<Option<Message>, Error> {
        match Message::decode(&self.bytes[self.start..]) {
            Ok((message, used)) => {
                self.start += used;
                Ok(Some(message))
            }
            Err(Error::Incomplete) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Drops the next whole message and gives the first integer of its
    /// payload, which is the Request ID in every request (6.4.2.1).
    pub fn skip(&mut self) -> Option<u64> {
        let mut reader = Reader::new(&self.bytes[self.start..]);
        let (_, payload) = Message::frame(&mut reader).ok()?;
        self.start += reader.position();
        varint::get(payload).map(|(id, _)| id)
    }
}

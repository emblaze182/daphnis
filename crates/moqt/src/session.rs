//! Session rules without I/O: what a session must remember and check,
//! whatever carries its streams (3.3, 5.1, 10.1, 10.4, 11.1).
//!
//! The session over QUIC feeds these with what arrives and acts on the
//! answers. A [`Close`] means the session ends with that code.

use crate::codec::{Error, Reader};
use crate::message::{setup_option, Message, SetupOption};
use crate::{session_error, varint};
use std::collections::{BTreeSet, HashSet};

/// Unidirectional stream type of a padding stream (11.5.1).
pub const PADDING_STREAM: u64 = 0x132B_3E28;
/// Datagram type of a padding datagram (11.5.2).
pub const PADDING_DATAGRAM: u64 = 0x132B_3E29;
/// Unidirectional stream type of a FETCH data stream (3.4).
pub const FETCH_STREAM: u64 = 0x05;

/// Request IDs seen ahead of a missing one. Streams may arrive out of
/// order, but a peer that leaves this many gaps is not counting by two.
/// A relay that sends thousands of requests at once over one link, as
/// when a link fails over, saw them arrive more than 1,024 apart;
/// a legitimate peer is never further ahead than the request streams it
/// holds open. At this bound a peer that skips an ID costs a few MB.
const MAX_REQUESTS_AHEAD: usize = 1 << 16;

/// Which side of the connection we are (10.1).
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

/// The session must end: the code and reason for closing it (3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Close {
    pub code: u64,
    pub reason: &'static str,
}

impl Close {
    pub fn violation(reason: &'static str) -> Close {
        Close {
            code: session_error::PROTOCOL_VIOLATION,
            reason,
        }
    }
}

impl From<Error> for Close {
    fn from(error: Error) -> Close {
        let reason = match &error {
            Error::Incomplete => "message cut short",
            Error::Protocol(why) | Error::KeyValue(why) => why,
            Error::UnknownMessage(_) => "unknown message type",
            Error::NotImplemented(_) => "message not expected here",
        };
        let code = match error {
            // Where such a message cannot be refused, it is a violation.
            Error::NotImplemented(_) => session_error::PROTOCOL_VIOLATION,
            other => other.session_code(),
        };
        Close { code, reason }
    }
}

/// A GOAWAY received on the control stream (10.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goaway {
    /// Where to continue; empty means the same URI.
    pub uri: Vec<u8>,
    /// Milliseconds the peer will wait; 0 means no specific time.
    pub timeout: u64,
    /// Our requests from this ID on were not processed.
    pub request_id: u64,
}

/// What a message on the peer's control stream means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    /// The peer's SETUP, with its options. Unknown options are kept, to be
    /// ignored by whoever does not know them (10.3).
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
    /// We sent GOAWAY: refuse with REQUEST_ERROR GOING_AWAY (10.4).
    GoingAway,
}

/// The state of one session.
#[derive(Debug)]
pub struct State {
    role: Role,
    next_request: u64,
    /// Every peer Request ID below this one has been seen.
    peer_floor: u64,
    /// Peer Request IDs seen above the floor.
    peer_ahead: BTreeSet<u64>,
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
            peer_floor: role.peer().parity(),
            peer_ahead: BTreeSet::new(),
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

    /// The Request ID for our next request (10.1).
    pub fn next_request_id(&mut self) -> u64 {
        let id = self.next_request;
        self.next_request += 2;
        id
    }

    /// True once the peer's GOAWAY arrived: no new requests should start.
    pub fn going_away(&self) -> bool {
        self.goaway_received
    }

    /// Checks the Request ID of a request the peer opened (10.1): the right
    /// parity and never seen before.
    pub fn peer_request(&mut self, id: u64) -> Result<Admission, Close> {
        let invalid = |reason| Close {
            code: session_error::INVALID_REQUEST_ID,
            reason,
        };
        if id & 1 != self.role.peer().parity() {
            return Err(invalid("request ID with the wrong parity"));
        }
        if id < self.peer_floor || !self.peer_ahead.insert(id) {
            return Err(invalid("request ID used twice"));
        }
        while self.peer_ahead.remove(&self.peer_floor) {
            self.peer_floor += 2;
        }
        if self.peer_ahead.len() > MAX_REQUESTS_AHEAD {
            return Err(invalid("request IDs skipped"));
        }
        Ok(if self.goaway_sent {
            Admission::GoingAway
        } else {
            Admission::Process
        })
    }

    /// Marks that we send GOAWAY on the control stream, and gives the
    /// Request ID to put in it: the smallest of the peer's not yet seen.
    /// `None` when one was already sent.
    pub fn start_goaway(&mut self) -> Option<u64> {
        if self.goaway_sent {
            return None;
        }
        self.goaway_sent = true;
        Some(self.peer_floor)
    }

    /// Takes one message from the peer's control stream (3.3, 10.3, 10.4).
    pub fn control(&mut self, message: Message) -> Result<ControlEvent, Close> {
        match message {
            Message::Setup { options } if !self.setup_received => {
                self.setup_received = true;
                if self.role == Role::Client {
                    // Only a client may name a path or an authority.
                    for option in &options {
                        match option.kind() {
                            setup_option::PATH => {
                                return Err(Close {
                                    code: session_error::INVALID_PATH,
                                    reason: "PATH sent by a server",
                                })
                            }
                            setup_option::AUTHORITY => {
                                return Err(Close {
                                    code: session_error::INVALID_AUTHORITY,
                                    reason: "AUTHORITY sent by a server",
                                })
                            }
                            _ => {}
                        }
                    }
                }
                Ok(ControlEvent::Setup(options))
            }
            Message::Setup { .. } => Err(Close::violation("second SETUP")),
            _ if !self.setup_received => Err(Close::violation("control stream without SETUP")),
            Message::Goaway {
                uri,
                timeout,
                request_id,
            } => {
                if self.goaway_received {
                    return Err(Close::violation("second GOAWAY"));
                }
                let Some(request_id) = request_id else {
                    return Err(Close::violation("GOAWAY without a request ID"));
                };
                if self.role == Role::Server && !uri.is_empty() {
                    return Err(Close::violation("GOAWAY with a URI from a client"));
                }
                if request_id & 1 != self.role.parity() {
                    return Err(Close {
                        code: session_error::INVALID_REQUEST_ID,
                        reason: "GOAWAY request ID with the wrong parity",
                    });
                }
                self.goaway_received = true;
                Ok(ControlEvent::Goaway(Goaway {
                    uri,
                    timeout,
                    request_id,
                }))
            }
            // From the relay above only, as often as its path changes.
            Message::Reach { .. } if self.role == Role::Server => {
                Err(Close::violation("REACH from a client"))
            }
            Message::Reach { core, cut_off_ms } => {
                Ok(ControlEvent::Reach(Reach { core, cut_off_ms }))
            }
            _ => Err(Close::violation("message not allowed on a control stream")),
        }
    }

    /// Records the Track Alias of a subscription the peer accepted. Two
    /// tracks on one alias end the session (11.1).
    pub fn alias_add(&mut self, alias: u64) -> Result<(), Close> {
        if self.aliases.insert(alias) {
            Ok(())
        } else {
            Err(Close {
                code: session_error::DUPLICATE_TRACK_ALIAS,
                reason: "track alias already in use",
            })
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
    /// success or REQUEST_ERROR (5.1, 6.1, 6.2).
    pub fn check_first_response(self, message: &Message) -> Result<(), Close> {
        match (self, message) {
            (_, Message::RequestError(_))
            | (RequestKind::Subscribe, Message::SubscribeOk { .. })
            | (RequestKind::Fetch, Message::FetchOk { .. }) => Ok(()),
            (
                RequestKind::PublishNamespace
                | RequestKind::SubscribeNamespace
                | RequestKind::Publish
                | RequestKind::SubscribeTracks,
                Message::RequestOk { properties, .. },
            ) => {
                if properties.is_empty() {
                    Ok(())
                } else {
                    Err(Close::violation("track properties in REQUEST_OK"))
                }
            }
            _ => Err(Close::violation("wrong first response to a request")),
        }
    }

    /// Checks a message that follows a successful first response, from the
    /// side that answered. PUBLISH_DONE for a PUBLISH comes from the side
    /// that asked, so it is not here.
    pub fn check_later_response(self, message: &Message) -> Result<(), Close> {
        match (self, message) {
            // A GOAWAY on a request stream carries no request ID (10.4).
            (
                _,
                Message::Goaway {
                    request_id: None, ..
                },
            )
            | (RequestKind::Subscribe, Message::PublishDone { .. })
            | (
                RequestKind::SubscribeNamespace,
                Message::Namespace { .. } | Message::NamespaceDone { .. },
            )
            | (RequestKind::SubscribeTracks, Message::PublishBlocked { .. }) => Ok(()),
            _ => Err(Close::violation("message not allowed on this request")),
        }
    }
}

/// True for a first namespace field the draft reserves (3.2.1): it starts
/// with a period. Requests under it are refused with DOES_NOT_EXIST unless
/// an extension defines them, and none is implemented here.
pub fn is_reserved(namespace: &crate::Namespace) -> bool {
    namespace
        .fields()
        .first()
        .is_some_and(|field| field.first() == Some(&b'.'))
}

/// The message types that open a request stream but are not decoded here
/// (TRACK_STATUS): refused with NOT_SUPPORTED, after their Request ID is
/// counted.
pub fn is_unsupported_request(kind: u64) -> bool {
    kind == 0x0D
}

/// REQUEST_UPDATE, which may follow a request on its stream (10.9).
pub const REQUEST_UPDATE: u64 = 0x02;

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
    /// unidirectional stream this is also the stream type (3.4).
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
    /// payload, which is the Request ID in every request (10.1).
    pub fn skip(&mut self) -> Option<u64> {
        let mut reader = Reader::new(&self.bytes[self.start..]);
        reader.vi64().ok()?;
        let length = usize::from(reader.u16().ok()?);
        let payload = reader.bytes(length).ok()?;
        self.start += reader.position();
        varint::get(payload).map(|(id, _)| id)
    }
}

//! MoQT wire format, pinned to `draft-ietf-moq-transport-18`.
//!
//! Sans-I/O: this crate turns bytes into messages and back, and holds the
//! session rules that need no I/O (`session`). The session over QUIC is
//! built on top of it, in `moqt-quic`. Written from the draft text, so the
//! draft section is named on each part.
//!
//! What is here: variable-length integers (1.4.1), key-value pairs (1.4.3),
//! namespaces and track names (2.4.1), control message framing (10), the
//! messages a device, a relay and telesto need for signals and voice
//! (SETUP, GOAWAY, SUBSCRIBE, SUBSCRIBE_OK, REQUEST_OK, REQUEST_ERROR,
//! PUBLISH_NAMESPACE, NAMESPACE, NAMESPACE_DONE, SUBSCRIBE_NAMESPACE,
//! PUBLISH_DONE, PUBLISH, SUBSCRIBE_TRACKS, PUBLISH_BLOCKED, FETCH,
//! FETCH_OK), object datagrams (11.3.1), subgroup streams (11.4.2) and
//! FETCH data streams (11.4.4). TRACK_STATUS and REQUEST_UPDATE are
//! recognised but not decoded, so a session can refuse them with
//! NOT_SUPPORTED instead of closing.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod codec;
pub mod data;
pub mod message;
pub mod session;
pub mod varint;

pub use codec::{Error, Reader};
pub use data::{
    FetchHeader, FetchItem, FetchObject, FetchStream, ObjectContent, ObjectDatagram,
    SubgroupHeader, SubgroupId, SubgroupObject, SubgroupReader,
};
pub use message::{
    FetchKind, Filter, KeyValue, Location, Message, Namespace, Parameters, RequestError,
    SetupOption,
};

/// The ALPN for draft 18 over native QUIC (3.1).
pub const ALPN: &[u8] = b"moqt-18";

/// Unidirectional stream type of a control stream (3.4).
pub const SETUP_STREAM: u64 = 0x2F00;

/// Session termination codes (3.5).
pub mod session_error {
    pub const NO_ERROR: u64 = 0x0;
    pub const INTERNAL_ERROR: u64 = 0x1;
    pub const UNAUTHORIZED: u64 = 0x2;
    pub const PROTOCOL_VIOLATION: u64 = 0x3;
    pub const INVALID_REQUEST_ID: u64 = 0x4;
    pub const DUPLICATE_TRACK_ALIAS: u64 = 0x5;
    pub const KEY_VALUE_FORMATTING_ERROR: u64 = 0x6;
    pub const INVALID_PATH: u64 = 0x8;
    pub const GOAWAY_TIMEOUT: u64 = 0x10;
    pub const CONTROL_MESSAGE_TIMEOUT: u64 = 0x11;
    pub const DATA_STREAM_TIMEOUT: u64 = 0x12;
    pub const INVALID_AUTHORITY: u64 = 0x19;
}

/// REQUEST_ERROR codes (15.10.2).
pub mod request_error {
    pub const INTERNAL_ERROR: u64 = 0x0;
    pub const UNAUTHORIZED: u64 = 0x1;
    pub const TIMEOUT: u64 = 0x2;
    pub const NOT_SUPPORTED: u64 = 0x3;
    pub const GOING_AWAY: u64 = 0x6;
    pub const EXCESSIVE_LOAD: u64 = 0x9;
    pub const DOES_NOT_EXIST: u64 = 0x10;
    pub const INVALID_RANGE: u64 = 0x11;
    pub const DUPLICATE_SUBSCRIPTION: u64 = 0x19;
    pub const UNINTERESTED: u64 = 0x20;
    pub const PREFIX_OVERLAP: u64 = 0x30;
    pub const UNSUPPORTED_EXTENSION: u64 = 0x33;
}

/// PUBLISH_DONE status codes (15.10.3).
pub mod publish_done {
    pub const INTERNAL_ERROR: u64 = 0x0;
    pub const UNAUTHORIZED: u64 = 0x1;
    pub const TRACK_ENDED: u64 = 0x2;
    pub const SUBSCRIPTION_ENDED: u64 = 0x3;
    pub const GOING_AWAY: u64 = 0x4;
    pub const TOO_FAR_BEHIND: u64 = 0x5;
    pub const UPDATE_FAILED: u64 = 0x8;
}

/// Stream reset codes (3.3.3).
pub mod reset {
    pub const INTERNAL_ERROR: u32 = 0x0;
    pub const CANCELLED: u32 = 0x1;
    pub const DELIVERY_TIMEOUT: u32 = 0x2;
    pub const SESSION_CLOSED: u32 = 0x3;
    pub const GOING_AWAY: u32 = 0x4;
    pub const TOO_FAR_BEHIND: u32 = 0x5;
}

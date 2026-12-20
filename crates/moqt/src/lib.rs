//! MoQT wire format, pinned to `draft-ietf-moq-transport-23`.
//!
//! Sans-I/O: this crate turns bytes into messages and back, and holds the
//! session rules that need no I/O (`session`). The session over QUIC is
//! built on top of it, in `moqt-quic`. Written from the draft text, so the
//! draft section is named on each part.
//!
//! What is here: variable-length integers (8.1), key-value pairs (8.3),
//! namespaces and track names (8.7), control message framing (9), every
//! control message but TRACK_STATUS, object datagrams (11.2), subgroup
//! streams (11.3) and FETCH data streams (11.4). TRACK_STATUS is recognised
//! but not decoded, so a session can refuse it with NOT_SUPPORTED instead
//! of closing. Range filters (3.3.2) are read past and only marked: they
//! are refused too.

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
    FetchHeader, FetchItem, FetchObject, FetchStream, Missing, ObjectContent, ObjectDatagram,
    SubgroupHeader, SubgroupId, SubgroupObject, SubgroupReader,
};
pub use message::{
    Filter, KeyValue, Location, Message, Namespace, Parameters, RequestError, SetupOption,
};

/// The ALPN for draft 23 over native QUIC (6.2).
pub const ALPN: &[u8] = b"moqt-23";

/// Unidirectional stream type of a control stream (6.4.1).
pub const SETUP_STREAM: u64 = 0x2F00;

/// Session termination codes (12.2).
pub mod session_error {
    pub const NO_ERROR: u64 = 0x0;
    pub const INTERNAL_ERROR: u64 = 0x1;
    pub const UNAUTHORIZED: u64 = 0x2;
    pub const PROTOCOL_VIOLATION: u64 = 0x3;
    pub const INVALID_REQUEST_ID: u64 = 0x4;
    pub const DUPLICATE_TRACK_ALIAS: u64 = 0x5;
    pub const MALFORMED_KEY_VALUE: u64 = 0x6;
    pub const INVALID_PATH: u64 = 0x8;
    pub const GOAWAY_TIMEOUT: u64 = 0x10;
    pub const CONTROL_MESSAGE_TIMEOUT: u64 = 0x11;
    pub const DATA_STREAM_TIMEOUT: u64 = 0x12;
    pub const INVALID_AUTHORITY: u64 = 0x19;
    pub const INVALID_STREAM_HEADER: u64 = 0x200;
    pub const MALFORMED_OBJECT: u64 = 0x201;
    pub const INVALID_OBJECT_STATUS: u64 = 0x202;
    pub const TRUNCATED_OBJECT: u64 = 0x203;
    pub const MALFORMED_MESSAGE: u64 = 0x300;
    pub const INVALID_FIELD: u64 = 0x301;
    pub const INVALID_TRACK_NAMESPACE: u64 = 0x302;
    pub const UNEXPECTED_MESSAGE: u64 = 0x303;
    pub const ROLE_VIOLATION: u64 = 0x304;
    pub const INVALID_PARAMETER: u64 = 0x305;
    pub const CLOSED_CONTROL_STREAM: u64 = 0x306;
    pub const DELTA_ENCODING_OVERFLOW: u64 = 0x400;
    pub const FIELD_LENGTH_EXCEEDED: u64 = 0x401;
}

/// REQUEST_ERROR codes (12.3, 16.12.2).
pub mod request_error {
    pub const INTERNAL_ERROR: u64 = 0x0;
    pub const UNAUTHORIZED: u64 = 0x1;
    pub const TIMEOUT: u64 = 0x2;
    pub const NOT_SUPPORTED: u64 = 0x3;
    pub const GOING_AWAY: u64 = 0x6;
    pub const EXCESSIVE_LOAD: u64 = 0x9;
    pub const UNAVAILABLE: u64 = 0xA;
    pub const DOES_NOT_EXIST: u64 = 0x10;
    pub const INVALID_RANGE: u64 = 0x11;
    pub const UNINTERESTED: u64 = 0x20;
    pub const UNSUPPORTED_EXTENSION: u64 = 0x33;
    pub const REDIRECT: u64 = 0x34;
    pub const INVALID_FILTER: u64 = 0x36;
}

/// PUBLISH_DONE status codes (12.4).
pub mod publish_done {
    pub const INTERNAL_ERROR: u64 = 0x0;
    pub const UNAUTHORIZED: u64 = 0x1;
    pub const TRACK_ENDED: u64 = 0x2;
    pub const GOING_AWAY: u64 = 0x4;
    pub const TOO_FAR_BEHIND: u64 = 0x5;
    pub const UPDATE_FAILED: u64 = 0x8;
}

/// Stream reset codes (12.5).
pub mod reset {
    pub const INTERNAL_ERROR: u32 = 0x0;
    pub const CANCELLED: u32 = 0x1;
    pub const DELIVERY_TIMEOUT: u32 = 0x2;
    pub const SESSION_CLOSED: u32 = 0x3;
    pub const GOING_AWAY: u32 = 0x4;
    pub const TOO_FAR_BEHIND: u32 = 0x5;
}

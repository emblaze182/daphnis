//! Reading helpers and the error type shared by messages and data.

use crate::{session_error, varint};
use std::fmt;

/// Why bytes could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// More bytes are needed. On a stream, wait for them; inside a message
    /// whose length is known, this becomes a protocol violation.
    Incomplete,
    /// The peer broke a rule of the draft: close the session with
    /// PROTOCOL_VIOLATION.
    Protocol(&'static str),
    /// A key-value pair did not match its type (1.4.3).
    KeyValue(&'static str),
    /// A control message type the draft does not define (10): close.
    UnknownMessage(u64),
    /// A message the draft defines but this crate does not decode. A request
    /// of this kind can be refused with NOT_SUPPORTED.
    NotImplemented(u64),
}

impl Error {
    /// The session termination code to close with (3.5).
    pub fn session_code(&self) -> u64 {
        match self {
            Error::KeyValue(_) => session_error::KEY_VALUE_FORMATTING_ERROR,
            Error::NotImplemented(_) => session_error::INTERNAL_ERROR,
            _ => session_error::PROTOCOL_VIOLATION,
        }
    }

    /// Inside a length-bounded field, running out of bytes is the peer's
    /// error, not a reason to wait.
    pub(crate) fn bounded(self) -> Error {
        match self {
            Error::Incomplete => Error::Protocol("field runs past its length"),
            other => other,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Incomplete => write!(f, "incomplete"),
            Error::Protocol(why) => write!(f, "protocol violation: {why}"),
            Error::KeyValue(why) => write!(f, "key-value formatting error: {why}"),
            Error::UnknownMessage(kind) => write!(f, "unknown message type {kind:#x}"),
            Error::NotImplemented(kind) => write!(f, "message type {kind:#x} not supported"),
        }
    }
}

impl std::error::Error for Error {}

/// A cursor over received bytes.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Reader { input, position: 0 }
    }

    /// Bytes read so far.
    pub fn position(&self) -> usize {
        self.position
    }

    pub fn is_empty(&self) -> bool {
        self.position == self.input.len()
    }

    pub fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    pub fn vi64(&mut self) -> Result<u64, Error> {
        let (value, used) = varint::get(&self.input[self.position..]).ok_or(Error::Incomplete)?;
        self.position += used;
        Ok(value)
    }

    /// A vi64 that must fit a length in memory.
    pub fn length(&mut self) -> Result<usize, Error> {
        usize::try_from(self.vi64()?).map_err(|_| Error::Protocol("length too large"))
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        let byte = *self.input.get(self.position).ok_or(Error::Incomplete)?;
        self.position += 1;
        Ok(byte)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(count).ok_or(Error::Incomplete)?;
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(Error::Incomplete)?;
        self.position = end;
        Ok(bytes)
    }

    /// A vi64 length followed by that many bytes.
    pub fn prefixed(&mut self) -> Result<&'a [u8], Error> {
        let count = self.length()?;
        self.bytes(count)
    }

    /// Everything not yet read.
    pub fn rest(&mut self) -> &'a [u8] {
        let rest = &self.input[self.position..];
        self.position = self.input.len();
        rest
    }
}

/// Appends a vi64 length and the bytes.
pub(crate) fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    varint::put(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

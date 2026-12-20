//! Reading helpers and the error type shared by messages and data.

use crate::{session_error, varint};
use std::fmt;

/// Why bytes could not be read, or a value not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// More bytes are needed. On a stream, wait for them; inside a message
    /// whose length is known, this becomes a protocol violation.
    Incomplete,
    /// A rule of the draft is broken: whoever receives this closes the
    /// session with this code (12.2).
    Protocol(u64, &'static str),
    /// A request the draft defines but this crate does not decode: refused
    /// with NOT_SUPPORTED.
    NotImplemented(u64),
}

impl Error {
    /// Inside a length-bounded field, running out of bytes is the peer's
    /// error, not a reason to wait: the session is closed with `code`.
    pub(crate) fn bounded(self, code: u64) -> Error {
        match self {
            Error::Incomplete => Error::Protocol(code, "field runs past its length"),
            other => other,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Incomplete => write!(f, "incomplete"),
            Error::Protocol(code, why) => write!(f, "protocol error {code:#x}: {why}"),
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
        usize::try_from(self.vi64()?)
            .map_err(|_| Error::Protocol(session_error::FIELD_LENGTH_EXCEEDED, "length too large"))
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        let byte = *self.input.get(self.position).ok_or(Error::Incomplete)?;
        self.position += 1;
        Ok(byte)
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

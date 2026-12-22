//! Objects on subgroup streams (11.3): reading and writing.

use crate::{code, poll_once, Error, Shared, READ_CHUNK};
use moqt::session::Close;
use moqt::{reset, session_error, SubgroupHeader, SubgroupObject, SubgroupReader};
use quinn::{RecvStream, SendStream};
use std::sync::Arc;

/// The largest object taken from a subgroup stream. A larger one stops the
/// stream, not the session.
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024;

pub(crate) fn write_error(error: quinn::WriteError) -> Error {
    match error {
        quinn::WriteError::Stopped(code) => Error::Reset(code.into_inner()),
        quinn::WriteError::ConnectionLost(error) => Error::Closed(error.to_string()),
        other => Error::Closed(other.to_string()),
    }
}

/// A subgroup stream the peer opened, after its header.
pub struct SubgroupStream {
    shared: Arc<Shared>,
    pub header: SubgroupHeader,
    recv: RecvStream,
    reader: SubgroupReader,
    buffer: Vec<u8>,
    start: usize,
}

/// One object read from a subgroup stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received<'a> {
    pub object: SubgroupObject<'a>,
    /// The object as it was sent. A relay passes these bytes on unchanged,
    /// as nothing in them depends on the session.
    pub raw: &'a [u8],
}

impl SubgroupStream {
    pub(crate) fn new(
        shared: Arc<Shared>,
        header: SubgroupHeader,
        recv: RecvStream,
        buffer: Vec<u8>,
    ) -> SubgroupStream {
        SubgroupStream {
            shared,
            header,
            recv,
            reader: SubgroupReader::new(header),
            buffer,
            start: 0,
        }
    }

    /// The next object, or `None` when the stream ended with all its
    /// objects. `Error::Reset` means the sender gave the stream up.
    pub async fn next(&mut self) -> Result<Option<Received<'_>>, Error> {
        let used = loop {
            // Find the object's length first, so the borrow of the buffer
            // can end before more bytes are read.
            match self.reader.clone().next(&self.buffer[self.start..]) {
                Ok((_, used)) => break used,
                Err(moqt::Error::Incomplete) => {}
                Err(error) => return Err(self.shared.close(error.into())),
            }
            if self.start > 0 {
                self.buffer.drain(..self.start);
                self.start = 0;
            }
            if self.buffer.len() > MAX_OBJECT_BYTES {
                let _ = self.recv.stop(code(u64::from(reset::INTERNAL_ERROR)));
                return Err(Error::TooLarge);
            }
            match self.recv.read_chunk(READ_CHUNK, true).await {
                Ok(Some(chunk)) => self.buffer.extend_from_slice(&chunk.bytes),
                Ok(None) if self.buffer.is_empty() => return Ok(None),
                Ok(None) => {
                    return Err(self.shared.close(Close::new(
                        session_error::TRUNCATED_OBJECT,
                        "stream ended inside an object",
                    )))
                }
                Err(quinn::ReadError::Reset(code)) => return Err(Error::Reset(code.into_inner())),
                Err(_) => return Err(self.shared.lost()),
            }
        };
        let raw = &self.buffer[self.start..self.start + used];
        self.start += used;
        let (object, _) = self.reader.next(raw).map_err(Error::Wire)?;
        Ok(Some(Received { object, raw }))
    }

    /// Tells the sender this subgroup is no longer wanted (11.3.2).
    pub fn stop(mut self, error_code: u32) {
        let _ = self.recv.stop(code(u64::from(error_code)));
    }
}

/// A subgroup stream we opened. Dropped before [`SubgroupWriter::finish`] it
/// is reset: ended there, the receiver would take it for whole, or for one
/// that breaks the protocol inside its header or an object.
pub struct SubgroupWriter {
    send: SendStream,
    ended: bool,
    header: SubgroupHeader,
    writer: SubgroupReader,
    scratch: Vec<u8>,
}

impl SubgroupWriter {
    pub(crate) fn new(send: SendStream, header: SubgroupHeader) -> SubgroupWriter {
        SubgroupWriter {
            send,
            ended: false,
            header,
            writer: SubgroupReader::new(header),
            scratch: Vec::new(),
        }
    }

    pub(crate) async fn write_header(&mut self) -> Result<(), Error> {
        self.scratch.clear();
        self.header.encode(&mut self.scratch);
        self.send
            .write_all(&self.scratch)
            .await
            .map_err(write_error)
    }

    /// Writes the next object, waiting for the receiver if it must.
    pub async fn write(&mut self, object: &SubgroupObject<'_>) -> Result<(), Error> {
        self.scratch.clear();
        self.writer
            .write(object, &mut self.scratch)
            .map_err(Error::Wire)?;
        self.send
            .write_all(&self.scratch)
            .await
            .map_err(write_error)
    }

    /// Writes bytes that are already encoded objects, without waiting.
    /// `Ok(false)` means the receiver is too far behind to take them; part
    /// of them may be written, so the stream must then be reset.
    pub fn try_write_raw(&mut self, objects: &[u8]) -> Result<bool, Error> {
        match poll_once(self.send.write_all(objects)) {
            Some(Ok(())) => Ok(true),
            Some(Err(error)) => Err(write_error(error)),
            None => Ok(false),
        }
    }

    /// Ends the stream: every object of the subgroup was written (11.3.2).
    pub fn finish(mut self) {
        self.ended = true;
        let _ = self.send.finish();
    }

    /// Gives the stream up before all objects were written (11.3.2).
    pub fn reset(mut self, error_code: u64) {
        self.ended = true;
        let _ = self.send.reset(code(error_code));
    }
}

impl Drop for SubgroupWriter {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.send.reset(code(u64::from(reset::CANCELLED)));
        }
    }
}

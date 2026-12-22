//! FETCH (3.2, 9.11, 11.4): fetching a range of a track, and serving
//! one. The objects come on a unidirectional stream of their own, matched
//! to the request by its Request ID.

use crate::request::{Next, Stream};
use crate::stream::{write_error, MAX_OBJECT_BYTES};
use crate::{code, Error, Shared, READ_CHUNK};
use moqt::session::{Close, NOT_ON_THIS_REQUEST};
use moqt::{
    reset, session_error, FetchHeader, FetchItem, FetchStream, KeyValue, Location, Parameters,
};
use quinn::{RecvStream, SendStream};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

/// A FETCH data stream as it arrived, after its header: the stream and the
/// bytes already read past the header.
pub(crate) type FetchData = (RecvStream, Vec<u8>);

/// Whether a FETCH's parameters ask for groups counting down (9.19.8).
pub(crate) fn descending(parameters: &Parameters) -> bool {
    parameters.group_order == Some(2)
}

/// A FETCH we sent and the publisher accepted. Dropping it cancels the
/// fetch.
pub struct Fetch {
    /// The largest object there was when it is in the range asked for: the
    /// answer ends there, and not at the end asked for (3.2).
    pub largest: Option<Location>,
    pub properties: Vec<KeyValue>,
    pub(crate) descending: bool,
    pub(crate) shared: Arc<Shared>,
    pub(crate) _expected: Expected,
    pub(crate) stream: Stream,
    pub(crate) data: Data,
}

pub(crate) enum Data {
    Waiting(oneshot::Receiver<FetchData>),
    Open {
        recv: RecvStream,
        buffer: Vec<u8>,
        start: usize,
        reader: FetchStream,
    },
    Done,
}

impl Fetch {
    /// The next object or end of range, in the order asked for, or `None`
    /// when the publisher has sent everything. `Error::Reset` means it gave
    /// the stream up, `Error::Cancelled` that it cancelled the request.
    pub async fn next(&mut self) -> Result<Option<FetchItem<'_>>, Error> {
        if let Data::Waiting(waiting) = &mut self.data {
            let mut request_open = true;
            let (recv, buffer) = loop {
                tokio::select! {
                    data = &mut *waiting => break data.map_err(|_| self.shared.lost())?,
                    // Once the request side has ended, only this tells
                    // that the session is over: the data stream's sender
                    // lives as long as this fetch does.
                    _ = self.shared.connection.closed(), if !request_open => {
                        return Err(self.shared.lost())
                    }
                    next = self.stream.next(), if request_open => match next? {
                        // The publisher may end its side of the request
                        // once it has answered; the objects still come.
                        Next::End => request_open = false,
                        Next::Reset => return Err(Error::Cancelled),
                        Next::Message(_) | Next::Unsupported => {
                            return Err(self.shared.close(NOT_ON_THIS_REQUEST))
                        }
                    },
                }
            };
            self.data = Data::Open {
                recv,
                buffer,
                start: 0,
                reader: FetchStream::new(self.descending),
            };
        }
        let Data::Open {
            recv,
            buffer,
            start,
            reader,
        } = &mut self.data
        else {
            return Ok(None);
        };
        let used = loop {
            match reader.clone().next(&buffer[*start..]) {
                Ok((_, used)) => break used,
                Err(moqt::Error::Incomplete) => {}
                Err(error) => return Err(self.shared.close(error.into())),
            }
            if *start > 0 {
                buffer.drain(..*start);
                *start = 0;
            }
            if buffer.len() > MAX_OBJECT_BYTES {
                let _ = recv.stop(code(u64::from(reset::INTERNAL_ERROR)));
                return Err(Error::TooLarge);
            }
            match recv.read_chunk(READ_CHUNK, true).await {
                Ok(Some(chunk)) => buffer.extend_from_slice(&chunk.bytes),
                Ok(None) if buffer.is_empty() => {
                    self.data = Data::Done;
                    self.stream.finish();
                    return Ok(None);
                }
                Ok(None) => {
                    return Err(self.shared.close(Close::new(
                        session_error::TRUNCATED_OBJECT,
                        "fetch stream ended inside an object",
                    )))
                }
                Err(quinn::ReadError::Reset(code)) => return Err(Error::Reset(code.into_inner())),
                Err(_) => return Err(self.shared.lost()),
            }
        };
        let Data::Open {
            buffer,
            start,
            reader,
            ..
        } = &mut self.data
        else {
            unreachable!("open above");
        };
        let raw = &buffer[*start..*start + used];
        *start += used;
        let (item, _) = reader.next(raw).map_err(Error::Wire)?;
        Ok(Some(item))
    }
}

/// A FETCH of ours whose data stream may come: known to the session until
/// this is dropped, also when the FETCH is given up before its answer.
pub(crate) struct Expected {
    pub(crate) shared: Arc<Shared>,
    pub(crate) request_id: u64,
}

impl Drop for Expected {
    fn drop(&mut self) {
        self.shared.fetches().remove(&self.request_id);
    }
}

impl Drop for Fetch {
    fn drop(&mut self) {
        if let Data::Open { recv, .. } = &mut self.data {
            let _ = recv.stop(code(u64::from(reset::CANCELLED)));
        }
    }
}

/// A FETCH we answer: FETCH_OK is sent, and the objects go on the data
/// stream. Dropping it before [`FetchWriter::finish`] resets both streams,
/// so the requester knows the answer is cut short.
pub struct FetchWriter {
    pub(crate) send: SendStream,
    pub(crate) writer: FetchStream,
    /// The item being written, and how much of it is written.
    pub(crate) scratch: Vec<u8>,
    pub(crate) written: usize,
    pub(crate) stream: Stream,
    pub(crate) finished: bool,
    pub(crate) patience: Option<Duration>,
}

impl FetchWriter {
    pub(crate) async fn open(
        shared: &Arc<Shared>,
        request_id: u64,
        descending: bool,
        stream: Stream,
    ) -> Result<FetchWriter, Error> {
        let mut send = shared
            .connection
            .open_uni()
            .await
            .map_err(|_| shared.lost())?;
        let mut head = Vec::with_capacity(16);
        FetchHeader { request_id }.encode(&mut head);
        send.write_all(&head).await.map_err(write_error)?;
        Ok(FetchWriter {
            send,
            writer: FetchStream::new(descending),
            scratch: Vec::new(),
            written: 0,
            stream,
            finished: false,
            patience: None,
        })
    }

    /// Gives up on a requester that takes nothing written for this long:
    /// the stream is reset with TOO_FAR_BEHIND and the write fails with
    /// `Error::Stalled`. Without it, a write waits as long as it must.
    pub fn set_patience(&mut self, patience: Duration) {
        self.patience = Some(patience);
    }

    /// Writes the next object or end of range, waiting for the requester
    /// if it must. `Error::Reset` means it no longer wants the rest.
    pub async fn write(&mut self, item: &FetchItem<'_>) -> Result<(), Error> {
        self.start(item)?;
        while !self.write_started(Duration::MAX).await? {}
        Ok(())
    }

    /// Takes the next object or end of range to write, in parts, with
    /// [`FetchWriter::write_started`]. A part of the item before not yet
    /// written is dropped, so the stream would be broken: finish one
    /// first.
    pub fn start(&mut self, item: &FetchItem<'_>) -> Result<(), Error> {
        self.scratch.clear();
        self.written = 0;
        self.writer
            .write(item, &mut self.scratch)
            .map_err(Error::Wire)
    }

    /// Writes the item started, as fast as the requester takes it. True
    /// once it is all written; false when the requester took nothing for
    /// `wait`, with the rest left for another call. The patience counts
    /// too: a requester that takes nothing for that long is given up.
    pub async fn write_started(&mut self, wait: Duration) -> Result<bool, Error> {
        let patience = self.patience.unwrap_or(Duration::MAX);
        while self.written < self.scratch.len() {
            let write = self.send.write(&self.scratch[self.written..]);
            match tokio::time::timeout(wait.min(patience), write).await {
                Ok(Ok(bytes)) => self.written += bytes,
                Ok(Err(error)) => return Err(write_error(error)),
                Err(_) if wait < patience => return Ok(false),
                Err(_) => return Err(self.stalled()),
            }
        }
        Ok(true)
    }

    /// Waits until the requester takes more of the item started, writing
    /// only one byte of it, so that nothing more goes out meanwhile. The
    /// patience counts as in [`FetchWriter::write_started`].
    pub async fn wait_for_room(&mut self) -> Result<(), Error> {
        let Some(next) = self.scratch.get(self.written..=self.written) else {
            return Ok(());
        };
        let write = self.send.write(next);
        let patience = self.patience.unwrap_or(Duration::MAX);
        match tokio::time::timeout(patience, write).await {
            Ok(Ok(bytes)) => {
                self.written += bytes;
                Ok(())
            }
            Ok(Err(error)) => Err(write_error(error)),
            Err(_) => Err(self.stalled()),
        }
    }

    /// Waits until the requester no longer wants the rest, or the session
    /// is over: for while there is nothing to write.
    pub async fn cancelled(&self) {
        let _ = self.send.stopped().await;
    }

    /// Gives the requester up: the stream is reset with TOO_FAR_BEHIND.
    fn stalled(&mut self) -> Error {
        self.finished = true;
        let _ = self.send.reset(code(u64::from(reset::TOO_FAR_BEHIND)));
        Error::Stalled
    }

    /// Ends the answer: everything in the range was written.
    pub fn finish(mut self) {
        self.finished = true;
        let _ = self.send.finish();
        self.stream.finish();
    }
}

impl Drop for FetchWriter {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.send.reset(code(u64::from(reset::CANCELLED)));
        }
    }
}

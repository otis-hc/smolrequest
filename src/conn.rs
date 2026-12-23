use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

use crate::connect::Stream;
use crate::error::{Protocol, timed_out};
use crate::http1::{self, Head};

const READ_SIZE: usize = 16_384;
/// Bounds each write by the idle timeout separately, so a large body on a
/// slow link does not trip it.
const WRITE_SLICE: usize = 65_536;

/// Where a connection is in a response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyState {
    Length(u64),
    Close,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    /// The trailer section, with the bytes of it read so far.
    Trailers(usize),
    Done,
}

/// Bounds each wait by an idle timeout and by a request's deadline.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Deadline {
    pub(crate) idle: Option<Duration>,
    pub(crate) at: Option<Instant>,
}

impl Deadline {
    fn until(&self) -> Option<Instant> {
        let idle = self.idle.and_then(|t| Instant::now().checked_add(t));
        match (idle, self.at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub(crate) async fn timed<T>(&self, fut: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        bounded(self.until(), fut).await
    }

    /// Bounds a wait on the caller, such as for a streamed body's next
    /// chunk, by the request's deadline only.
    #[cfg(feature = "stream")]
    pub(crate) async fn by_deadline<T>(&self, fut: impl Future<Output = T>) -> io::Result<T> {
        bounded(self.at, async { Ok(fut.await) }).await
    }
}

async fn bounded<T>(
    until: Option<Instant>,
    fut: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match until {
        None => fut.await,
        Some(until) => tokio::time::timeout_at(until, fut)
            .await
            .unwrap_or_else(|_| Err(timed_out())),
    }
}

/// A buffered HTTP/1 connection. Every read and write is bounded by the
/// idle timeout and by the request's deadline.
#[derive(Debug)]
pub(crate) struct Conn {
    stream: Stream,
    buf: BytesMut,
    remote: Option<SocketAddr>,
    timing: Deadline,
    received: bool,
    #[cfg(feature = "__tls")]
    tls_info: Option<crate::tls::TlsInfo>,
}

impl Conn {
    pub(crate) fn new(
        stream: Stream,
        remote: Option<SocketAddr>,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Self {
            stream,
            buf: BytesMut::new(),
            remote,
            timing: Deadline {
                idle: idle_timeout,
                at: None,
            },
            received: false,
            #[cfg(feature = "__tls")]
            tls_info: None,
        }
    }

    #[cfg(feature = "__tls")]
    pub(crate) fn with_tls_info(mut self, info: Option<crate::tls::TlsInfo>) -> Self {
        self.tls_info = info;
        self
    }

    #[cfg(feature = "__tls")]
    pub(crate) const fn tls_info(&self) -> Option<&crate::tls::TlsInfo> {
        self.tls_info.as_ref()
    }

    /// Readies the connection for a new request.
    pub(crate) const fn start(&mut self, deadline: Option<Instant>) {
        self.timing.at = deadline;
        self.received = false;
    }

    pub(crate) const fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }

    /// The stream, if nothing beyond what was parsed has arrived.
    pub(crate) fn into_stream(self) -> Option<Stream> {
        self.buf.is_empty().then_some(self.stream)
    }

    /// Whether any byte arrived since [`Conn::start`].
    pub(crate) const fn received(&self) -> bool {
        self.received
    }

    /// Whether the connection can carry another request: nothing is left
    /// over from the last one.
    pub(crate) fn is_clean(&self) -> bool {
        self.buf.is_empty()
    }

    /// Whether an idle connection is still open and silent, without waiting.
    pub(crate) fn is_open(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let mut byte = [0_u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        Pin::new(&mut self.stream)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        self.buf.reserve(READ_SIZE);
        let n = self
            .timing
            .timed(self.stream.read_buf(&mut self.buf))
            .await?;
        self.received |= n > 0;
        Ok(n)
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        for slice in data.chunks(WRITE_SLICE) {
            self.timing.timed(self.stream.write_all(slice)).await?;
        }
        self.timing.timed(self.stream.flush()).await
    }

    /// Writes a body of unknown length with chunked framing (RFC 9112,
    /// section 7.1).
    #[cfg(feature = "stream")]
    pub(crate) async fn write_chunked(
        &mut self,
        mut body: crate::body::BoxStream,
    ) -> io::Result<()> {
        loop {
            let next = std::future::poll_fn(|cx| body.as_mut().poll_next(cx));
            let Some(chunk) = self.timing.by_deadline(next).await? else {
                break;
            };
            let chunk = chunk.map_err(io::Error::other)?;
            if chunk.is_empty() {
                continue;
            }
            let mut framed = format!("{:x}\r\n", chunk.len()).into_bytes();
            framed.reserve(chunk.len().saturating_add(2));
            framed.extend_from_slice(&chunk);
            framed.extend_from_slice(b"\r\n");
            self.write_all(&framed).await?;
        }
        self.write_all(b"0\r\n\r\n").await
    }

    pub(crate) async fn read_head(&mut self, max_headers: usize) -> io::Result<Head> {
        let mut scanned = 0;
        loop {
            if let Some(at) = self
                .buf
                .get(scanned..)
                .and_then(|b| http1::find(b, b"\r\n\r\n"))
            {
                let end = scanned.saturating_add(at).saturating_add(4);
                if end > http1::MAX_HEAD {
                    return Err(Protocol::HeadTooLarge.into());
                }
                let head = self.buf.split_to(end);
                return Ok(http1::parse_head(&head, max_headers)?);
            }
            if self.buf.len() >= http1::MAX_HEAD {
                return Err(Protocol::HeadTooLarge.into());
            }
            scanned = self.buf.len().saturating_sub(3);
            if self.read_more().await? == 0 {
                return Err(Protocol::Incomplete.into());
            }
        }
    }

    /// Reads a CRLF-terminated line of at most `max` bytes, CRLF excluded.
    async fn read_line(&mut self, max: usize) -> io::Result<Bytes> {
        let mut scanned = 0;
        loop {
            if let Some(at) = self
                .buf
                .get(scanned..)
                .and_then(|b| http1::find(b, b"\r\n"))
            {
                let end = scanned.saturating_add(at);
                if end > max {
                    return Err(Protocol::LineTooLong.into());
                }
                let line = self.buf.split_to(end).freeze();
                self.buf.advance(2);
                if line.iter().any(|&b| b == b'\r' || b == b'\n') {
                    return Err(Protocol::HeaderLine.into());
                }
                return Ok(line);
            }
            // The line's CR may be buffered while its LF has yet to arrive.
            if self.buf.len() > max.saturating_add(1) {
                return Err(Protocol::LineTooLong.into());
            }
            scanned = self.buf.len().saturating_sub(1);
            if self.read_more().await? == 0 {
                return Err(Protocol::Incomplete.into());
            }
        }
    }

    /// Up to `n` bytes, at least one.
    async fn take(&mut self, n: u64) -> io::Result<(Bytes, u64)> {
        if self.buf.is_empty() && self.read_more().await? == 0 {
            return Err(Protocol::Incomplete.into());
        }
        let len = usize::try_from(n).unwrap_or(usize::MAX).min(self.buf.len());
        let left = n.saturating_sub(u64::try_from(len).unwrap_or(u64::MAX));
        Ok((self.buf.split_to(len).freeze(), left))
    }

    /// The next piece of the body, or `None` once `state` is `Done`. If
    /// dropped before it completes, the next call goes on from there.
    pub(crate) async fn read_body(&mut self, state: &mut BodyState) -> io::Result<Option<Bytes>> {
        loop {
            match *state {
                BodyState::Done | BodyState::Length(0) => {
                    *state = BodyState::Done;
                    return Ok(None);
                }
                BodyState::Length(n) => {
                    let (bytes, left) = self.take(n).await?;
                    *state = BodyState::Length(left);
                    return Ok(Some(bytes));
                }
                BodyState::Close => {
                    if self.buf.is_empty() && self.read_more().await? == 0 {
                        *state = BodyState::Done;
                        return Ok(None);
                    }
                    return Ok(Some(self.buf.split().freeze()));
                }
                BodyState::ChunkSize => {
                    let line = self.read_line(http1::MAX_CHUNK_LINE).await?;
                    *state = match http1::parse_chunk_size(&line)? {
                        0 => BodyState::Trailers(0),
                        n => BodyState::ChunkData(n),
                    };
                }
                BodyState::Trailers(read) => {
                    let line = self.read_line(http1::MAX_TRAILERS).await?;
                    if line.is_empty() {
                        *state = BodyState::Done;
                        continue;
                    }
                    let read = read.saturating_add(line.len());
                    if read > http1::MAX_TRAILERS || http1::parse_field(&line).is_err() {
                        return Err(Protocol::Trailers.into());
                    }
                    *state = BodyState::Trailers(read);
                }
                BodyState::ChunkData(n) => {
                    let (bytes, left) = self.take(n).await?;
                    *state = if left == 0 {
                        BodyState::ChunkEnd
                    } else {
                        BodyState::ChunkData(left)
                    };
                    return Ok(Some(bytes));
                }
                BodyState::ChunkEnd => {
                    self.read_line(0).await.map_err(|e| {
                        if e.kind() == io::ErrorKind::InvalidData {
                            Protocol::ChunkEnd.into()
                        } else {
                            e
                        }
                    })?;
                    *state = BodyState::ChunkSize;
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use tokio::net::UnixStream;

    use super::*;

    #[test]
    fn chunk_crlf_may_arrive_split() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            let mut conn = Conn::new(Stream::Unix(ours), None, None);
            let data: Vec<u8> = (0..rand::random_range(1..4096))
                .map(|_| rand::random())
                .collect();
            let mut wire = format!("{:x}\r\n", data.len()).into_bytes();
            wire.extend_from_slice(&data);
            wire.push(b'\r');
            theirs.write_all(&wire).await.unwrap();

            let mut state = BodyState::ChunkSize;
            let mut got = Vec::new();
            while got.len() < data.len() {
                let chunk = conn.read_body(&mut state).await.unwrap().unwrap();
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, data);
            let writer = tokio::spawn(async move { theirs.write_all(b"\n0\r\n\r\n").await });
            assert!(conn.read_body(&mut state).await.unwrap().is_none());
            writer.await.unwrap().unwrap();
            assert_eq!(state, BodyState::Done);
        });
    }
}

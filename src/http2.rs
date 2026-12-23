//! HTTP/2 (RFC 9113) through the `h2` crate. One connection per origin
//! carries every request to it; it lives in a task of its own until the
//! pool drops the last handle to it.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::header::{self, HeaderMap, HeaderName};

use crate::body::Payload;
use crate::conn::Deadline;
use crate::connect::Stream;
use crate::http1;

#[derive(Debug, Clone, Default)]
pub(crate) struct Config {
    pub(crate) prior_knowledge: bool,
    pub(crate) initial_stream_window_size: Option<u32>,
    pub(crate) initial_connection_window_size: Option<u32>,
    pub(crate) max_frame_size: Option<u32>,
    pub(crate) max_header_list_size: Option<u32>,
}

impl Config {
    /// Checks the settings' ranges (RFC 9113, section 6.5.2); h2 panics on a
    /// frame size outside its range.
    pub(crate) fn validate(&self) -> crate::Result<()> {
        const MAX_WINDOW: u32 = (1 << 31) - 1;
        const FRAME: std::ops::RangeInclusive<u32> = (1 << 14)..=(1 << 24) - 1;
        let windows = [
            self.initial_stream_window_size,
            self.initial_connection_window_size,
        ];
        if windows.into_iter().flatten().any(|w| w > MAX_WINDOW) {
            return Err(crate::Error::builder("HTTP/2 window size above 2^31 - 1"));
        }
        if self
            .max_frame_size
            .is_some_and(|size| !FRAME.contains(&size))
        {
            return Err(crate::Error::builder(
                "HTTP/2 max frame size outside 2^14 ..= 2^24 - 1",
            ));
        }
        Ok(())
    }
}

/// A shared HTTP/2 connection.
#[derive(Debug, Clone)]
pub(crate) struct H2 {
    pub(crate) sender: SendRequest<Bytes>,
    pub(crate) remote: Option<SocketAddr>,
    #[cfg(feature = "__tls")]
    pub(crate) tls_info: Option<crate::tls::TlsInfo>,
}

pub(crate) async fn handshake(
    stream: Stream,
    config: &Config,
) -> Result<SendRequest<Bytes>, h2::Error> {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .max_header_list_size(config.max_header_list_size.unwrap_or(MAX_HEADER_LIST));
    if let Some(size) = config.initial_stream_window_size {
        builder.initial_window_size(size);
    }
    if let Some(size) = config.initial_connection_window_size {
        builder.initial_connection_window_size(size);
    }
    if let Some(size) = config.max_frame_size {
        builder.max_frame_size(size);
    }
    let (sender, connection) = builder.handshake(stream).await?;
    tokio::spawn(async move { connection.await.ok() });
    Ok(sender)
}

/// As HTTP/1.1's limit on a response head.
const MAX_HEADER_LIST: u32 = 65_536;

/// Removes headers HTTP/2 forbids (RFC 9113, section 8.2.2).
pub(crate) fn strip_for_h2(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(name);
    }
    if headers
        .get_all(header::TE)
        .iter()
        .any(|te| !te.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        headers.remove(header::TE);
    }
}

pub(crate) async fn ready(sender: &mut SendRequest<Bytes>, deadline: &Deadline) -> io::Result<()> {
    deadline
        .timed(async { poll_fn(|cx| sender.poll_ready(cx)).await.map_err(h2_io) })
        .await
}

pub(crate) async fn send(
    sender: &mut SendRequest<Bytes>,
    request: http::Request<()>,
    payload: Option<Payload>,
    deadline: &Deadline,
    max_headers: usize,
) -> Result<(http::response::Parts, RecvStream), crate::Error> {
    ready(sender, deadline).await.map_err(request_error)?;
    let empty = match &payload {
        None => true,
        Some(Payload::Bytes(b)) => b.is_empty(),
        #[cfg(feature = "stream")]
        Some(Payload::Stream(_)) => false,
    };
    let (response, mut body) = sender
        .send_request(request, empty)
        .map_err(crate::Error::request)?;
    // If the server closed the stream, the response below is its early answer
    // (RFC 9113, section 8.1), or the reason, which decides on a retry.
    if let Some(payload) = payload.filter(|_| !empty)
        && let Err(e) = send_body(&mut body, payload, deadline).await
        && (e.is_body() || e.is_timeout())
    {
        return Err(e);
    }
    let response = deadline
        .timed(async { response.await.map_err(h2_io) })
        .await
        .map_err(request_error)?;
    let (parts, recv) = response.into_parts();
    if parts.headers.len() > max_headers {
        return Err(crate::Error::request(io::Error::from(
            crate::error::Protocol::TooManyHeaders,
        )));
    }
    Ok((parts, recv))
}

async fn send_body(
    stream: &mut SendStream<Bytes>,
    payload: Payload,
    deadline: &Deadline,
) -> crate::Result<()> {
    match payload {
        Payload::Bytes(bytes) => send_data(stream, bytes, true, deadline).await,
        #[cfg(feature = "stream")]
        Payload::Stream(mut body) => {
            while let Some(chunk) = deadline
                .by_deadline(poll_fn(|cx| body.as_mut().poll_next(cx)))
                .await
                .map_err(crate::Error::request)?
            {
                let chunk = chunk.map_err(crate::Error::body)?;
                send_data(stream, chunk, false, deadline).await?;
            }
            stream
                .send_data(Bytes::new(), true)
                .map_err(crate::Error::request)
        }
    }
}

/// Sends `data` as flow control allows.
async fn send_data(
    stream: &mut SendStream<Bytes>,
    mut data: Bytes,
    end: bool,
    deadline: &Deadline,
) -> crate::Result<()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let granted = deadline
            .timed(async {
                poll_fn(|cx| stream.poll_capacity(cx)).await.map_or_else(
                    || Err(io::ErrorKind::BrokenPipe.into()),
                    |granted| granted.map_err(h2_io),
                )
            })
            .await
            .map_err(request_error)?;
        let chunk = data.split_to(granted.min(data.len()));
        stream
            .send_data(chunk, end && data.is_empty())
            .map_err(crate::Error::request)?;
    }
    Ok(())
}

fn h2_io(e: h2::Error) -> io::Error {
    io::Error::other(e)
}

/// Unwraps an `h2::Error` so it is the error's source, where retry
/// classification looks for it: `io::Error::source` skips its payload.
fn request_error(e: io::Error) -> crate::Error {
    match e.downcast::<h2::Error>() {
        Ok(e) => crate::Error::request(e),
        Err(e) => crate::Error::request(e),
    }
}

/// Whether the connection broke, rather than the server refusing the request.
pub(crate) fn connection_lost(e: &crate::Error) -> bool {
    std::error::Error::source(e)
        .and_then(|e| e.downcast_ref::<h2::Error>())
        .and_then(h2::Error::get_io)
        .is_some_and(|io| io.kind() != io::ErrorKind::TimedOut)
}

/// A response body on a stream.
#[derive(Debug)]
pub(crate) struct H2Body {
    recv: RecvStream,
    deadline: Deadline,
}

impl H2Body {
    pub(crate) const fn new(recv: RecvStream, deadline: Deadline) -> Self {
        Self { recv, deadline }
    }

    pub(crate) async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            let recv = &mut self.recv;
            let data = self
                .deadline
                .timed(async { recv.data().await.transpose().map_err(h2_io) })
                .await?;
            let Some(data) = data else {
                return Ok(None);
            };
            recv.flow_control()
                .release_capacity(data.len())
                .map_err(h2_io)?;
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }
}

/// The response's `Content-Length`, if it has exactly one valid value; h2
/// checks the body against it.
pub(crate) fn content_length(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let first = values.next()?;
    values
        .next()
        .is_none()
        .then(|| http1::parse_decimal(first.as_bytes()))
        .flatten()
}

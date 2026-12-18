use std::fmt;
use std::net::SocketAddr;
#[cfg(feature = "stream")]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "stream")]
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::{Extensions, HeaderMap, StatusCode, Version};
#[cfg(feature = "json")]
use serde::de::DeserializeOwned;
use url::Url;

#[cfg(feature = "stream")]
use crate::body::BoxStream;
use crate::body::Payload;
use crate::conn::{BodyState, Conn};
use crate::error::Protocol;
#[cfg(feature = "http2")]
use crate::http2::H2Body;
use crate::pool::{Key, Pool};
use crate::{Body, Error};

/// The most `Response::bytes` reserves before the body arrives.
const MAX_PREALLOC: usize = 1 << 20;

/// A response to a submitted [`Request`](crate::Request).
pub struct Response {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    url: Box<Url>,
    remote_addr: Option<SocketAddr>,
    extensions: Extensions,
    content_length: Option<u64>,
    max_body: usize,
    body: ResponseBody,
}

enum ResponseBody {
    Done,
    Buffered(Bytes),
    Conn(Box<ConnBody>),
    #[cfg(feature = "http2")]
    H2(Box<H2Body>),
    /// The mutex is only reached through `get_mut`; it keeps `Response` `Sync`.
    #[cfg(feature = "stream")]
    Stream(std::sync::Mutex<BoxStream>),
}

/// Where a response's body comes from.
pub(crate) enum Source {
    Conn(Box<ConnBody>),
    #[cfg(feature = "http2")]
    H2(H2Body),
}

/// A body still on the wire. The connection goes back to the pool only if
/// the body is read to its end and nothing follows it.
pub(crate) struct ConnBody {
    pub(crate) conn: Conn,
    pub(crate) state: BodyState,
    pub(crate) reuse: Option<(Arc<Pool>, Key)>,
}

impl ConnBody {
    pub(crate) fn release(self) {
        if let Some((pool, key)) = self.reuse
            && self.state == BodyState::Done
            && self.conn.is_clean()
        {
            pool.put(key, self.conn);
        }
    }
}

pub(crate) struct Parts {
    pub(crate) status: StatusCode,
    pub(crate) version: Version,
    pub(crate) headers: HeaderMap,
    pub(crate) url: Url,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) extensions: Extensions,
    pub(crate) content_length: Option<u64>,
    pub(crate) max_body: usize,
}

impl Response {
    pub(crate) fn new(parts: Parts, source: Source) -> Self {
        let body = match source {
            Source::Conn(body) if body.state == BodyState::Done => {
                body.release();
                ResponseBody::Done
            }
            Source::Conn(body) => ResponseBody::Conn(body),
            #[cfg(feature = "http2")]
            Source::H2(body) => ResponseBody::H2(Box::new(body)),
        };
        Self {
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            url: Box::new(parts.url),
            remote_addr: parts.remote_addr,
            extensions: parts.extensions,
            content_length: parts.content_length,
            max_body: parts.max_body,
            body,
        }
    }

    /// Gets the status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Gets the HTTP version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Gets the headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Gets a mutable reference to the headers.
    pub const fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// Gets the body's length, if `Content-Length` gave it or there is none.
    #[must_use]
    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// Gets the final URL, after any redirects.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Gets the remote address the response came from.
    #[must_use]
    pub const fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    /// Gets the extensions.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Gets a mutable reference to the extensions.
    pub const fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    /// Reads the next piece of the body, `None` at its end. Unlike
    /// [`Response::bytes`], this has no size limit.
    ///
    /// # Errors
    ///
    /// If the body is malformed, the connection fails or a timeout elapses.
    pub async fn chunk(&mut self) -> crate::Result<Option<Bytes>> {
        let read = match &mut self.body {
            ResponseBody::Done => return Ok(None),
            ResponseBody::Buffered(bytes) => {
                let bytes = std::mem::take(bytes);
                self.body = ResponseBody::Done;
                return Ok((!bytes.is_empty()).then_some(bytes));
            }
            ResponseBody::Conn(body) => body
                .conn
                .read_body(&mut body.state)
                .await
                .map_err(Error::body),
            #[cfg(feature = "http2")]
            ResponseBody::H2(body) => body.chunk().await.map_err(Error::body),
            #[cfg(feature = "stream")]
            ResponseBody::Stream(stream) => {
                let stream = stream
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
                    .await
                    .transpose()
                    .map_err(Error::body)
            }
        };
        match read {
            Ok(Some(bytes)) => Ok(Some(bytes)),
            Ok(None) => {
                if let ResponseBody::Conn(body) =
                    std::mem::replace(&mut self.body, ResponseBody::Done)
                {
                    body.release();
                }
                Ok(None)
            }
            Err(e) => {
                self.body = ResponseBody::Done;
                Err(e.with_url((*self.url).clone()))
            }
        }
    }

    /// Streams the body. Like [`Response::chunk`], it has no size limit.
    #[cfg(feature = "stream")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
    pub fn bytes_stream(self) -> impl futures_core::Stream<Item = crate::Result<Bytes>> {
        BytesStream {
            next: Some(Box::pin(next_chunk(self))),
        }
    }

    /// Reads the whole body.
    ///
    /// # Errors
    ///
    /// As [`Response::chunk`], and if the body exceeds the client's
    /// [`max_response_body_size`](crate::ClientBuilder::max_response_body_size).
    pub async fn bytes(self) -> crate::Result<Bytes> {
        self.bytes_after(Bytes::new()).await
    }

    /// As [`Response::bytes`], for a body whose first bytes, `read`, were
    /// taken already; they count towards the limit.
    pub(crate) async fn bytes_after(mut self, mut read: Bytes) -> crate::Result<Bytes> {
        let capacity = match self.content_length.map(usize::try_from) {
            // Trusted only as far as the bytes that arrive: a server cannot
            // make the client reserve the whole limit with one header.
            Some(Ok(len)) if len <= self.max_body => len.min(MAX_PREALLOC),
            Some(_) => return Err(self.too_large()),
            None => 0,
        };
        let mut all = BytesMut::new();
        loop {
            let chunk = if read.is_empty() {
                match self.chunk().await? {
                    Some(chunk) => chunk,
                    None => break,
                }
            } else {
                std::mem::take(&mut read)
            };
            if chunk.len() > self.max_body.saturating_sub(all.len()) {
                return Err(self.too_large());
            }
            if all.is_empty() {
                all.reserve(capacity.max(chunk.len()));
            }
            all.extend_from_slice(&chunk);
        }
        Ok(all.freeze())
    }

    fn too_large(&self) -> Error {
        Error::body(Protocol::BodyTooLarge).with_url((*self.url).clone())
    }

    /// Reads the whole body as UTF-8 text, replacing invalid sequences with
    /// U+FFFD.
    ///
    /// # Errors
    ///
    /// As [`Response::bytes`].
    pub async fn text(self) -> crate::Result<String> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads the whole body as JSON.
    ///
    /// # Errors
    ///
    /// As [`Response::bytes`], and if the body is not valid JSON for `T`.
    #[cfg(feature = "json")]
    #[cfg_attr(docsrs, doc(cfg(feature = "json")))]
    pub async fn json<T: DeserializeOwned>(self) -> crate::Result<T> {
        let url = (*self.url).clone();
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| Error::decode(e).with_url(url))
    }

    /// Turns a 4xx or 5xx response into an error.
    ///
    /// # Errors
    ///
    /// If the status is a client or server error.
    pub fn error_for_status(self) -> crate::Result<Self> {
        self.error_for_status_ref()?;
        Ok(self)
    }

    /// Turns a 4xx or 5xx response into an error, by reference.
    ///
    /// # Errors
    ///
    /// If the status is a client or server error.
    pub fn error_for_status_ref(&self) -> crate::Result<&Self> {
        if self.status.is_client_error() || self.status.is_server_error() {
            Err(Error::status_code((*self.url).clone(), self.status))
        } else {
            Ok(self)
        }
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("url", &crate::util::redacted(&self.url).as_str())
            .field("status", &self.status)
            .field("headers", &crate::util::HeaderNames(&self.headers))
            .finish_non_exhaustive()
    }
}

/// The URL `Response::url` reports for a response built from an
/// `http::Response`.
#[derive(Debug, Clone)]
struct ResponseUrl(Url);

/// Extension trait for `http::response::Builder`, to set the URL of a
/// [`Response`] made from an `http::Response`.
pub trait ResponseBuilderExt {
    /// Sets the URL the response reports.
    #[must_use]
    fn url(self, url: Url) -> Self;
}

impl ResponseBuilderExt for http::response::Builder {
    fn url(self, url: Url) -> Self {
        self.extension(ResponseUrl(url))
    }
}

#[allow(clippy::expect_used, reason = "a constant, valid URL")]
fn placeholder_url() -> Url {
    Url::parse("http://no.url.provided.local").expect("valid URL")
}

impl<T: Into<Body>> From<http::Response<T>> for Response {
    fn from(response: http::Response<T>) -> Self {
        let (mut parts, body) = response.into_parts();
        let body: Body = body.into();
        let content_length = body.len();
        let body = match body.into_payload() {
            Payload::Bytes(bytes) => ResponseBody::Buffered(bytes),
            #[cfg(feature = "stream")]
            Payload::Stream(stream) => ResponseBody::Stream(stream.into()),
        };
        let url = parts
            .extensions
            .remove::<ResponseUrl>()
            .map_or_else(placeholder_url, |u| u.0);
        Self {
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            url: Box::new(url),
            remote_addr: None,
            extensions: parts.extensions,
            content_length,
            max_body: usize::MAX,
            body,
        }
    }
}

#[cfg(feature = "stream")]
type NextChunk = Pin<Box<dyn Future<Output = (Response, crate::Result<Option<Bytes>>)> + Send>>;

#[cfg(feature = "stream")]
async fn next_chunk(mut response: Response) -> (Response, crate::Result<Option<Bytes>>) {
    let chunk = response.chunk().await;
    (response, chunk)
}

/// One boxed future per chunk, so that the stream owns the response
/// without pin projection.
#[cfg(feature = "stream")]
struct BytesStream {
    next: Option<NextChunk>,
}

#[cfg(feature = "stream")]
impl futures_core::Stream for BytesStream {
    type Item = crate::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let Some(next) = self.next.as_mut() else {
            return Poll::Ready(None);
        };
        let (response, chunk) = std::task::ready!(next.as_mut().poll(cx));
        self.next = match &chunk {
            Ok(Some(_)) => Some(Box::pin(next_chunk(response))),
            Ok(None) | Err(_) => None,
        };
        Poll::Ready(chunk.transpose())
    }
}

/// Streams a response into a request body, as when proxying.
#[cfg(feature = "stream")]
#[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
impl From<Response> for Body {
    fn from(response: Response) -> Self {
        Self::wrap_stream(response.bytes_stream())
    }
}

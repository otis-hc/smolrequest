use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, mem};

use bytes::{Buf, Bytes};
use http::{Extensions, HeaderMap, StatusCode, Version};
#[cfg(feature = "json")]
use serde::de::DeserializeOwned;
use tokio::runtime::Runtime;
use url::Url;

use super::wait;
use crate::{Body, Error};

/// A response to a submitted [`Request`](crate::Request). Its body can be
/// read through [`Read`].
pub struct Response {
    inner: crate::Response,
    rt: Option<Arc<Runtime>>,
    timeout: Option<Duration>,
    pending: Bytes,
}

impl Response {
    pub(super) const fn new(
        inner: crate::Response,
        rt: Option<Arc<Runtime>>,
        timeout: Option<Duration>,
    ) -> Self {
        Self {
            inner,
            rt,
            timeout,
            pending: Bytes::new(),
        }
    }

    /// Gets the status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.inner.status()
    }

    /// Gets the HTTP version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.inner.version()
    }

    /// Gets the headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }

    /// Gets a mutable reference to the headers.
    pub const fn headers_mut(&mut self) -> &mut HeaderMap {
        self.inner.headers_mut()
    }

    /// Gets the body's length, if `Content-Length` gave it or there is none.
    #[must_use]
    pub const fn content_length(&self) -> Option<u64> {
        self.inner.content_length()
    }

    /// Gets the final URL, after any redirects.
    #[must_use]
    pub fn url(&self) -> &Url {
        self.inner.url()
    }

    /// Gets the remote address the response came from.
    #[must_use]
    pub const fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    /// Gets the extensions.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        self.inner.extensions()
    }

    /// Gets a mutable reference to the extensions.
    pub const fn extensions_mut(&mut self) -> &mut Extensions {
        self.inner.extensions_mut()
    }

    fn chunk(&mut self) -> crate::Result<Option<Bytes>> {
        if !self.pending.is_empty() {
            return Ok(Some(mem::take(&mut self.pending)));
        }
        wait(
            self.rt.as_deref(),
            self.timeout,
            Error::body,
            self.inner.chunk(),
        )
    }

    /// Reads the whole body.
    ///
    /// # Errors
    ///
    /// As [`crate::Response::bytes`], and if the timeout elapses.
    pub fn bytes(mut self) -> crate::Result<Bytes> {
        let pending = mem::take(&mut self.pending);
        wait(
            self.rt.as_deref(),
            self.timeout,
            Error::body,
            self.inner.bytes_after(pending),
        )
    }

    /// Reads the whole body as UTF-8 text, replacing invalid sequences with
    /// U+FFFD.
    ///
    /// # Errors
    ///
    /// As [`Response::bytes`].
    pub fn text(self) -> crate::Result<String> {
        Ok(String::from_utf8_lossy(&self.bytes()?).into_owned())
    }

    /// Reads the whole body as JSON.
    ///
    /// # Errors
    ///
    /// As [`Response::bytes`], and if the body is not valid JSON for `T`.
    #[cfg(feature = "json")]
    #[cfg_attr(docsrs, doc(cfg(feature = "json")))]
    pub fn json<T: DeserializeOwned>(self) -> crate::Result<T> {
        let url = self.url().clone();
        serde_json::from_slice(&self.bytes()?).map_err(|e| Error::decode(e).with_url(url))
    }

    /// Copies the rest of the body into `w`, returning the bytes copied.
    ///
    /// # Errors
    ///
    /// If reading the body or writing to `w` fails.
    pub fn copy_to<W: Write + ?Sized>(&mut self, w: &mut W) -> crate::Result<u64> {
        let mut copied = 0_u64;
        while let Some(chunk) = self.chunk()? {
            w.write_all(&chunk).map_err(Error::body)?;
            copied = copied.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
        Ok(copied)
    }

    /// Turns a 4xx or 5xx response into an error.
    ///
    /// # Errors
    ///
    /// If the status is a client or server error.
    pub fn error_for_status(self) -> crate::Result<Self> {
        self.inner.error_for_status_ref()?;
        Ok(self)
    }

    /// Turns a 4xx or 5xx response into an error, by reference.
    ///
    /// # Errors
    ///
    /// If the status is a client or server error.
    pub fn error_for_status_ref(&self) -> crate::Result<&Self> {
        self.inner.error_for_status_ref()?;
        Ok(self)
    }
}

impl Read for Response {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            match self.chunk().map_err(io::Error::other)? {
                Some(chunk) => self.pending = chunk,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.pending.len());
        self.pending
            .copy_to_slice(buf.get_mut(..n).unwrap_or_default());
        Ok(n)
    }
}

impl<T: Into<Body>> From<http::Response<T>> for Response {
    fn from(response: http::Response<T>) -> Self {
        Self::new(crate::Response::from(response), None, None)
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

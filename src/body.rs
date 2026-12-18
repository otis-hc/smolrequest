use std::fmt;
#[cfg(feature = "stream")]
use std::pin::Pin;
#[cfg(feature = "stream")]
use std::sync::{Mutex, PoisonError};
#[cfg(feature = "stream")]
use std::task::{Context, Poll};

use bytes::Bytes;
#[cfg(feature = "stream")]
use futures_core::{Stream, TryStream};

#[cfg(feature = "stream")]
use crate::error::BoxError;

/// A request body: bytes in memory or, with the `stream` feature, a stream.
#[derive(Default)]
pub struct Body {
    inner: Inner,
}

#[cfg(feature = "stream")]
pub(crate) type BoxStream = Pin<Box<dyn Stream<Item = Result<Bytes, BoxError>> + Send>>;

enum Inner {
    Bytes(Bytes),
    /// Locked only through `get_mut`; the mutex just makes `Body` `Sync`.
    #[cfg(feature = "stream")]
    Stream(Mutex<BoxStream>),
}

impl Default for Inner {
    fn default() -> Self {
        Self::Bytes(Bytes::new())
    }
}

/// A body ready to send.
pub(crate) enum Payload {
    Bytes(Bytes),
    #[cfg(feature = "stream")]
    Stream(BoxStream),
}

impl Body {
    /// Returns the body's bytes, or `None` for a stream.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Bytes(bytes) => Some(bytes),
            #[cfg(feature = "stream")]
            Inner::Stream(_) => None,
        }
    }

    /// Sends a stream as the body: chunked over HTTP/1.1, so with no
    /// `Content-Length`. A request with one is never retried, and a
    /// redirect that would resend it is returned instead of followed.
    #[cfg(feature = "stream")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
    pub fn wrap_stream<S>(stream: S) -> Self
    where
        S: TryStream + Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        Bytes: From<S::Ok>,
    {
        let stream: BoxStream = Box::pin(MapOk(Box::pin(stream)));
        Self {
            inner: Inner::Stream(Mutex::new(stream)),
        }
    }

    #[cfg_attr(
        not(feature = "stream"),
        expect(clippy::unnecessary_wraps, reason = "None for streamed bodies")
    )]
    pub(crate) fn try_clone(&self) -> Option<Self> {
        match &self.inner {
            Inner::Bytes(bytes) => Some(bytes.clone().into()),
            #[cfg(feature = "stream")]
            Inner::Stream(_) => None,
        }
    }

    /// The length, if known before sending.
    pub(crate) fn len(&self) -> Option<u64> {
        self.as_bytes().and_then(|b| u64::try_from(b.len()).ok())
    }

    pub(crate) fn into_payload(self) -> Payload {
        match self.inner {
            Inner::Bytes(bytes) => Payload::Bytes(bytes),
            #[cfg(feature = "stream")]
            Inner::Stream(stream) => {
                Payload::Stream(stream.into_inner().unwrap_or_else(PoisonError::into_inner))
            }
        }
    }
}

#[cfg(feature = "stream")]
struct MapOk<S: TryStream>(Pin<Box<S>>);

#[cfg(feature = "stream")]
impl<S> Stream for MapOk<S>
where
    S: TryStream,
    S::Error: Into<BoxError>,
    Bytes: From<S::Ok>,
{
    type Item = Result<Bytes, BoxError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0
            .as_mut()
            .try_poll_next(cx)
            .map(|item| item.map(|r| r.map(Bytes::from).map_err(Into::into)))
    }
}

impl From<Bytes> for Body {
    fn from(bytes: Bytes) -> Self {
        Self {
            inner: Inner::Bytes(bytes),
        }
    }
}

impl From<Vec<u8>> for Body {
    fn from(vec: Vec<u8>) -> Self {
        Bytes::from(vec).into()
    }
}

impl From<&'static [u8]> for Body {
    fn from(s: &'static [u8]) -> Self {
        Bytes::from_static(s).into()
    }
}

impl From<String> for Body {
    fn from(s: String) -> Self {
        Bytes::from(s).into()
    }
}

impl From<&'static str> for Body {
    fn from(s: &'static str) -> Self {
        s.as_bytes().into()
    }
}

// The contents may be secret, so only the length is shown.
impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            Inner::Bytes(bytes) => f.debug_struct("Body").field("len", &bytes.len()).finish(),
            #[cfg(feature = "stream")]
            Inner::Stream(_) => f.write_str("Body(streamed)"),
        }
    }
}

use std::error::Error as StdError;
use std::{fmt, io};

use http::StatusCode;
use url::Url;

use crate::util::redacted;

/// A `Result` alias where the `Err` case is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// The errors that may occur when processing a request.
///
/// Its `Display` and `Debug` output mask any username and password in the
/// URL.
pub struct Error {
    inner: Box<Inner>,
}

struct Inner {
    kind: Kind,
    source: Option<BoxError>,
    url: Option<Url>,
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Builder,
    Request,
    Connect,
    Dns,
    Redirect,
    Status(StatusCode),
    Body,
    Decode,
}

impl Error {
    fn new(kind: Kind, source: Option<BoxError>) -> Self {
        Self {
            inner: Box::new(Inner {
                kind,
                source,
                url: None,
            }),
        }
    }

    pub(crate) fn builder<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Builder, Some(e.into()))
    }

    pub(crate) fn request<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Request, Some(e.into()))
    }

    pub(crate) fn connect<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Connect, Some(e.into()))
    }

    pub(crate) fn dns<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Dns, Some(e.into()))
    }

    pub(crate) fn redirect<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Redirect, Some(e.into()))
    }

    pub(crate) fn body<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Body, Some(e.into()))
    }

    #[cfg_attr(not(feature = "json"), allow(dead_code, reason = "used by json only"))]
    pub(crate) fn decode<E: Into<BoxError>>(e: E) -> Self {
        Self::new(Kind::Decode, Some(e.into()))
    }

    pub(crate) fn status_code(url: Url, status: StatusCode) -> Self {
        Self::new(Kind::Status(status), None).with_url(url)
    }

    pub(crate) fn bad_scheme(url: Url) -> Self {
        Self::builder("URL scheme is not allowed").with_url(url)
    }

    /// Returns the URL related to this error, if any.
    #[must_use]
    pub fn url(&self) -> Option<&Url> {
        self.inner.url.as_ref()
    }

    /// Returns a mutable reference to the URL related to this error, for
    /// example to strip sensitive parts before logging it.
    pub fn url_mut(&mut self) -> Option<&mut Url> {
        self.inner.url.as_mut()
    }

    /// Adds a URL related to this error, replacing any existing one.
    #[must_use]
    pub fn with_url(mut self, url: Url) -> Self {
        self.inner.url = Some(url);
        self
    }

    /// Strips the related URL from this error, for example when it holds
    /// secrets.
    #[must_use]
    pub fn without_url(mut self) -> Self {
        self.inner.url = None;
        self
    }

    /// Returns true if the error is from a type builder.
    #[must_use]
    pub const fn is_builder(&self) -> bool {
        matches!(self.inner.kind, Kind::Builder)
    }

    /// Returns true if the error is from a redirect policy.
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        matches!(self.inner.kind, Kind::Redirect)
    }

    /// Returns true if the error is from `Response::error_for_status`.
    #[must_use]
    pub const fn is_status(&self) -> bool {
        matches!(self.inner.kind, Kind::Status(_))
    }

    /// Returns true if the error is related to a timeout.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        let mut source = self.source();
        while let Some(err) = source {
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::TimedOut)
            {
                return true;
            }
            source = err.source();
        }
        false
    }

    /// Returns true if the error is related to the request.
    #[must_use]
    pub const fn is_request(&self) -> bool {
        matches!(self.inner.kind, Kind::Request)
    }

    /// Returns true if the error is related to connecting, name resolution
    /// included.
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        matches!(self.inner.kind, Kind::Connect | Kind::Dns)
    }

    /// Returns true if the error is related to name resolution.
    #[must_use]
    pub const fn is_dns(&self) -> bool {
        matches!(self.inner.kind, Kind::Dns)
    }

    /// Returns true if the error is related to the request or response body.
    #[must_use]
    pub const fn is_body(&self) -> bool {
        matches!(self.inner.kind, Kind::Body)
    }

    /// Returns true if the error is related to decoding the response's body.
    #[must_use]
    pub const fn is_decode(&self) -> bool {
        matches!(self.inner.kind, Kind::Decode)
    }

    /// Returns true if the error is related to upgrading the connection.
    /// Upgrades are not supported, so this is always false.
    #[must_use]
    pub const fn is_upgrade(&self) -> bool {
        false
    }

    /// Returns the status code, if the error was generated from a response.
    #[must_use]
    pub const fn status(&self) -> Option<StatusCode> {
        match self.inner.kind {
            Kind::Status(code) => Some(code),
            _ => None,
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("smolrequest::Error");
        s.field("kind", &self.inner.kind);
        if let Some(url) = &self.inner.url {
            s.field("url", &redacted(url).as_str());
        }
        if let Some(source) = &self.inner.source {
            s.field("source", source);
        }
        s.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.kind {
            Kind::Builder => f.write_str("builder error")?,
            Kind::Request => f.write_str("error sending request")?,
            Kind::Connect => f.write_str("error connecting")?,
            Kind::Dns => f.write_str("error resolving host")?,
            Kind::Redirect => f.write_str("error following redirect")?,
            Kind::Body => f.write_str("request or response body error")?,
            Kind::Decode => f.write_str("error decoding response body")?,
            Kind::Status(code) => {
                let class = if code.is_client_error() {
                    "client"
                } else {
                    "server"
                };
                write!(f, "HTTP status {class} error ({code})")?;
            }
        }
        if let Some(url) = &self.inner.url {
            write!(f, " for url ({})", redacted(url))?;
        }
        Ok(())
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        let source: &(dyn StdError + 'static) = self.inner.source.as_deref()?;
        Some(source)
    }
}

/// HTTP/1.1 framing violations, all fatal to the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Incomplete,
    HeadTooLarge,
    TooManyHeaders,
    StatusLine,
    HeaderLine,
    LineTooLong,
    ContentLength,
    TransferEncoding,
    ConflictingFraming,
    UnexpectedBody,
    ChunkSize,
    ChunkEnd,
    Trailers,
    TooManyInterim,
    SwitchingProtocols,
    BodyTooLarge,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "connection closed before the message completed",
            Self::HeadTooLarge => "response head too large",
            Self::TooManyHeaders => "too many response headers",
            Self::StatusLine => "invalid status line",
            Self::HeaderLine => "invalid header line",
            Self::LineTooLong => "line too long",
            Self::ContentLength => "invalid Content-Length",
            Self::TransferEncoding => "unsupported Transfer-Encoding",
            Self::ConflictingFraming => "both Content-Length and Transfer-Encoding",
            Self::UnexpectedBody => "Content-Length or Transfer-Encoding on a 1xx or 204 response",
            Self::ChunkSize => "invalid chunk size line",
            Self::ChunkEnd => "chunk not terminated by CRLF",
            Self::Trailers => "invalid or too large trailers",
            Self::TooManyInterim => "too many interim (1xx) responses",
            Self::SwitchingProtocols => "unrequested protocol switch",
            Self::BodyTooLarge => "response body exceeds the size limit",
        })
    }
}

impl StdError for Protocol {}

impl From<Protocol> for io::Error {
    fn from(p: Protocol) -> Self {
        Self::new(io::ErrorKind::InvalidData, p)
    }
}

pub(crate) fn timed_out() -> io::Error {
    io::ErrorKind::TimedOut.into()
}

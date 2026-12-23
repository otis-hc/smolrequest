//! Redirect handling.
//!
//! By default a [`Client`](crate::Client) follows up to 10 redirects. Apart
//! from the [`Policy`], every redirect is checked against these rules, which
//! no policy can turn off:
//!
//! - Only `http` and `https` targets are followed.
//! - An `https` request is never redirected to `http`.
//! - A redirect to another origin (scheme, host or port) drops the
//!   `Authorization`, `Cookie`, `Proxy-Authorization` and `WWW-Authenticate`
//!   headers, any header whose value is marked
//!   [sensitive](crate::header::HeaderValue::set_sensitive), and an explicit
//!   `Host`.

use std::error::Error as StdError;
use std::fmt;

use http::header::{self, HeaderMap, HeaderName};
use http::{Method, StatusCode};
use url::Url;

use crate::error::BoxError;
use crate::util;

/// A policy deciding how to handle redirects.
///
/// The default is [`Policy::limited(10)`](Policy::limited).
pub struct Policy {
    inner: PolicyKind,
}

type Custom = dyn Fn(Attempt<'_>) -> Action + Send + Sync + 'static;

enum PolicyKind {
    Custom(Box<Custom>),
    Limit(usize),
    None,
}

/// A type that holds information on the next request and previous requests
/// in a redirect chain.
pub struct Attempt<'a> {
    status: StatusCode,
    next: &'a Url,
    previous: &'a [Url],
}

/// An action to perform when a redirect status code is found.
#[derive(Debug)]
pub struct Action {
    inner: ActionKind,
}

#[derive(Debug)]
pub(crate) enum ActionKind {
    Follow,
    Stop,
    Error(BoxError),
}

impl Policy {
    /// Creates a policy with a maximum number of redirects.
    ///
    /// An error is returned if the maximum is exceeded.
    #[must_use]
    pub const fn limited(max: usize) -> Self {
        Self {
            inner: PolicyKind::Limit(max),
        }
    }

    /// Creates a policy that does not follow any redirect.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            inner: PolicyKind::None,
        }
    }

    /// Creates a custom policy from a closure.
    ///
    /// # Example
    ///
    /// ```
    /// # fn run() -> Result<(), smolrequest::Error> {
    /// use smolrequest::redirect;
    ///
    /// let custom = redirect::Policy::custom(|attempt| {
    ///     if attempt.previous().len() > 5 {
    ///         attempt.error("too many redirects")
    ///     } else if attempt.url().host_str() == Some("example.org") {
    ///         attempt.stop()
    ///     } else {
    ///         attempt.follow()
    ///     }
    /// });
    /// let client = smolrequest::Client::builder().redirect(custom).build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn custom<T>(policy: T) -> Self
    where
        T: Fn(Attempt<'_>) -> Action + Send + Sync + 'static,
    {
        Self {
            inner: PolicyKind::Custom(Box::new(policy)),
        }
    }

    /// Applies this policy to an [`Attempt`], so that a custom policy can
    /// wrap another one.
    #[must_use]
    pub fn redirect(&self, attempt: Attempt<'_>) -> Action {
        match &self.inner {
            PolicyKind::Custom(custom) => custom(attempt),
            // `previous` starts with the original URL, which is no redirect.
            PolicyKind::Limit(max) if attempt.previous.len() > *max => {
                attempt.error(TooManyRedirects)
            }
            PolicyKind::Limit(_) => attempt.follow(),
            PolicyKind::None => attempt.stop(),
        }
    }

    pub(crate) fn check(&self, status: StatusCode, next: &Url, previous: &[Url]) -> ActionKind {
        self.redirect(Attempt {
            status,
            next,
            previous,
        })
        .inner
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::limited(10)
    }
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner {
            PolicyKind::Custom(_) => f.write_str("Policy::Custom"),
            PolicyKind::Limit(max) => write!(f, "Policy::Limit({max})"),
            PolicyKind::None => f.write_str("Policy::None"),
        }
    }
}

impl Attempt<'_> {
    /// The status code of the redirect response.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// The URL the redirect points to.
    #[must_use]
    pub const fn url(&self) -> &Url {
        self.next
    }

    /// The URLs requested so far, starting with the original one.
    #[must_use]
    pub const fn previous(&self) -> &[Url] {
        self.previous
    }

    /// Follows the redirect.
    #[must_use]
    pub const fn follow(self) -> Action {
        Action {
            inner: ActionKind::Follow,
        }
    }

    /// Stops following and returns the redirect response.
    #[must_use]
    pub const fn stop(self) -> Action {
        Action {
            inner: ActionKind::Stop,
        }
    }

    /// Fails the request with an error.
    #[must_use]
    pub fn error<E: Into<Box<dyn StdError + Send + Sync>>>(self, error: E) -> Action {
        Action {
            inner: ActionKind::Error(error.into()),
        }
    }
}

impl fmt::Debug for Attempt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let previous: Vec<String> = self
            .previous
            .iter()
            .map(|url| util::redacted(url).into())
            .collect();
        f.debug_struct("Attempt")
            .field("status", &self.status)
            .field("next", &util::redacted(self.next).as_str())
            .field("previous", &previous)
            .finish()
    }
}

#[derive(Debug)]
struct TooManyRedirects;

impl fmt::Display for TooManyRedirects {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("too many redirects")
    }
}

impl StdError for TooManyRedirects {}

/// Why a redirect is refused regardless of the policy.
#[derive(Debug)]
pub(crate) enum Refused {
    Scheme,
    Downgrade,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "redirect to a scheme other than http or https",
            Self::Downgrade => "redirect from https to http",
        })
    }
}

impl StdError for Refused {}

pub(crate) const fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

pub(crate) fn refused(from: &Url, to: &Url) -> Option<Refused> {
    if !matches!(to.scheme(), "http" | "https") {
        Some(Refused::Scheme)
    } else if from.scheme() == "https" && to.scheme() == "http" {
        Some(Refused::Downgrade)
    } else {
        None
    }
}

/// The method a redirect is followed with, and whether the body is kept
/// (RFC 9110, section 15.4).
pub(crate) fn next_method(status: StatusCode, method: &Method) -> (Method, bool) {
    match status {
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND if method == Method::POST => {
            (Method::GET, false)
        }
        StatusCode::SEE_OTHER if method != Method::HEAD => (Method::GET, false),
        _ => (method.clone(), true),
    }
}

pub(crate) fn strip_for_redirect(headers: &mut HeaderMap, from: &Url, to: &Url, keep_body: bool) {
    if !keep_body {
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
            header::CONTENT_LANGUAGE,
            header::CONTENT_LOCATION,
            header::TRANSFER_ENCODING,
        ] {
            headers.remove(name);
        }
    }
    if from.origin() != to.origin() {
        for name in [
            header::AUTHORIZATION,
            header::COOKIE,
            HeaderName::from_static("cookie2"),
            header::PROXY_AUTHORIZATION,
            header::WWW_AUTHENTICATE,
            header::HOST,
        ] {
            headers.remove(name);
        }
        let sensitive: Vec<HeaderName> = headers
            .iter()
            .filter(|(_, value)| value.is_sensitive())
            .map(|(name, _)| name.clone())
            .collect();
        for name in sensitive {
            headers.remove(name);
        }
    }
}

/// The `Referer` for a request leaving `from`: no credentials or fragment,
/// and none at all from `https` to `http`.
pub(crate) fn referer(from: &Url, to: &Url) -> Option<header::HeaderValue> {
    if from.scheme() == "https" && to.scheme() == "http" {
        return None;
    }
    let mut referer = util::without_credentials(from);
    referer.set_fragment(None);
    referer.as_str().parse().ok()
}

//! Retrying requests.
//!
//! By default a [`Client`](crate::Client) retries only what is known to be
//! safe: an HTTP/2 stream the server refused (`REFUSED_STREAM`) or a
//! connection it shut down gracefully (`GOAWAY` with `NO_ERROR`) before
//! processing the request. Separately, an idempotent request on a pooled
//! connection that the server closed before answering is resent once on a
//! new connection.
//!
//! A [`Builder`] replaces the default policy. It applies to requests within
//! its scope, at most [`Builder::max_retries_per_request`] times each, and
//! within a budget: retries may add up to 20% to the requests sent in a
//! 10-second window, plus 10 a second. Requests whose body is a stream are
//! never retried.
//!
//! **Only retry requests the server can safely handle twice**, such as
//! those with an idempotent method.
//!
//! # Example
//!
//! ```
//! # fn run() -> Result<(), smolrequest::Error> {
//! use smolrequest::{Method, StatusCode, retry};
//!
//! let policy = retry::for_host("api.example.org").classify_fn(|req_rep| {
//!     match (req_rep.method(), req_rep.status()) {
//!         (&Method::GET, Some(StatusCode::SERVICE_UNAVAILABLE)) => req_rep.retryable(),
//!         _ => req_rep.success(),
//!     }
//! });
//! let client = smolrequest::Client::builder().retry(policy).build()?;
//! # Ok(())
//! # }
//! ```

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::StatusCode;
use tokio::time::Instant;

pub(crate) use self::scope::Req;
use crate::Error;

const WINDOW: Duration = Duration::from_secs(10);
/// Retries a window allows whatever the load: 10 a second, as tower's
/// `TpsBudget`, which reqwest uses.
const MIN_RETRIES: u64 = 100;
const DEFAULT_PERMILLE: u64 = 200;
const MAX_PERMILLE: u64 = 1_000_000;

/// Configures retries. Start with [`for_host()`] or [`never()`].
#[derive(Debug)]
pub struct Builder {
    budget: Option<u64>,
    classifier: classify::Classifier,
    max_retries_per_request: u32,
    scope: scope::Scoped,
}

/// Retries requests to `host` only.
pub fn for_host<S>(host: S) -> Builder
where
    S: for<'a> PartialEq<&'a str> + Send + Sync + 'static,
{
    Builder::scoped(scope::ScopeFn(move |req: &Req| {
        host == req.uri.host().unwrap_or("")
    }))
}

/// Never retries, not even the safe protocol rejections retried by default.
#[must_use]
pub fn never() -> Builder {
    Builder::scoped(scope::ScopeFn(|_: &Req| false)).no_budget()
}

impl Builder {
    /// A policy for the requests `scope` selects, retrying nothing until
    /// given a classifier.
    pub fn scoped(scope: impl scope::Scope) -> Self {
        Self {
            budget: Some(DEFAULT_PERMILLE),
            classifier: classify::Classifier::Never,
            max_retries_per_request: 2,
            scope: scope::Scoped::Dyn(Arc::new(scope)),
        }
    }

    /// Removes the budget. Not recommended: retries can then multiply the
    /// load on a failing server.
    #[must_use]
    pub const fn no_budget(mut self) -> Self {
        self.budget = None;
        self
    }

    /// Sets the extra load retries may add, as a fraction of requests sent:
    /// `0.2` by default. Unlike reqwest, a value outside `0.0..=1000.0`, or
    /// NaN, is clamped instead of panicking.
    #[must_use]
    pub fn max_extra_load(mut self, extra_percent: f32) -> Self {
        // Exact float-to-integer scaling, without float arithmetic here.
        let permille = Duration::try_from_secs_f32(extra_percent.clamp(0.0, 1000.0))
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(MAX_PERMILLE));
        self.budget = Some(permille.min(MAX_PERMILLE));
        self
    }

    /// Sets the most retries of one request: 2 by default.
    #[must_use]
    pub const fn max_retries_per_request(mut self, max: u32) -> Self {
        self.max_retries_per_request = max;
        self
    }

    /// Decides which outcomes to retry with `func`.
    #[must_use]
    pub fn classify_fn<F>(self, func: F) -> Self
    where
        F: Fn(classify::ReqRep<'_>) -> classify::Action + Send + Sync + 'static,
    {
        self.classify(classify::ClassifyFn(func))
    }

    /// Decides which outcomes to retry with `classifier`.
    #[must_use]
    pub fn classify(mut self, classifier: impl classify::Classify) -> Self {
        self.classifier = classify::Classifier::Dyn(Arc::new(classifier));
        self
    }

    pub(crate) const fn default() -> Self {
        Self {
            budget: None,
            classifier: classify::Classifier::ProtocolNacks,
            max_retries_per_request: 2,
            scope: scope::Scoped::Unscoped,
        }
    }

    pub(crate) fn into_policy(self) -> Policy {
        Policy {
            budget: self.budget.map(|permille| {
                Arc::new(Mutex::new(Budget {
                    permille,
                    start: Instant::now(),
                    requests: 0,
                    retries: 0,
                }))
            }),
            classifier: self.classifier,
            max_retries_per_request: self.max_retries_per_request,
            scope: self.scope,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    budget: Option<Arc<Mutex<Budget>>>,
    classifier: classify::Classifier,
    max_retries_per_request: u32,
    scope: scope::Scoped,
}

impl Policy {
    /// Whether to send `req` again after `result`, its `retries`th retry.
    pub(crate) fn retry(
        &self,
        req: &Req,
        result: Result<StatusCode, &Error>,
        retries: u32,
    ) -> bool {
        match self.classifier.classify(req, result) {
            classify::Action::Success => {
                if let Some(budget) = &self.budget {
                    lock(budget).deposit();
                }
                false
            }
            classify::Action::Retryable => {
                retries < self.max_retries_per_request
                    && self.scope.applies_to(req)
                    && self.budget.as_ref().is_none_or(|b| lock(b).withdraw())
            }
        }
    }
}

fn lock(budget: &Mutex<Budget>) -> std::sync::MutexGuard<'_, Budget> {
    budget.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Requests and retries in the current window, in integers.
#[derive(Debug)]
struct Budget {
    permille: u64,
    start: Instant,
    requests: u64,
    retries: u64,
}

impl Budget {
    fn roll(&mut self) {
        if self.start.elapsed() >= WINDOW {
            self.start = Instant::now();
            self.requests = 0;
            self.retries = 0;
        }
    }

    fn deposit(&mut self) {
        self.roll();
        self.requests = self.requests.saturating_add(1);
    }

    fn withdraw(&mut self) -> bool {
        self.roll();
        let allowed = self
            .requests
            .saturating_mul(self.permille)
            .saturating_add(MIN_RETRIES.saturating_mul(1000));
        if self.retries.saturating_mul(1000) < allowed {
            self.retries = self.retries.saturating_add(1);
            true
        } else {
            false
        }
    }
}

/// A protocol-level rejection, safe to retry whatever the method.
#[cfg(feature = "http2")]
fn is_protocol_nack(err: &Error) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(e) = source {
        if let Some(h2) = e.downcast_ref::<h2::Error>() {
            return h2.is_remote()
                && ((h2.is_go_away() && h2.reason() == Some(h2::Reason::NO_ERROR))
                    || (h2.is_reset() && h2.reason() == Some(h2::Reason::REFUSED_STREAM)));
        }
        source = e.source();
    }
    false
}

#[cfg(not(feature = "http2"))]
const fn is_protocol_nack(_: &Error) -> bool {
    false
}

mod scope {
    use http::{Method, Uri};

    /// A request as a retry policy sees it.
    #[derive(Debug)]
    pub struct Req {
        pub(super) method: Method,
        pub(super) uri: Uri,
    }

    impl Req {
        /// Classifiers may log what they see, so the URL's credentials are
        /// left out.
        pub(crate) fn new(method: Method, url: &url::Url) -> Self {
            let url = crate::util::without_credentials(url);
            Self {
                method,
                uri: Uri::try_from(url.as_str()).unwrap_or_default(),
            }
        }
    }

    /// Selects the requests a policy applies to.
    pub trait Scope: Send + Sync + 'static {
        /// Whether the policy applies to `req`.
        fn applies_to(&self, req: &Req) -> bool;
    }

    pub(super) struct ScopeFn<F>(pub(super) F);

    impl<F> Scope for ScopeFn<F>
    where
        F: Fn(&Req) -> bool + Send + Sync + 'static,
    {
        fn applies_to(&self, req: &Req) -> bool {
            (self.0)(req)
        }
    }

    #[derive(Clone)]
    pub(super) enum Scoped {
        Unscoped,
        Dyn(std::sync::Arc<dyn Scope>),
    }

    impl Scoped {
        pub(super) fn applies_to(&self, req: &Req) -> bool {
            match self {
                Self::Unscoped => true,
                Self::Dyn(s) => s.applies_to(req),
            }
        }
    }

    impl std::fmt::Debug for Scoped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Unscoped => f.write_str("Unscoped"),
                Self::Dyn(_) => f.write_str("Scoped"),
            }
        }
    }
}

mod classify {
    use http::{Method, StatusCode, Uri};

    use super::scope::Req;
    use crate::Error;

    /// Decides whether an outcome is retried.
    pub trait Classify: Send + Sync + 'static {
        /// Classifies one outcome.
        fn classify(&self, req_rep: ReqRep<'_>) -> Action;
    }

    pub(super) struct ClassifyFn<F>(pub(super) F);

    impl<F> Classify for ClassifyFn<F>
    where
        F: Fn(ReqRep<'_>) -> Action + Send + Sync + 'static,
    {
        fn classify(&self, req_rep: ReqRep<'_>) -> Action {
            (self.0)(req_rep)
        }
    }

    /// A request and its outcome, a status or an error.
    #[derive(Debug)]
    pub struct ReqRep<'a>(&'a Req, Result<StatusCode, &'a Error>);

    impl ReqRep<'_> {
        /// The request's method.
        #[must_use]
        pub const fn method(&self) -> &Method {
            &self.0.method
        }

        /// The request's URI.
        #[must_use]
        pub const fn uri(&self) -> &Uri {
            &self.0.uri
        }

        /// The response's status, if one arrived.
        #[must_use]
        pub fn status(&self) -> Option<StatusCode> {
            self.1.ok()
        }

        /// The error, if no response arrived.
        #[must_use]
        pub fn error(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let error: &(dyn std::error::Error + 'static) = self.1.err()?;
            Some(error)
        }

        /// Classifies the outcome as retryable.
        #[expect(clippy::unused_self, reason = "reqwest's signature")]
        pub const fn retryable(self) -> Action {
            Action::Retryable
        }

        /// Classifies the outcome as final, even if it is an error.
        #[expect(clippy::unused_self, reason = "reqwest's signature")]
        pub const fn success(self) -> Action {
            Action::Success
        }
    }

    /// What to do with an outcome.
    #[must_use]
    #[derive(Debug)]
    pub enum Action {
        /// Final: not retried.
        Success,
        /// Retried, if the policy's limits allow.
        Retryable,
    }

    #[derive(Clone)]
    pub(super) enum Classifier {
        Never,
        ProtocolNacks,
        Dyn(std::sync::Arc<dyn Classify>),
    }

    impl Classifier {
        pub(super) fn classify(&self, req: &Req, result: Result<StatusCode, &Error>) -> Action {
            match self {
                Self::Never => Action::Success,
                Self::ProtocolNacks => match result {
                    Err(e) if super::is_protocol_nack(e) => Action::Retryable,
                    _ => Action::Success,
                },
                Self::Dyn(c) => c.classify(ReqRep(req, result)),
            }
        }
    }

    impl std::fmt::Debug for Classifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                Self::Never => "Never",
                Self::ProtocolNacks => "ProtocolNacks",
                Self::Dyn(_) => "Dyn",
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_caps_retries_at_the_extra_load() {
        let requests = rand::random_range(1_000..10_000_u64);
        let mut budget = Budget {
            permille: 200,
            start: Instant::now(),
            requests,
            retries: 0,
        };
        let mut granted = 0_u64;
        while budget.withdraw() {
            granted += 1;
        }
        assert_eq!(
            granted,
            requests / 5 + MIN_RETRIES + u64::from(requests % 5 != 0)
        );

        let permille = |load: f32| {
            Builder::scoped(scope::ScopeFn(|_: &Req| true))
                .max_extra_load(load)
                .budget
        };
        assert_eq!(permille(0.25), Some(250));
        assert_eq!(permille(-1.0), Some(0));
        assert_eq!(permille(f32::NAN), Some(0));
        assert_eq!(permille(1e9), Some(MAX_PERMILLE));
        assert_eq!(permille(f32::INFINITY), Some(MAX_PERMILLE));
    }
}

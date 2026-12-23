//! DNS resolution.
//!
//! A [`Client`](crate::Client) resolves names with the system resolver, or
//! with `DNSCrypt` when the `dnscrypt` feature is on, or with any
//! [`Resolve`] given to
//! [`ClientBuilder::dns_resolver`](crate::ClientBuilder::dns_resolver).
//! Overrides set with `ClientBuilder::resolve` apply on top of any of them.
//!
//! For `https` URLs, the resolver is also asked for the host's HTTPS
//! records (RFC 9460), which carry its ECH configs (RFC 9848). The system
//! resolver has none to give; `DNSCrypt` does, over its authenticated,
//! encrypted channel. An alias is followed, and a service record whose
//! target is another host is reached at that host's addresses.

#[cfg(feature = "dnscrypt")]
mod dnscrypt;
#[cfg(feature = "__tls")]
mod svcb;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use crate::Error;
use crate::error::BoxError;

/// An iterator over resolved addresses.
pub type Addrs = Box<dyn Iterator<Item = SocketAddr> + Send>;

/// The future a resolver returns.
pub type Resolving = Pin<Box<dyn Future<Output = Result<Addrs, BoxError>> + Send>>;

/// The future [`Resolve::resolve_https`] returns: the RDATA of each HTTPS
/// record, in wire format.
pub type ResolvingHttps = Pin<Box<dyn Future<Output = Result<Vec<Vec<u8>>, BoxError>> + Send>>;

/// A DNS resolver.
pub trait Resolve: Send + Sync {
    /// Resolves `name` to addresses. A port in the URL replaces theirs;
    /// otherwise a port of 0 is replaced by the scheme's default.
    fn resolve(&self, name: Name) -> Resolving;

    /// Looks up `name`'s HTTPS records (RFC 9460), for their ECH configs.
    /// For a port other than 443, `name` has the port prefix, as in
    /// `_8443._https.example.org` (RFC 9460, section 9.1). None by default. Only a resolver whose answers can be trusted, such
    /// as one over an authenticated channel, should return any: an attacker
    /// who can forge them can strip ECH, or point the client elsewhere.
    fn resolve_https(&self, name: Name) -> ResolvingHttps {
        drop(name);
        Box::pin(std::future::ready(Ok(Vec::new())))
    }
}

/// A name to resolve.
#[derive(Debug)]
pub struct Name(String);

impl Name {
    /// The name as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Name {
    type Err = sealed::InvalidNameError;

    fn from_str(host: &str) -> Result<Self, Self::Err> {
        Ok(Self(host.to_owned()))
    }
}

/// What [`ClientBuilder::dns_resolver`](crate::ClientBuilder::dns_resolver)
/// takes: a [`Resolve`], or an `Arc` of one.
pub trait IntoResolve {
    #[doc(hidden)]
    fn into_resolve(self) -> Arc<dyn Resolve>;
}

impl IntoResolve for Arc<dyn Resolve> {
    fn into_resolve(self) -> Arc<dyn Resolve> {
        self
    }
}

impl<R: Resolve + 'static> IntoResolve for Arc<R> {
    fn into_resolve(self) -> Arc<dyn Resolve> {
        self
    }
}

impl<R: Resolve + 'static> IntoResolve for R {
    fn into_resolve(self) -> Arc<dyn Resolve> {
        Arc::new(self)
    }
}

mod sealed {
    use std::fmt;

    /// Never returned: any string is a name.
    #[derive(Debug)]
    pub struct InvalidNameError {
        pub(super) _ext: (),
    }

    impl fmt::Display for InvalidNameError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("invalid DNS name")
        }
    }

    impl std::error::Error for InvalidNameError {}
}

/// `getaddrinfo`, through tokio's blocking pool.
struct System;

impl Resolve for System {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs: Addrs = Box::new(tokio::net::lookup_host((name.0, 0)).await?);
            Ok(addrs)
        })
    }
}

/// Where to connect for a host, and the ECH config list to use there.
#[derive(Debug)]
pub(crate) struct Endpoint {
    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) ech: Option<Vec<u8>>,
}

/// `AliasMode` records followed before giving up (RFC 9460, section 2.4.2).
#[cfg(feature = "__tls")]
const MAX_ALIASES: usize = 8;

pub(crate) struct Resolver {
    inner: Arc<dyn Resolve>,
    overrides: HashMap<String, Vec<SocketAddr>>,
}

impl Resolver {
    pub(crate) fn new(
        inner: Option<Arc<dyn Resolve>>,
        dnscrypt: bool,
        overrides: HashMap<String, Vec<SocketAddr>>,
    ) -> Self {
        let inner = inner.unwrap_or_else(|| default_resolver(dnscrypt));
        Self { inner, overrides }
    }

    /// `host`'s addresses, with `port` unless the URL had none and an
    /// address has a port other than 0, as in reqwest.
    pub(crate) async fn addrs(
        &self,
        host: &str,
        url_port: Option<u16>,
        default_port: u16,
    ) -> crate::Result<Vec<SocketAddr>> {
        let with_port = |a: SocketAddr| {
            let port = url_port.unwrap_or_else(|| {
                if a.port() == 0 {
                    default_port
                } else {
                    a.port()
                }
            });
            SocketAddr::new(a.ip(), port)
        };
        let addrs: Vec<_> = if let Some(addrs) = self.overrides.get(host) {
            addrs.iter().copied().map(with_port).collect()
        } else {
            self.inner
                .resolve(Name(host.to_owned()))
                .await
                .map_err(Error::dns)?
                .map(with_port)
                .collect()
        };
        if addrs.is_empty() {
            return Err(Error::dns("no addresses found"));
        }
        Ok(addrs)
    }

    #[cfg(feature = "__tls")]
    /// As [`Resolver::addrs`], also looking up `host`'s HTTPS records for
    /// an ECH config. A failed lookup counts as no records, as RFC 9460
    /// allows; `tls::Ech::Required` then fails the connection.
    pub(crate) async fn endpoint(
        &self,
        host: &str,
        url_port: Option<u16>,
        default_port: u16,
    ) -> crate::Result<Endpoint> {
        if self.overrides.contains_key(host) {
            let addrs = self.addrs(host, url_port, default_port).await?;
            return Ok(Endpoint { addrs, ech: None });
        }
        let port = url_port.unwrap_or(default_port);
        let (service, addrs) = crate::util::join(
            self.service(host, port),
            self.addrs(host, url_port, default_port),
        )
        .await;
        match service.ok().flatten() {
            Some(service) if service.target != host => Ok(Endpoint {
                addrs: self.addrs(&service.target, url_port, default_port).await?,
                ech: service.ech,
            }),
            Some(service) => Ok(Endpoint {
                addrs: addrs?,
                ech: service.ech,
            }),
            None => Ok(Endpoint {
                addrs: addrs?,
                ech: None,
            }),
        }
    }

    /// The HTTPS service record to use for `host`, following aliases.
    #[cfg(feature = "__tls")]
    async fn service(&self, host: &str, port: u16) -> Result<Option<svcb::Service>, BoxError> {
        let mut name = if port == 443 {
            host.to_owned()
        } else {
            format!("_{port}._https.{host}")
        };
        // A target of `.` under a port prefix still means `host`'s own
        // addresses, as in RFC 9460, section 10.4.1.
        let mut owner = host.to_owned();
        for _ in 0..MAX_ALIASES {
            let rdata = self.inner.resolve_https(Name(name.clone())).await?;
            match svcb::select(&rdata, &owner, port) {
                svcb::Choice::Alias(target) => {
                    name.clone_from(&target);
                    owner = target;
                }
                svcb::Choice::Service(service) => return Ok(Some(service)),
                svcb::Choice::None => return Ok(None),
            }
        }
        Ok(None)
    }
}

#[cfg(feature = "dnscrypt")]
fn default_resolver(dnscrypt: bool) -> Arc<dyn Resolve> {
    if dnscrypt {
        Arc::new(::dnscrypt::Client::default())
    } else {
        Arc::new(System)
    }
}

#[cfg(not(feature = "dnscrypt"))]
fn default_resolver(_dnscrypt: bool) -> Arc<dyn Resolve> {
    Arc::new(System)
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("overrides", &self.overrides)
            .finish_non_exhaustive()
    }
}

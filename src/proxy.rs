use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderValue};
use url::Url;

use crate::into_url::sealed::IntoUrlSealed;
use crate::{Error, IntoUrl, util};

/// A proxy, given to [`ClientBuilder::proxy`](crate::ClientBuilder::proxy).
///
/// `http` and `https` proxies tunnel `https` requests with `CONNECT`, and get
/// `http` requests in absolute form. `socks5` proxies are given the
/// resolved address, `socks5h` proxies the name. Proxies are never taken
/// from environment variables.
///
/// # Example
///
/// ```
/// # fn run() -> Result<(), smolrequest::Error> {
/// let client = smolrequest::Client::builder()
///     .proxy(smolrequest::Proxy::all("socks5h://127.0.0.1:9050")?)
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Proxy {
    intercept: Intercept,
    basic: Option<(Vec<u8>, Vec<u8>)>,
    custom_auth: Option<HeaderValue>,
    headers: HeaderMap,
    bypass: Option<NoProxy>,
}

type CustomFn = dyn Fn(&Url) -> Option<crate::Result<Url>> + Send + Sync;

#[derive(Clone)]
enum Intercept {
    Http(Url),
    Https(Url),
    All(Url),
    Custom(Arc<CustomFn>),
}

/// Hosts a proxy is not used for: a comma-separated list of domains, which
/// match themselves and their subdomains (a leading `.` or `*.` is
/// ignored), IP addresses, CIDR ranges and `*` for all.
#[derive(Clone, Debug, Default)]
pub struct NoProxy {
    rules: Vec<Rule>,
}

#[derive(Clone, Debug)]
enum Rule {
    All,
    Net(IpAddr, u8),
    Domain(String),
}

/// What [`Proxy`]'s constructors take: a URL, its scheme `http` if left
/// out.
pub trait IntoProxy {
    /// Parses the proxy URL.
    ///
    /// # Errors
    ///
    /// If it is not a URL, even with `http://` in front.
    fn into_proxy(self) -> crate::Result<Url>;
}

impl<S: IntoUrl> IntoProxy for S {
    fn into_proxy(self) -> crate::Result<Url> {
        let raw = self.url_str().to_owned();
        let url = match self.into_url() {
            Ok(url) => url,
            Err(e) => format!("http://{raw}").into_url().map_err(|_| e)?,
        };
        check_scheme(url)
    }
}

fn check_scheme(mut url: Url) -> crate::Result<Url> {
    match url.scheme() {
        "http" => Ok(url),
        "https" if cfg!(feature = "__tls") => Ok(url),
        "socks5" | "socks5h" => {
            if url.port().is_none() {
                url.set_port(Some(1080)).ok();
            }
            Ok(url)
        }
        _ => Err(Error::builder("unsupported proxy scheme").with_url(url)),
    }
}

impl Proxy {
    fn new(intercept: Intercept) -> Self {
        Self {
            intercept,
            basic: None,
            custom_auth: None,
            headers: HeaderMap::new(),
            bypass: None,
        }
    }

    /// Proxies `http` requests.
    ///
    /// # Errors
    ///
    /// If the URL is invalid or its scheme is not `http`, `https`, `socks5`
    /// or `socks5h`.
    pub fn http<U: IntoProxy>(proxy_scheme: U) -> crate::Result<Self> {
        Ok(Self::new(Intercept::Http(proxy_scheme.into_proxy()?)))
    }

    /// Proxies `https` requests.
    ///
    /// # Errors
    ///
    /// As [`Proxy::http`].
    pub fn https<U: IntoProxy>(proxy_scheme: U) -> crate::Result<Self> {
        Ok(Self::new(Intercept::Https(proxy_scheme.into_proxy()?)))
    }

    /// Proxies every request.
    ///
    /// # Errors
    ///
    /// As [`Proxy::http`].
    pub fn all<U: IntoProxy>(proxy_scheme: U) -> crate::Result<Self> {
        Ok(Self::new(Intercept::All(proxy_scheme.into_proxy()?)))
    }

    /// Picks the proxy for each request with `fun`, `None` for none. A
    /// proxy URL that is invalid fails the request.
    pub fn custom<F, U: IntoProxy>(fun: F) -> Self
    where
        F: Fn(&Url) -> Option<U> + Send + Sync + 'static,
    {
        Self::new(Intercept::Custom(Arc::new(move |url| {
            fun(url).map(IntoProxy::into_proxy)
        })))
    }

    /// Sets the credentials: `Proxy-Authorization: Basic` for an HTTP proxy,
    /// username and password authentication (RFC 1929) for SOCKS5. They
    /// replace any in the proxy URL.
    #[must_use]
    pub fn basic_auth(mut self, username: &str, password: &str) -> Self {
        self.basic = Some((username.into(), password.into()));
        self
    }

    /// Sets the `Proxy-Authorization` header sent to an HTTP proxy. It is
    /// marked sensitive.
    #[must_use]
    pub fn custom_http_auth(mut self, mut header_value: HeaderValue) -> Self {
        header_value.set_sensitive(true);
        self.custom_auth = Some(header_value);
        self
    }

    /// Sets headers sent to an HTTP proxy, with each `CONNECT` and each
    /// request in absolute form. Credentials are marked sensitive. `Host`,
    /// `Content-Length` and `Transfer-Encoding` are the client's to set:
    /// with any of them, [`ClientBuilder::build`](crate::ClientBuilder::build)
    /// fails.
    #[must_use]
    pub fn headers(mut self, mut headers: HeaderMap) -> Self {
        util::mark_credentials(&mut headers);
        self.headers = headers;
        self
    }

    pub(crate) fn sets_framing(&self) -> bool {
        [
            header::HOST,
            header::CONTENT_LENGTH,
            header::TRANSFER_ENCODING,
        ]
        .iter()
        .any(|name| self.headers.contains_key(name))
    }

    /// Sets hosts this proxy is not used for.
    #[must_use]
    pub fn no_proxy(mut self, no_proxy: Option<NoProxy>) -> Self {
        self.bypass = no_proxy;
        self
    }

    /// The proxy to use for `url`, if this one applies.
    pub(crate) fn intercept(&self, url: &Url) -> Option<crate::Result<Intercepted>> {
        if self.bypass.as_ref().is_some_and(|n| n.contains(url)) {
            return None;
        }
        let https = url.scheme() == "https";
        let proxy = match &self.intercept {
            Intercept::All(p) => Ok(p.clone()),
            Intercept::Http(p) if !https => Ok(p.clone()),
            Intercept::Https(p) if https => Ok(p.clone()),
            Intercept::Http(_) | Intercept::Https(_) => return None,
            Intercept::Custom(fun) => fun(url)?,
        };
        Some(proxy.and_then(|p| self.resolve(p)))
    }

    fn resolve(&self, url: Url) -> crate::Result<Intercepted> {
        let kind = match url.scheme() {
            "http" => Kind::Http,
            "https" => Kind::Https,
            "socks5" => Kind::Socks5 { remote_dns: false },
            "socks5h" => Kind::Socks5 { remote_dns: true },
            _ => return Err(Error::builder("unsupported proxy scheme").with_url(url)),
        };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(Error::builder("proxy URL has no host").with_url(url));
        };
        let credentials = self.basic.clone().or_else(|| {
            (!url.username().is_empty() || url.password().is_some()).then(|| {
                (
                    util::percent_decode(url.username()),
                    util::percent_decode(url.password().unwrap_or_default()),
                )
            })
        });
        let auth = match (&self.custom_auth, &credentials) {
            (Some(custom), _) => Some(custom.clone()),
            (None, Some((user, pass))) => {
                Some(util::basic_auth(user, pass).map_err(Error::builder)?)
            }
            (None, None) => None,
        };
        Ok(Intercepted {
            kind,
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port,
            auth,
            credentials,
            headers: self.headers.clone(),
        })
    }
}

/// A proxy chosen for one request. Equal ones share pooled connections.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Intercepted {
    pub(crate) kind: Kind,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// `Proxy-Authorization`, for HTTP proxies.
    pub(crate) auth: Option<HeaderValue>,
    /// For SOCKS5.
    pub(crate) credentials: Option<(Vec<u8>, Vec<u8>)>,
    pub(crate) headers: HeaderMap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Http,
    Https,
    Socks5 { remote_dns: bool },
}

// `HeaderMap` has no `Hash`; equal maps have equal lengths.
impl Hash for Intercepted {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.kind.hash(state);
        self.host.hash(state);
        self.port.hash(state);
        self.auth.hash(state);
        self.credentials.hash(state);
        self.headers.len().hash(state);
    }
}

impl Intercepted {
    pub(crate) const fn is_http(&self) -> bool {
        matches!(self.kind, Kind::Http | Kind::Https)
    }
}

impl fmt::Debug for Intercepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intercepted")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl NoProxy {
    /// Reads `NO_PROXY`, or `no_proxy`. `None` if neither is set.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .ok()?;
        Some(Self::from_string(&raw).unwrap_or_default())
    }

    /// Parses a comma-separated list. `None` if it has no entries.
    #[must_use]
    pub fn from_string(no_proxy_list: &str) -> Option<Self> {
        let rules: Vec<Rule> = no_proxy_list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(Rule::parse)
            .collect();
        (!rules.is_empty()).then_some(Self { rules })
    }

    fn contains(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        // `example.org.` is `example.org`, fully qualified.
        let host = host.strip_suffix('.').unwrap_or(host);
        let ip = host.parse::<IpAddr>().ok();
        self.rules.iter().any(|rule| match (rule, ip) {
            (Rule::All, _) => true,
            (Rule::Net(net, prefix), Some(ip)) => in_net(ip, *net, *prefix),
            (Rule::Domain(domain), None) => {
                host.eq_ignore_ascii_case(domain)
                    || host
                        .len()
                        .checked_sub(domain.len())
                        .and_then(|at| host.split_at_checked(at))
                        .is_some_and(|(sub, tail)| {
                            sub.ends_with('.') && tail.eq_ignore_ascii_case(domain)
                        })
            }
            _ => false,
        })
    }
}

impl Rule {
    fn parse(entry: &str) -> Self {
        if entry == "*" {
            return Self::All;
        }
        let (addr, prefix) = entry.split_once('/').unwrap_or((entry, ""));
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = if prefix.is_empty() {
                Some(max)
            } else {
                prefix.parse().ok().filter(|&p| p <= max)
            };
            if let Some(prefix) = prefix {
                return Self::Net(ip, prefix);
            }
        }
        let domain = entry.trim_start_matches("*.").trim_start_matches('.');
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        Self::Domain(domain.to_ascii_lowercase())
    }
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    let shift = |bits: u32| bits.saturating_sub(u32::from(prefix));
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = u32::MAX.checked_shl(shift(32)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = u128::MAX.checked_shl(shift(128)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |url: &Url| util::without_credentials(url).to_string();
        let intercept = match &self.intercept {
            Intercept::Http(u) => format!("Http({})", redacted(u)),
            Intercept::Https(u) => format!("Https({})", redacted(u)),
            Intercept::All(u) => format!("All({})", redacted(u)),
            Intercept::Custom(_) => "Custom".to_owned(),
        };
        f.debug_tuple("Proxy")
            .field(&intercept)
            .field(&self.bypass)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_proxy_matches_domains_ips_and_ranges() {
        let no = NoProxy::from_string(" .Example.com, 10.0.0.0/8,::1 , *.internal").unwrap();
        let hit = |url: &str| no.contains(&Url::parse(url).unwrap());
        for url in [
            "http://example.com/",
            "http://a.b.EXAMPLE.com/",
            "http://example.com./",
            "http://10.200.3.4/",
            "http://[::1]:8080/",
            "http://svc.internal/",
        ] {
            assert!(hit(url), "{url}");
        }
        for url in [
            "http://notexample.com/",
            "http://11.0.0.1/",
            "http://[::2]/",
        ] {
            assert!(!hit(url), "{url}");
        }
    }

    #[test]
    fn proxies_resolve_credentials_without_leaking_them() {
        let password = format!("{:x}", rand::random::<u64>());
        let proxy = Proxy::all(format!("socks5h://user:{password}@localhost")).unwrap();
        let p = proxy
            .intercept(&Url::parse("https://example.org/").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(p.kind, Kind::Socks5 { remote_dns: true });
        assert_eq!(p.port, 1080);
        assert_eq!(
            p.credentials,
            Some((b"user".to_vec(), password.clone().into_bytes()))
        );
        assert!(!format!("{proxy:?}{p:?}").contains(&password));
        assert!(Proxy::all("socks4://localhost").is_err());
        assert!(Proxy::http("localhost:3128").is_ok());
    }
}

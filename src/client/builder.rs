#[cfg(feature = "__tls")]
use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::header::{self, HeaderMap, HeaderValue};

use super::{Client, ClientRef};
use crate::connect::Connector;
use crate::connect::tcp::{self, TcpOptions};
use crate::dns::{IntoResolve, Resolve, Resolver};
use crate::pool::Pool;
use crate::redirect::Policy;
#[cfg(feature = "__tls")]
use crate::tls::{self, Certificate, CertificateRevocationList, Identity, TlsConfigs, TlsSettings};
use crate::{Error, Proxy, retry, util};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_BODY: usize = 64 << 20;
const DEFAULT_MAX_HEADERS: usize = 100;
const DEFAULT_MAX_IDLE_PER_HOST: usize = 32;

/// A builder to configure a [`Client`].
#[must_use]
pub struct ClientBuilder {
    config: Config,
}

#[expect(clippy::struct_excessive_bools, reason = "one per builder switch")]
struct Config {
    error: Option<Error>,
    headers: HeaderMap,
    redirect: Policy,
    referer: bool,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    pool_idle_timeout: Option<Duration>,
    pool_max_idle_per_host: usize,
    https_only: bool,
    tcp: TcpOptions,
    overrides: HashMap<String, Vec<SocketAddr>>,
    dns_resolver: Option<Arc<dyn Resolve>>,
    dnscrypt: bool,
    proxies: Vec<Proxy>,
    retry: retry::Builder,
    max_headers: usize,
    max_body: usize,
    title_case_headers: bool,
    #[cfg(feature = "__tls")]
    tls_info: bool,
    #[cfg(unix)]
    unix_socket: Option<Arc<Path>>,
    http1_only: bool,
    #[cfg(feature = "http2")]
    h2: crate::http2::Config,
    #[cfg(feature = "__tls")]
    tls: TlsSettings,
    #[cfg(feature = "__tls")]
    preconfigured: Option<rustls::ClientConfig>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    /// Constructs a builder with the defaults: `Accept: */*`, up to 10
    /// redirects, 30-second connect and read timeouts, no total timeout,
    /// up to 32 idle connections per host kept for 90 seconds, a 64 MiB
    /// limit on buffered bodies, no
    /// `Referer`, no proxy, and the TLS policy of the `tls` module.
    pub fn new() -> Self {
        let mut headers = HeaderMap::with_capacity(2);
        headers.insert(header::ACCEPT, HeaderValue::from_static("*/*"));
        Self {
            config: Config {
                error: None,
                headers,
                redirect: Policy::default(),
                referer: false,
                timeout: None,
                connect_timeout: Some(DEFAULT_CONNECT_TIMEOUT),
                read_timeout: Some(DEFAULT_READ_TIMEOUT),
                pool_idle_timeout: Some(Duration::from_secs(90)),
                pool_max_idle_per_host: DEFAULT_MAX_IDLE_PER_HOST,
                https_only: false,
                tcp: TcpOptions {
                    nodelay: true,
                    ..TcpOptions::default()
                },
                overrides: HashMap::new(),
                dns_resolver: None,
                dnscrypt: cfg!(feature = "dnscrypt"),
                proxies: Vec::new(),
                retry: retry::Builder::default(),
                max_headers: DEFAULT_MAX_HEADERS,
                max_body: DEFAULT_MAX_BODY,
                title_case_headers: false,
                #[cfg(feature = "__tls")]
                tls_info: false,
                #[cfg(unix)]
                unix_socket: None,
                http1_only: false,
                #[cfg(feature = "http2")]
                h2: crate::http2::Config::default(),
                #[cfg(feature = "__tls")]
                tls: TlsSettings::default(),
                #[cfg(feature = "__tls")]
                preconfigured: None,
            },
        }
    }

    /// Builds the client.
    ///
    /// # Errors
    ///
    /// If a builder step failed, the TLS configuration or an HTTP/2 setting
    /// is invalid, or a TCP option is not available on this platform.
    pub fn build(self) -> crate::Result<Client> {
        let config = self.config;
        if let Some(e) = config.error {
            return Err(e);
        }
        if config.tcp.uses_extended() && !tcp::EXTENDED_OPTIONS {
            return Err(Error::builder(
                "keepalive intervals and retries, tcp_user_timeout and interface need Linux, Android or Fuchsia",
            ));
        }
        #[cfg(feature = "http2")]
        config.h2.validate()?;
        #[cfg(feature = "__tls")]
        let tls = {
            let alpn = alpn(&config);
            match config.preconfigured {
                Some(_) if config.tls.ech == tls::Ech::Required => {
                    return Err(Error::builder(
                        "Ech::Required needs smolrequest's own TLS config",
                    ));
                }
                Some(preconfigured) => TlsConfigs::preconfigured(preconfigured, alpn),
                None => config.tls.build(alpn)?,
            }
        };
        Ok(Client {
            inner: Arc::new(ClientRef {
                headers: config.headers,
                redirect: config.redirect,
                referer: config.referer,
                timeout: config.timeout,
                connect_timeout: config.connect_timeout,
                read_timeout: config.read_timeout,
                https_only: config.https_only,
                max_headers: config.max_headers,
                max_body: config.max_body,
                title_case_headers: config.title_case_headers,
                proxies: config.proxies,
                retry: config.retry.into_policy(),
                #[cfg(feature = "http2")]
                h2: (!config.http1_only).then_some(config.h2),
                connector: Connector {
                    #[cfg(feature = "__tls")]
                    tls,
                    #[cfg(feature = "__tls")]
                    tls_info: config.tls_info,
                    resolver: Resolver::new(config.dns_resolver, config.dnscrypt, config.overrides),
                    tcp: config.tcp,
                    #[cfg(unix)]
                    unix_socket: config.unix_socket,
                    max_headers: config.max_headers,
                },
                pool: Arc::new(Pool::new(
                    config.pool_max_idle_per_host,
                    config.pool_idle_timeout,
                )),
            }),
        })
    }

    fn fail(mut self, e: Error) -> Self {
        self.config.error.get_or_insert(e);
        self
    }

    /// Sets the `User-Agent` header. None is sent by default.
    pub fn user_agent<V>(mut self, value: V) -> Self
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        match value.try_into() {
            Ok(value) => {
                self.config.headers.insert(header::USER_AGENT, value);
                self
            }
            Err(e) => self.fail(Error::builder(e.into())),
        }
    }

    /// Sets headers sent with every request, unless the request sets them.
    /// Credentials are marked sensitive. Like a request's own headers, they
    /// are dropped on redirects that leave the origin.
    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        util::replace_headers(&mut self.config.headers, headers);
        self
    }

    /// Sets the redirect policy.
    pub fn redirect(mut self, policy: Policy) -> Self {
        self.config.redirect = policy;
        self
    }

    /// Sends a `Referer` header when following redirects. Off by default,
    /// as it leaks the previous URL's path and query to the next host.
    pub const fn referer(mut self, enable: bool) -> Self {
        self.config.referer = enable;
        self
    }

    /// Adds a proxy. The first one that applies to a request is used.
    /// Unlike reqwest, none is ever taken from the environment. Proxy
    /// headers setting `Host`, `Content-Length` or `Transfer-Encoding` fail
    /// [`ClientBuilder::build`].
    pub fn proxy(mut self, proxy: Proxy) -> Self {
        if proxy.sets_framing() {
            return self.fail(Error::builder(
                "proxy headers cannot set Host, Content-Length or Transfer-Encoding",
            ));
        }
        self.config.proxies.push(proxy);
        self
    }

    /// Removes every proxy added so far.
    pub fn no_proxy(mut self) -> Self {
        self.config.proxies.clear();
        self
    }

    /// Sets the retry policy, replacing the default one; see
    /// [`retry`](crate::retry).
    pub fn retry(mut self, policy: retry::Builder) -> Self {
        self.config.retry = policy;
        self
    }

    /// Does nothing: responses are never decompressed.
    pub const fn no_gzip(self) -> Self {
        self
    }

    /// Does nothing: responses are never decompressed.
    pub const fn no_brotli(self) -> Self {
        self
    }

    /// Does nothing: responses are never decompressed.
    pub const fn no_zstd(self) -> Self {
        self
    }

    /// Does nothing: responses are never decompressed.
    pub const fn no_deflate(self) -> Self {
        self
    }

    /// Does nothing: hickory is not used.
    pub const fn no_hickory_dns(self) -> Self {
        self
    }

    /// Resolves names with the system resolver instead of `DNSCrypt`, the
    /// default with the `dnscrypt` feature. Only `DNSCrypt`, or a custom
    /// resolver, can provide ECH configs.
    #[cfg(feature = "dnscrypt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dnscrypt")))]
    pub const fn no_dnscrypt(mut self) -> Self {
        self.config.dnscrypt = false;
        self
    }

    /// Sets the resolver. Overrides from [`ClientBuilder::resolve`] still
    /// apply. With the `dnscrypt` feature, a configured
    /// `dnscrypt::Client`, such as one with `anonymized()` routes, can be
    /// passed here.
    pub fn dns_resolver<R: IntoResolve>(mut self, resolver: R) -> Self {
        self.config.dns_resolver = Some(resolver.into_resolve());
        self
    }

    /// Does nothing: connections are never logged.
    pub const fn connection_verbose(self, _verbose: bool) -> Self {
        self
    }

    /// Sets a total timeout, from the start of connecting until the
    /// response body has been read. None by default.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = Some(timeout);
        self
    }

    #[cfg(feature = "blocking")]
    pub(crate) const fn set_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    /// Sets the idle timeout for each read and write. 30 seconds by
    /// default.
    pub const fn read_timeout(mut self, timeout: Duration) -> Self {
        self.config.read_timeout = Some(timeout);
        self
    }

    /// Sets the timeout for name resolution, proxies, TCP connect and the
    /// TLS handshake together. 30 seconds by default.
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.config.connect_timeout = Some(timeout);
        self
    }

    /// Sets how long an idle connection is kept; `None` keeps it until the
    /// server closes it. 90 seconds by default.
    pub fn pool_idle_timeout<D>(mut self, val: D) -> Self
    where
        D: Into<Option<Duration>>,
    {
        self.config.pool_idle_timeout = val.into();
        self
    }

    /// Sets the maximum idle connections kept per host, 32 by default; 0
    /// turns pooling off, HTTP/2 included. Whatever this is, the client keeps
    /// at most 256 idle connections in all.
    pub const fn pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.config.pool_max_idle_per_host = max;
        self
    }

    /// Sets the maximum number of response headers, HTTP/2 responses
    /// included. 100 by default.
    pub const fn http1_max_headers(mut self, max: usize) -> Self {
        self.config.max_headers = max;
        self
    }

    /// Writes request header names in Title-Case, for servers that need it.
    pub const fn http1_title_case_headers(mut self) -> Self {
        self.config.title_case_headers = true;
        self
    }

    /// Speaks only HTTP/1.
    pub const fn http1_only(mut self) -> Self {
        self.config.http1_only = true;
        self
    }

    /// Sets the largest body [`Response::bytes`](crate::Response::bytes),
    /// `text` and `json` read. 64 MiB by default.
    /// [`Response::chunk`](crate::Response::chunk) has no limit.
    pub const fn max_response_body_size(mut self, max: usize) -> Self {
        self.config.max_body = max;
        self
    }

    /// Sets `TCP_NODELAY`. On by default.
    pub const fn tcp_nodelay(mut self, enabled: bool) -> Self {
        self.config.tcp.nodelay = enabled;
        self
    }

    /// Sets the idle time before TCP keepalive probes start; off by default.
    pub fn tcp_keepalive<D: Into<Option<Duration>>>(mut self, val: D) -> Self {
        self.config.tcp.keepalive = val.into();
        self
    }

    /// Sets the time between TCP keepalive probes (Linux, Android, Fuchsia).
    pub fn tcp_keepalive_interval<D: Into<Option<Duration>>>(mut self, val: D) -> Self {
        self.config.tcp.keepalive_interval = val.into();
        self
    }

    /// Sets how many unanswered keepalive probes close the connection
    /// (Linux, Android, Fuchsia).
    pub fn tcp_keepalive_retries<C: Into<Option<u32>>>(mut self, retries: C) -> Self {
        self.config.tcp.keepalive_retries = retries.into();
        self
    }

    /// Sets `TCP_USER_TIMEOUT`, how long sent data may stay unacknowledged
    /// (Linux, Android, Fuchsia).
    pub fn tcp_user_timeout<D: Into<Option<Duration>>>(mut self, val: D) -> Self {
        self.config.tcp.user_timeout = val.into();
        self
    }

    /// Binds outgoing connections to a local address. Only remote addresses
    /// of its family are then tried.
    pub fn local_address<T>(mut self, addr: T) -> Self
    where
        T: Into<Option<IpAddr>>,
    {
        self.config.tcp.local_address = addr.into();
        self
    }

    /// Binds outgoing connections to a network interface, such as `wg0`
    /// (Linux, Android, Fuchsia; needs `CAP_NET_RAW` on older kernels).
    pub fn interface(mut self, interface: &str) -> Self {
        self.config.tcp.interface = Some(interface.to_owned());
        self
    }

    /// Sends every request over this Unix socket, ignoring proxies. The
    /// URL's host is still used for `Host` and TLS.
    #[cfg(unix)]
    pub fn unix_socket(mut self, path: impl UnixSocketProvider) -> Self {
        self.config.unix_socket = Some(path.uds_path(uds::Internal));
        self
    }

    /// Refuses any URL that is not `https`, redirects included.
    pub const fn https_only(mut self, enabled: bool) -> Self {
        self.config.https_only = enabled;
        self
    }

    /// Resolves `domain` to `addr` instead of asking the resolver.
    /// The URL's port wins; else `addr`'s, unless it is 0.
    pub fn resolve(self, domain: &str, addr: SocketAddr) -> Self {
        self.resolve_to_addrs(domain, &[addr])
    }

    /// Resolves `domain` to `addrs` instead of asking the resolver. They are
    /// tried in order, each once the one before fails or takes over 250 ms.
    /// No HTTPS records are looked up for it, so no ECH config.
    pub fn resolve_to_addrs(mut self, domain: &str, addrs: &[SocketAddr]) -> Self {
        self.config
            .overrides
            .insert(domain.to_ascii_lowercase(), addrs.to_vec());
        self
    }
}

#[cfg(feature = "http2")]
#[cfg_attr(docsrs, doc(cfg(feature = "http2")))]
impl ClientBuilder {
    /// Speaks HTTP/2 without negotiating it: over plain TCP for `http`
    /// (h2c), and with only `h2` offered by ALPN for `https`.
    pub const fn http2_prior_knowledge(mut self) -> Self {
        self.config.h2.prior_knowledge = true;
        self
    }

    /// Sets `SETTINGS_INITIAL_WINDOW_SIZE`, the per-stream receive window.
    /// Above 2^31 - 1, [`ClientBuilder::build`] fails.
    pub fn http2_initial_stream_window_size(mut self, sz: impl Into<Option<u32>>) -> Self {
        self.config.h2.initial_stream_window_size = sz.into();
        self
    }

    /// Sets the connection's receive window. Above 2^31 - 1,
    /// [`ClientBuilder::build`] fails.
    pub fn http2_initial_connection_window_size(mut self, sz: impl Into<Option<u32>>) -> Self {
        self.config.h2.initial_connection_window_size = sz.into();
        self
    }

    /// Sets `SETTINGS_MAX_FRAME_SIZE`. Outside 2^14 ..= 2^24 - 1,
    /// [`ClientBuilder::build`] fails.
    pub fn http2_max_frame_size(mut self, sz: impl Into<Option<u32>>) -> Self {
        self.config.h2.max_frame_size = sz.into();
        self
    }

    /// Sets `SETTINGS_MAX_HEADER_LIST_SIZE`, the largest response header
    /// list accepted. 64 KiB by default.
    pub const fn http2_max_header_list_size(mut self, max_header_size_bytes: u32) -> Self {
        self.config.h2.max_header_list_size = Some(max_header_size_bytes);
        self
    }
}

#[cfg(feature = "__tls")]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        feature = "default-tls",
        feature = "rustls",
        feature = "rustls-no-provider"
    )))
)]
impl ClientBuilder {
    /// Trusts these roots as well as the built-in ones.
    pub fn tls_certs_merge(mut self, certs: impl IntoIterator<Item = Certificate>) -> Self {
        self.config.tls.roots.extend(certs);
        self
    }

    /// Trusts only these roots: neither the built-in ones nor any added
    /// before.
    pub fn tls_certs_only(mut self, certs: impl IntoIterator<Item = Certificate>) -> Self {
        self.config.tls.roots = certs.into_iter().collect();
        self.config.tls.built_in_roots = false;
        self
    }

    /// Trusts this root as well. As `tls_certs_merge`.
    pub fn add_root_certificate(mut self, cert: Certificate) -> Self {
        self.config.tls.roots.push(cert);
        self
    }

    /// Checks server chains against this CRL; see
    /// [`CertificateRevocationList`].
    pub fn add_crl(mut self, crl: CertificateRevocationList) -> Self {
        self.config.tls.crls.push(crl);
        self
    }

    /// Checks server chains against these CRLs.
    pub fn add_crls(mut self, crls: impl IntoIterator<Item = CertificateRevocationList>) -> Self {
        self.config.tls.crls.extend(crls);
        self
    }

    /// As [`ClientBuilder::add_crls`].
    pub fn tls_crls_only(self, crls: impl IntoIterator<Item = CertificateRevocationList>) -> Self {
        self.add_crls(crls)
    }

    /// Sets the client certificate for mutual TLS with servers. It is never
    /// offered to an `https` proxy.
    pub fn identity(mut self, identity: Identity) -> Self {
        self.config.tls.identity = Some(identity);
        self
    }

    /// Sends Server Name Indication. On by default.
    pub const fn tls_sni(mut self, tls_sni: bool) -> Self {
        self.config.tls.sni = tls_sni;
        self
    }

    /// Sets how Encrypted Client Hello is used; [`tls::Ech::Opportunistic`]
    /// by default.
    pub const fn tls_ech(mut self, ech: tls::Ech) -> Self {
        self.config.tls.ech = ech;
        self
    }

    /// Puts a [`tls::TlsInfo`] in each response's extensions.
    pub const fn tls_info(mut self, tls_info: bool) -> Self {
        self.config.tls_info = tls_info;
        self
    }

    /// Sets the lowest TLS version offered: TLS 1.3 by default, TLS 1.2 at
    /// the lowest. TLS 1.2 turns ECH off.
    pub const fn tls_version_min(mut self, version: tls::Version) -> Self {
        self.config.tls.min = Some(version);
        self
    }

    /// As [`ClientBuilder::tls_version_min`].
    pub const fn min_tls_version(self, version: tls::Version) -> Self {
        self.tls_version_min(version)
    }

    /// Sets the highest TLS version offered.
    pub const fn tls_version_max(mut self, version: tls::Version) -> Self {
        self.config.tls.max = Some(version);
        self
    }

    /// As [`ClientBuilder::tls_version_max`].
    pub const fn max_tls_version(self, version: tls::Version) -> Self {
        self.tls_version_max(version)
    }

    /// Sets the key exchange groups offered, most preferred first, replacing
    /// [`tls::KxGroup::DEFAULT`]. Groups the backend lacks are skipped; if
    /// none is left, [`ClientBuilder::build`] fails.
    ///
    /// Plain `x25519` and `secp256r1` are not post-quantum: add them only
    /// for servers that support nothing else, ideally on a client of their
    /// own. The server picks the group, so one that supports a hybrid but
    /// prefers a plain group listed here will use the plain one.
    ///
    /// # Example
    ///
    /// ```
    /// use smolrequest::tls::KxGroup;
    ///
    /// let client = smolrequest::Client::builder()
    ///     .tls_kx_groups(KxGroup::DEFAULT.into_iter().chain([KxGroup::X25519, KxGroup::Secp256r1]))
    ///     .build()?;
    /// # Ok::<(), smolrequest::Error>(())
    /// ```
    pub fn tls_kx_groups(mut self, groups: impl IntoIterator<Item = tls::KxGroup>) -> Self {
        self.config.tls.kx_groups = groups.into_iter().collect();
        self
    }

    /// Sets the ciphers offered, most preferred first, replacing
    /// [`tls::Cipher::DEFAULT`]. Ciphers the backend lacks are skipped; if
    /// none is left, [`ClientBuilder::build`] fails.
    ///
    /// # Example
    ///
    /// ```
    /// use smolrequest::tls::Cipher;
    ///
    /// let client = smolrequest::Client::builder()
    ///     .tls_ciphers([Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305])
    ///     .build()?;
    /// # Ok::<(), smolrequest::Error>(())
    /// ```
    pub fn tls_ciphers(mut self, ciphers: impl IntoIterator<Item = tls::Cipher>) -> Self {
        self.config.tls.ciphers = ciphers.into_iter().collect();
        self
    }

    /// Does nothing: rustls is the only TLS backend.
    pub const fn tls_backend_rustls(self) -> Self {
        self
    }

    /// As [`ClientBuilder::tls_backend_rustls`].
    pub const fn use_rustls_tls(self) -> Self {
        self
    }

    /// Uses a ready `rustls::ClientConfig`, which replaces every other TLS
    /// setting here, the cipher and group policy and ECH included. Its ALPN
    /// list is replaced. Anything else fails [`ClientBuilder::build`].
    pub fn tls_backend_preconfigured(mut self, tls: impl Any) -> Self {
        let mut tls = Some(tls);
        let any: &mut dyn Any = &mut tls;
        match any.downcast_mut::<Option<rustls::ClientConfig>>() {
            Some(config) => {
                self.config.preconfigured = config.take();
                self
            }
            None => self.fail(Error::builder(
                "tls_backend_preconfigured takes a rustls::ClientConfig",
            )),
        }
    }

    /// As [`ClientBuilder::tls_backend_preconfigured`].
    pub fn use_preconfigured_tls(self, tls: impl Any) -> Self {
        self.tls_backend_preconfigured(tls)
    }
}

/// The ALPN protocols offered to servers.
#[cfg(feature = "__tls")]
fn alpn(config: &Config) -> Vec<Vec<u8>> {
    #[cfg(feature = "http2")]
    if !config.http1_only {
        if config.h2.prior_knowledge {
            return vec![b"h2".to_vec()];
        }
        return vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let _ = config;
    vec![b"http/1.1".to_vec()]
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = &self.config;
        f.debug_struct("ClientBuilder")
            .field("headers", &util::HeaderNames(&c.headers))
            .field("redirect", &c.redirect)
            .field("timeout", &c.timeout)
            .field("connect_timeout", &c.connect_timeout)
            .field("read_timeout", &c.read_timeout)
            .field("proxies", &c.proxies)
            .field("retry", &c.retry)
            .field("https_only", &c.https_only)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
pub(crate) use uds::UnixSocketProvider;

#[cfg(unix)]
mod uds {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    /// A path to a Unix socket: `String`, `&str`, `&Path`, `PathBuf` or
    /// `Arc<Path>`. Sealed.
    pub trait UnixSocketProvider {
        #[doc(hidden)]
        fn uds_path(self, _: Internal) -> Arc<Path>;
    }

    #[derive(Debug)]
    pub struct Internal;

    macro_rules! as_path {
        ($($t:ty),+) => {$(
            impl UnixSocketProvider for $t {
                fn uds_path(self, _: Internal) -> Arc<Path> {
                    Arc::from(self.as_ref())
                }
            }
        )+};
    }

    as_path![String, &str, &Path, PathBuf];

    impl UnixSocketProvider for Arc<Path> {
        fn uds_path(self, _: Internal) -> Arc<Path> {
            self
        }
    }
}

#[cfg(feature = "__tls")]
use std::any::Any;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http::Method;
use http::header::{HeaderMap, HeaderValue};
use tokio::runtime::Runtime;

use super::{RequestBuilder, Response, wait};
use crate::dns::Resolve;
use crate::redirect::Policy;
#[cfg(feature = "__tls")]
use crate::tls::{self, Certificate, CertificateRevocationList, Identity};
use crate::{Error, IntoUrl, Proxy, Request, retry};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A blocking client, cheap to clone: clones share the connection pool and
/// the runtime.
#[derive(Clone)]
pub struct Client {
    pub(super) inner: crate::Client,
    rt: Arc<Runtime>,
    timeout: Option<Duration>,
}

/// A builder to configure a blocking [`Client`].
#[must_use]
pub struct ClientBuilder {
    inner: crate::ClientBuilder,
    timeout: Option<Duration>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! delegate {
    ($($name:ident$(<$g:ident: $bound:path>)?($($arg:ident: $ty:ty),*);)*) => {$(
        #[doc = concat!("See [`crate::ClientBuilder::", stringify!($name), "`].")]
        pub fn $name$(<$g: $bound>)?(self, $($arg: $ty),*) -> Self {
            Self { inner: self.inner.$name($($arg),*), ..self }
        }
    )*};
}

impl ClientBuilder {
    /// Constructs a builder with [`crate::ClientBuilder::new`]'s defaults and
    /// a 30-second [`ClientBuilder::timeout`].
    pub fn new() -> Self {
        Self {
            inner: crate::ClientBuilder::new(),
            timeout: Some(DEFAULT_TIMEOUT),
        }
    }

    /// Builds the client and its runtime.
    ///
    /// # Errors
    ///
    /// As [`crate::ClientBuilder::build`], and if the runtime cannot start.
    pub fn build(self) -> crate::Result<Client> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(Error::builder)?;
        Ok(Client {
            inner: self.inner.build()?,
            rt: Arc::new(rt),
            timeout: self.timeout,
        })
    }

    /// Bounds waiting for each response head and each read of a body;
    /// `None` waits forever. 30 seconds by default.
    pub fn timeout<T: Into<Option<Duration>>>(mut self, timeout: T) -> Self {
        self.timeout = timeout.into();
        self
    }

    /// Sets the timeout for name resolution, proxies, TCP connect and the
    /// TLS handshake together; `None` waits forever. 30 seconds by default.
    pub fn connect_timeout<T: Into<Option<Duration>>>(self, timeout: T) -> Self {
        Self {
            inner: self.inner.set_connect_timeout(timeout.into()),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::user_agent`].
    pub fn user_agent<V>(self, value: V) -> Self
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        Self {
            inner: self.inner.user_agent(value),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::pool_idle_timeout`].
    pub fn pool_idle_timeout<D: Into<Option<Duration>>>(self, val: D) -> Self {
        Self {
            inner: self.inner.pool_idle_timeout(val),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::local_address`].
    pub fn local_address<T: Into<Option<IpAddr>>>(self, addr: T) -> Self {
        Self {
            inner: self.inner.local_address(addr),
            ..self
        }
    }

    delegate! {
        default_headers(headers: HeaderMap);
        redirect(policy: Policy);
        referer(enable: bool);
        no_proxy();
        no_gzip();
        no_brotli();
        no_zstd();
        no_deflate();
        no_hickory_dns();
        connection_verbose(verbose: bool);
        read_timeout(timeout: Duration);
        pool_max_idle_per_host(max: usize);
        http1_max_headers(max: usize);
        http1_only();
        max_response_body_size(max: usize);
        tcp_nodelay(enabled: bool);
        https_only(enabled: bool);
        resolve(domain: &str, addr: SocketAddr);
        resolve_to_addrs(domain: &str, addrs: &[SocketAddr]);
        proxy(proxy: Proxy);
        retry(policy: retry::Builder);
        http1_title_case_headers();
        tcp_keepalive<D: Into<Option<Duration>>>(val: D);
        tcp_keepalive_interval<D: Into<Option<Duration>>>(val: D);
        tcp_keepalive_retries<C: Into<Option<u32>>>(retries: C);
        tcp_user_timeout<D: Into<Option<Duration>>>(val: D);
        interface(interface: &str);
    }

    /// See [`crate::ClientBuilder::dns_resolver`].
    pub fn dns_resolver<R: Resolve + 'static>(self, resolver: Arc<R>) -> Self {
        Self {
            inner: self.inner.dns_resolver(resolver),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::unix_socket`].
    #[cfg(unix)]
    pub fn unix_socket(self, path: impl crate::client::UnixSocketProvider) -> Self {
        Self {
            inner: self.inner.unix_socket(path),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::no_dnscrypt`].
    #[cfg(feature = "dnscrypt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dnscrypt")))]
    pub fn no_dnscrypt(self) -> Self {
        Self {
            inner: self.inner.no_dnscrypt(),
            ..self
        }
    }
}

#[cfg(feature = "http2")]
#[cfg_attr(docsrs, doc(cfg(feature = "http2")))]
impl ClientBuilder {
    /// See [`crate::ClientBuilder::http2_initial_stream_window_size`].
    pub fn http2_initial_stream_window_size(self, sz: impl Into<Option<u32>>) -> Self {
        Self {
            inner: self.inner.http2_initial_stream_window_size(sz),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::http2_initial_connection_window_size`].
    pub fn http2_initial_connection_window_size(self, sz: impl Into<Option<u32>>) -> Self {
        Self {
            inner: self.inner.http2_initial_connection_window_size(sz),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::http2_max_frame_size`].
    pub fn http2_max_frame_size(self, sz: impl Into<Option<u32>>) -> Self {
        Self {
            inner: self.inner.http2_max_frame_size(sz),
            ..self
        }
    }

    delegate! {
        http2_prior_knowledge();
        http2_max_header_list_size(max_header_size_bytes: u32);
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
    /// See [`crate::ClientBuilder::tls_certs_merge`].
    pub fn tls_certs_merge(self, certs: impl IntoIterator<Item = Certificate>) -> Self {
        Self {
            inner: self.inner.tls_certs_merge(certs),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::tls_certs_only`].
    pub fn tls_certs_only(self, certs: impl IntoIterator<Item = Certificate>) -> Self {
        Self {
            inner: self.inner.tls_certs_only(certs),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::tls_kx_groups`].
    pub fn tls_kx_groups(self, groups: impl IntoIterator<Item = tls::KxGroup>) -> Self {
        Self {
            inner: self.inner.tls_kx_groups(groups),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::tls_ciphers`].
    pub fn tls_ciphers(self, ciphers: impl IntoIterator<Item = tls::Cipher>) -> Self {
        Self {
            inner: self.inner.tls_ciphers(ciphers),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::tls_backend_preconfigured`].
    pub fn tls_backend_preconfigured(self, tls: impl Any) -> Self {
        Self {
            inner: self.inner.tls_backend_preconfigured(tls),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::use_preconfigured_tls`].
    pub fn use_preconfigured_tls(self, tls: impl Any) -> Self {
        self.tls_backend_preconfigured(tls)
    }

    /// See [`crate::ClientBuilder::add_crls`].
    pub fn add_crls(self, crls: impl IntoIterator<Item = CertificateRevocationList>) -> Self {
        Self {
            inner: self.inner.add_crls(crls),
            ..self
        }
    }

    /// See [`crate::ClientBuilder::tls_crls_only`].
    pub fn tls_crls_only(self, crls: impl IntoIterator<Item = CertificateRevocationList>) -> Self {
        self.add_crls(crls)
    }

    delegate! {
        add_crl(crl: CertificateRevocationList);
        tls_ech(ech: tls::Ech);
        tls_info(tls_info: bool);
        add_root_certificate(cert: Certificate);
        identity(identity: Identity);
        tls_sni(tls_sni: bool);
        tls_version_min(version: tls::Version);
        min_tls_version(version: tls::Version);
        tls_version_max(version: tls::Version);
        max_tls_version(version: tls::Version);
        tls_backend_rustls();
        use_rustls_tls();
    }
}

impl From<crate::ClientBuilder> for ClientBuilder {
    fn from(inner: crate::ClientBuilder) -> Self {
        Self {
            inner,
            timeout: Some(DEFAULT_TIMEOUT),
        }
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// Constructs a client with the default configuration.
    ///
    /// # Panics
    ///
    /// If the client cannot be built, as [`ClientBuilder::build`] fails, or
    /// when called from within an async runtime. Use [`Client::builder`] to
    /// handle the error.
    #[must_use]
    #[allow(
        clippy::expect_used,
        reason = "reqwest's Client::new panics the same way"
    )]
    pub fn new() -> Self {
        ClientBuilder::new()
            .build()
            .expect("blocking Client::new()")
    }

    /// Creates a [`ClientBuilder`].
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Starts a `GET` request.
    pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    /// Starts a `POST` request.
    pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    /// Starts a `PUT` request.
    pub fn put<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    /// Starts a `PATCH` request.
    pub fn patch<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }

    /// Starts a `DELETE` request.
    pub fn delete<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    /// Starts a `HEAD` request.
    pub fn head<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    /// Starts a request with `method`.
    pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        RequestBuilder::new(self.clone(), self.inner.request(method, url))
    }

    /// Executes a request, returning once the response head arrives.
    ///
    /// # Errors
    ///
    /// As [`crate::Client::execute`], and if the timeout elapses.
    ///
    /// # Panics
    ///
    /// If called from within an async runtime.
    pub fn execute(&self, request: Request) -> crate::Result<Response> {
        let inner = wait(
            Some(&self.rt),
            self.timeout,
            Error::request,
            self.inner.execute(request),
        )?;
        Ok(Response::new(
            inner,
            Some(Arc::clone(&self.rt)),
            self.timeout,
        ))
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("inner", &self.inner)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("inner", &self.inner)
            .field("timeout", &self.timeout)
            .finish()
    }
}

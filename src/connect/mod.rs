mod socks;
pub(crate) mod tcp;

#[cfg(not(feature = "__tls"))]
use std::future::{Ready, ready};
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::pin::Pin;
#[cfg(unix)]
use std::sync::Arc;
use std::task::{Context, Poll};

#[cfg(feature = "__tls")]
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(feature = "__tls")]
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::{Host, Url};

use self::tcp::TcpOptions;
use crate::Error;
use crate::conn::Conn;
use crate::dns::{Endpoint, Resolver};
use crate::http1;
use crate::proxy::{Intercepted, Kind};
#[cfg(feature = "__tls")]
use crate::tls::{TlsConfigs, TlsInfo, Version};

#[derive(Debug)]
pub(crate) enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(feature = "__tls")]
    Tls(Box<TlsStream<Self>>),
}

macro_rules! each {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() {
            Self::Tcp($s) => $e,
            #[cfg(unix)]
            Self::Unix($s) => $e,
            #[cfg(feature = "__tls")]
            Self::Tls($s) => {
                let $s = $s.as_mut();
                $e
            }
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

/// A connection ready for requests.
#[derive(Debug)]
pub(crate) struct Connected {
    pub(crate) stream: Stream,
    pub(crate) remote: Option<SocketAddr>,
    /// ALPN chose HTTP/2.
    #[cfg(feature = "http2")]
    pub(crate) h2: bool,
    #[cfg(feature = "__tls")]
    pub(crate) tls_info: Option<TlsInfo>,
}

#[derive(Debug)]
pub(crate) struct Connector {
    #[cfg(feature = "__tls")]
    pub(crate) tls: TlsConfigs,
    #[cfg(feature = "__tls")]
    pub(crate) tls_info: bool,
    pub(crate) resolver: Resolver,
    pub(crate) tcp: TcpOptions,
    #[cfg(unix)]
    pub(crate) unix_socket: Option<Arc<Path>>,
    pub(crate) max_headers: usize,
}

impl Connector {
    /// Connects to `url`'s origin, through `proxy` if given. Name resolution,
    /// proxies and TLS all happen here, under the caller's connect timeout.
    pub(crate) async fn connect(
        &self,
        url: &Url,
        proxy: Option<&Intercepted>,
    ) -> crate::Result<Connected> {
        if !crate::client::scheme_supported(url) {
            return Err(Error::bad_scheme(url.clone()));
        }
        let (Some(host), Some(default_port)) = (url.host(), url.port_or_known_default()) else {
            return Err(Error::bad_scheme(url.clone()));
        };
        let https = url.scheme() == "https";
        let port = url.port().unwrap_or(default_port);

        #[cfg(unix)]
        if let Some(path) = &self.unix_socket {
            let stream = UnixStream::connect(path).await.map_err(Error::connect)?;
            return self
                .finish(Stream::Unix(stream), None, host, https, None)
                .await;
        }

        let Some(proxy) = proxy else {
            let endpoint = self.resolve(&host, url.port(), default_port, https).await?;
            let (tcp, addr) = self
                .tcp
                .connect(&endpoint.addrs)
                .await
                .map_err(Error::connect)?;
            return self
                .finish(Stream::Tcp(tcp), Some(addr), host, https, endpoint.ech)
                .await;
        };

        // Checked before the proxy is contacted, as it would learn the name.
        let proxy_resolves = matches!(
            proxy.kind,
            Kind::Http | Kind::Https | Kind::Socks5 { remote_dns: true }
        );
        if https && proxy_resolves && matches!(host, Host::Domain(_)) && self.ech_required() {
            return Err(Error::connect(
                "Ech::Required: no ECH through a proxy that resolves the name",
            ));
        }
        let proxy_addrs = match proxy.host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, proxy.port)],
            Err(_) => {
                self.resolver
                    .addrs(&proxy.host, Some(proxy.port), proxy.port)
                    .await?
            }
        };
        let (tcp, addr) = self
            .tcp
            .connect(&proxy_addrs)
            .await
            .map_err(Error::connect)?;
        let mut stream = Stream::Tcp(tcp);
        if proxy.kind == Kind::Https {
            stream = self.proxy_tls(stream, &proxy.host).await?;
        }
        match proxy.kind {
            Kind::Http | Kind::Https if !https => Ok(Connected {
                stream,
                remote: Some(addr),
                #[cfg(feature = "http2")]
                h2: false,
                #[cfg(feature = "__tls")]
                tls_info: None,
            }),
            Kind::Http | Kind::Https => {
                let stream = self.tunnel(stream, url, proxy).await?;
                // The proxy resolves the name, so no HTTPS records are
                // looked up here.
                self.finish(stream, Some(addr), host, https, None).await
            }
            Kind::Socks5 { remote_dns } => {
                let (dest, port, ech) = if let (Host::Domain(domain), true) = (&host, remote_dns) {
                    (socks::Dest::Domain(domain), port, None)
                } else {
                    let endpoint = self.resolve(&host, url.port(), default_port, https).await?;
                    let first = endpoint
                        .addrs
                        .first()
                        .ok_or_else(|| Error::dns("no addresses found"))?;
                    (socks::Dest::Ip(first.ip()), first.port(), endpoint.ech)
                };
                socks::connect(&mut stream, dest, port, proxy.credentials.as_ref())
                    .await
                    .map_err(Error::connect)?;
                self.finish(stream, Some(addr), host, https, ech).await
            }
        }
    }

    async fn resolve(
        &self,
        host: &Host<&str>,
        url_port: Option<u16>,
        default_port: u16,
        https: bool,
    ) -> crate::Result<Endpoint> {
        let port = url_port.unwrap_or(default_port);
        let ip: IpAddr = match *host {
            Host::Ipv4(ip) => ip.into(),
            Host::Ipv6(ip) => ip.into(),
            Host::Domain(domain) => {
                #[cfg(feature = "__tls")]
                if https && self.tls.wants_ech() {
                    return self.resolver.endpoint(domain, url_port, default_port).await;
                }
                let _ = https;
                let addrs = self.resolver.addrs(domain, url_port, default_port).await?;
                return Ok(Endpoint { addrs, ech: None });
            }
        };
        Ok(Endpoint {
            addrs: vec![SocketAddr::new(ip, port)],
            ech: None,
        })
    }

    /// Opens a `CONNECT` tunnel through an HTTP proxy (RFC 9110, section
    /// 9.3.6), whose response is parsed as strictly as any other.
    async fn tunnel(
        &self,
        stream: Stream,
        url: &Url,
        proxy: &Intercepted,
    ) -> crate::Result<Stream> {
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(Error::bad_scheme(url.clone()));
        };
        let head = http1::encode_connect(
            &format!("{host}:{port}"),
            proxy.auth.as_ref(),
            &proxy.headers,
        )
        .map_err(Error::builder)?;
        let mut conn = Conn::new(stream, None, None);
        conn.write_all(&head).await.map_err(Error::connect)?;
        let response = conn
            .read_head(self.max_headers)
            .await
            .map_err(Error::connect)?;
        if !response.status.is_success() {
            return Err(Error::connect(format!(
                "proxy refused the tunnel: {}",
                response.status
            )));
        }
        conn.into_stream()
            .ok_or_else(|| Error::connect("proxy sent data before the tunnel opened"))
    }

    #[cfg(feature = "__tls")]
    const fn ech_required(&self) -> bool {
        self.tls.ech_required()
    }

    #[cfg(not(feature = "__tls"))]
    #[expect(clippy::unused_self, reason = "the TLS build's signature")]
    const fn ech_required(&self) -> bool {
        false
    }

    #[cfg(feature = "__tls")]
    async fn proxy_tls(&self, stream: Stream, host: &str) -> crate::Result<Stream> {
        let name = server_name(host)?;
        let tls = TlsConnector::from(self.tls.proxy())
            .connect(name, stream)
            .await
            .map_err(Error::connect)?;
        Ok(Stream::Tls(Box::new(tls)))
    }

    #[cfg(not(feature = "__tls"))]
    #[expect(clippy::unused_self, reason = "the TLS build's signature")]
    fn proxy_tls(&self, _stream: Stream, _host: &str) -> Ready<crate::Result<Stream>> {
        ready(Err(Error::builder("https proxies need a TLS feature")))
    }

    #[cfg(feature = "__tls")]
    async fn finish(
        &self,
        stream: Stream,
        remote: Option<SocketAddr>,
        host: Host<&str>,
        https: bool,
        ech: Option<Vec<u8>>,
    ) -> crate::Result<Connected> {
        if !https {
            return Ok(Connected {
                stream,
                remote,
                #[cfg(feature = "http2")]
                h2: false,
                tls_info: None,
            });
        }
        let (name, (config, offered_ech)) = match host {
            Host::Domain(domain) => (server_name(domain)?, self.tls.for_name(ech.as_deref())?),
            Host::Ipv4(ip) => (
                ServerName::IpAddress(IpAddr::V4(ip).into()),
                (self.tls.for_ip(), false),
            ),
            Host::Ipv6(ip) => (
                ServerName::IpAddress(IpAddr::V6(ip).into()),
                (self.tls.for_ip(), false),
            ),
        };
        let tls = TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(Error::connect)?;
        let (_, session) = tls.get_ref();
        // rustls fails a rejected offer itself; this guards that promise.
        if offered_ech && session.ech_status() != rustls::client::EchStatus::Accepted {
            return Err(Error::connect("the server did not accept ECH"));
        }
        #[cfg(feature = "http2")]
        let h2 = session.alpn_protocol() == Some(b"h2");
        let tls_info = self.tls_info.then(|| TlsInfo {
            peer_certificate: session
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|cert| cert.to_vec()),
            version: session.protocol_version().and_then(|v| match v {
                rustls::ProtocolVersion::TLSv1_2 => Some(Version::TLS_1_2),
                rustls::ProtocolVersion::TLSv1_3 => Some(Version::TLS_1_3),
                _ => None,
            }),
        });
        Ok(Connected {
            stream: Stream::Tls(Box::new(tls)),
            remote,
            #[cfg(feature = "http2")]
            h2,
            tls_info,
        })
    }

    #[cfg(not(feature = "__tls"))]
    #[expect(clippy::unused_self, reason = "the TLS build's signature")]
    fn finish(
        &self,
        stream: Stream,
        remote: Option<SocketAddr>,
        _host: Host<&str>,
        https: bool,
        _ech: Option<Vec<u8>>,
    ) -> Ready<crate::Result<Connected>> {
        if https {
            return ready(Err(Error::builder("https needs a TLS feature")));
        }
        ready(Ok(Connected {
            stream,
            remote,
            #[cfg(feature = "http2")]
            h2: false,
        }))
    }
}

#[cfg(feature = "__tls")]
fn server_name(domain: &str) -> crate::Result<ServerName<'static>> {
    ServerName::try_from(domain.to_owned()).map_err(Error::connect)
}

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream};

/// Whether keepalive intervals and retries, `TCP_USER_TIMEOUT` and binding
/// to a device are available.
pub(crate) const EXTENDED_OPTIONS: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "fuchsia"
));

#[derive(Debug, Clone, Default)]
pub(crate) struct TcpOptions {
    pub(crate) nodelay: bool,
    pub(crate) local_address: Option<IpAddr>,
    pub(crate) keepalive: Option<Duration>,
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_retries: Option<u32>,
    pub(crate) user_timeout: Option<Duration>,
    pub(crate) interface: Option<String>,
}

impl TcpOptions {
    pub(crate) const fn uses_extended(&self) -> bool {
        self.keepalive_interval.is_some()
            || self.keepalive_retries.is_some()
            || self.user_timeout.is_some()
            || self.interface.is_some()
    }

    /// Tries each address in turn, skipping those of another family than
    /// the local address.
    pub(crate) async fn connect(
        &self,
        addrs: &[SocketAddr],
    ) -> io::Result<(TcpStream, SocketAddr)> {
        let mut last = io::Error::other("no address matches the local address's family");
        for &addr in addrs {
            if self
                .local_address
                .is_some_and(|l| l.is_ipv4() != addr.is_ipv4())
            {
                continue;
            }
            match self.connect_one(addr).await {
                Ok(tcp) => return Ok((tcp, addr)),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn connect_one(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        if let Some(local) = self.local_address {
            socket.bind(&SocketAddr::new(local, 0).into())?;
        }
        if let Some(time) = self.keepalive {
            socket.set_tcp_keepalive(&self.keepalive(time))?;
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
        {
            if let Some(timeout) = self.user_timeout {
                socket.set_tcp_user_timeout(Some(timeout))?;
            }
            if let Some(interface) = &self.interface {
                socket.bind_device(Some(interface.as_bytes()))?;
            }
        }
        let socket = TcpSocket::from_std_stream(socket.into());
        socket.set_nodelay(self.nodelay)?;
        socket.connect(addr).await
    }

    const fn keepalive(&self, time: Duration) -> TcpKeepalive {
        let keepalive = TcpKeepalive::new().with_time(time);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
        let keepalive = {
            let keepalive = match self.keepalive_interval {
                Some(interval) => keepalive.with_interval(interval),
                None => keepalive,
            };
            match self.keepalive_retries {
                Some(retries) => keepalive.with_retries(retries),
                None => keepalive,
            }
        };
        keepalive
    }
}

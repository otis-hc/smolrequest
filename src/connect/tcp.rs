use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::Poll;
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

/// How long an address has to connect before the next is tried beside it, as
/// RFC 8305, section 5 recommends.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

type Outcome = (io::Result<TcpStream>, SocketAddr);
type Attempt<'a> = Pin<Box<dyn Future<Output = Outcome> + Send + 'a>>;

/// The first attempt to finish, removed from `attempts`.
async fn first(attempts: &mut Vec<Attempt<'_>>) -> Outcome {
    poll_fn(|cx| {
        let done = attempts.iter_mut().enumerate().find_map(|(i, attempt)| {
            match attempt.as_mut().poll(cx) {
                Poll::Ready(outcome) => Some((i, outcome)),
                Poll::Pending => None,
            }
        });
        done.map_or(Poll::Pending, |(i, outcome)| {
            drop(attempts.remove(i));
            Poll::Ready(outcome)
        })
    })
    .await
}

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

    /// Tries the addresses in order, each once the one before has failed or
    /// had [`ATTEMPT_DELAY`], and keeps the first to connect. Those of
    /// another family than the local address are skipped.
    pub(crate) async fn connect(
        &self,
        addrs: &[SocketAddr],
    ) -> io::Result<(TcpStream, SocketAddr)> {
        let mut last = io::Error::other("no address matches the local address's family");
        let mut untried = addrs.iter().copied().filter(|addr| {
            self.local_address
                .is_none_or(|l| l.is_ipv4() == addr.is_ipv4())
        });
        let mut attempts: Vec<Attempt<'_>> = Vec::new();
        loop {
            if let Some(addr) = untried.next() {
                attempts.push(Box::pin(
                    async move { (self.connect_one(addr).await, addr) },
                ));
            } else if attempts.is_empty() {
                return Err(last);
            }
            match tokio::time::timeout(ATTEMPT_DELAY, first(&mut attempts)).await {
                Ok((Ok(tcp), addr)) => return Ok((tcp, addr)),
                Ok((Err(e), _)) => last = e,
                Err(_) => {}
            }
        }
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

//! A SOCKS5 `CONNECT` (RFC 1928), with username and password
//! authentication (RFC 1929) when the proxy asks for it.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const USER_PASS: u8 = 2;
const USER_PASS_VERSION: u8 = 1;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

pub(crate) enum Dest<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

fn fail(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, msg)
}

fn len_u8(field: &[u8], what: &'static str) -> io::Result<u8> {
    u8::try_from(field.len())
        .ok()
        .filter(|&len| len > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, what))
}

pub(crate) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    dest: Dest<'_>,
    port: u16,
    credentials: Option<&(Vec<u8>, Vec<u8>)>,
) -> io::Result<()> {
    let greeting: &[u8] = match credentials {
        Some(_) => &[VERSION, 2, NO_AUTH, USER_PASS],
        None => &[VERSION, 1, NO_AUTH],
    };
    stream.write_all(greeting).await?;
    let mut choice = [0_u8; 2];
    stream.read_exact(&mut choice).await?;
    match (choice, credentials) {
        ([VERSION, NO_AUTH], _) => {}
        ([VERSION, USER_PASS], Some((user, pass))) => authenticate(stream, user, pass).await?,
        _ => return Err(fail("SOCKS5 proxy offered no acceptable authentication")),
    }

    let mut request = vec![VERSION, CONNECT, 0];
    match dest {
        Dest::Ip(IpAddr::V4(ip)) => {
            request.push(IPV4);
            request.extend(ip.octets());
        }
        Dest::Ip(IpAddr::V6(ip)) => {
            request.push(IPV6);
            request.extend(ip.octets());
        }
        Dest::Domain(domain) => {
            request.push(DOMAIN);
            request.push(len_u8(domain.as_bytes(), "domain too long for SOCKS5")?);
            request.extend_from_slice(domain.as_bytes());
        }
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await?;
    let [VERSION, status, 0, kind] = reply else {
        return Err(fail("malformed SOCKS5 reply"));
    };
    if status != 0 {
        return Err(fail(match status {
            1 => "SOCKS5: general failure",
            2 => "SOCKS5: connection not allowed by ruleset",
            3 => "SOCKS5: network unreachable",
            4 => "SOCKS5: host unreachable",
            5 => "SOCKS5: connection refused",
            6 => "SOCKS5: TTL expired",
            7 => "SOCKS5: command not supported",
            8 => "SOCKS5: address type not supported",
            _ => "SOCKS5: unknown failure",
        }));
    }
    // The bound address and port, unused.
    let bound = match kind {
        IPV4 => 4 + 2,
        IPV6 => 16 + 2,
        DOMAIN => usize::from(stream.read_u8().await?).saturating_add(2),
        _ => return Err(fail("malformed SOCKS5 reply")),
    };
    let mut skip = vec![0_u8; bound];
    stream.read_exact(&mut skip).await?;
    Ok(())
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &[u8],
    pass: &[u8],
) -> io::Result<()> {
    let mut request = vec![
        USER_PASS_VERSION,
        len_u8(user, "SOCKS5 username must be 1 to 255 bytes")?,
    ];
    request.extend_from_slice(user);
    request.push(len_u8(pass, "SOCKS5 password must be 1 to 255 bytes")?);
    request.extend_from_slice(pass);
    stream.write_all(&request).await?;
    let mut reply = [0_u8; 2];
    stream.read_exact(&mut reply).await?;
    match reply {
        [USER_PASS_VERSION, 0] => Ok(()),
        _ => Err(fail("SOCKS5 authentication failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speaks_rfc1928_with_rfc1929_auth() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let port = rand::random::<u16>();
        let creds = (
            b"user".to_vec(),
            format!("{:x}", rand::random::<u32>()).into_bytes(),
        );
        let mut expected = vec![5, 2, 0, 2, 1, 4];
        expected.extend_from_slice(b"user");
        expected.push(u8::try_from(creds.1.len()).unwrap());
        expected.extend_from_slice(&creds.1);
        expected.extend_from_slice(&[5, 1, 0, 3, 11]);
        expected.extend_from_slice(b"example.org");
        expected.extend(port.to_be_bytes());

        let replies = [
            &[5, 2][..],
            &[1, 0],
            &[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80],
        ]
        .concat();
        let mut mock = mock_stream(&replies, &expected);
        rt.block_on(connect(
            &mut mock,
            Dest::Domain("example.org"),
            port,
            Some(&creds),
        ))
        .unwrap();
    }

    /// Replays `replies` and checks that exactly `expected` was written.
    fn mock_stream(replies: &[u8], expected: &[u8]) -> Mock {
        Mock {
            read: replies.to_vec(),
            expected: expected.to_vec(),
            written: Vec::new(),
        }
    }

    struct Mock {
        read: Vec<u8>,
        expected: Vec<u8>,
        written: Vec<u8>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            assert_eq!(self.written, self.expected);
            assert!(self.read.is_empty(), "reply left unread");
        }
    }

    impl AsyncRead for Mock {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let n = buf.remaining().min(self.read.len());
            buf.put_slice(&self.read[..n]);
            self.read.drain(..n);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Mock {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
}

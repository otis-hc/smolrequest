//! A scripted HTTP/1.1 server: each request goes to a handler that returns
//! the raw response bytes, or nothing to close the connection.
#![allow(dead_code, reason = "each test crate uses a part")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Runs a test on a fresh runtime, which also drives the servers it spawns.
pub(crate) fn run(test: impl Future<Output = TestResult>) -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(test)
}

pub(crate) type Handler = Arc<dyn Fn(&Req) -> Vec<u8> + Send + Sync>;

#[derive(Debug)]
pub(crate) struct Req {
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

impl Req {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    pub(crate) fn target(&self) -> &str {
        self.head.split(' ').nth(1).unwrap_or_default()
    }
}

#[derive(Debug)]
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    pub(crate) connections: Arc<AtomicUsize>,
}

impl Server {
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

pub(crate) async fn serve(
    handler: impl Fn(&Req) -> Vec<u8> + Send + Sync + 'static,
) -> io::Result<Server> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server = Server {
        addr: listener.local_addr()?,
        connections: Arc::default(),
    };
    let connections = Arc::clone(&server.connections);
    let handler: Handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_conn(stream, Arc::clone(&handler)));
        }
    });
    Ok(server)
}

pub(crate) async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    handler: Handler,
) -> io::Result<()> {
    let mut buf = Vec::new();
    loop {
        let head_end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at.saturating_add(4);
            }
            if stream.read_buf(&mut buf).await? == 0 {
                return Ok(());
            }
        };
        let rest = buf.split_off(head_end);
        let head = String::from_utf8_lossy(&buf).into_owned();
        buf = rest;
        let mut req = Req {
            head,
            body: Vec::new(),
        };
        if req.header("transfer-encoding") == Some("chunked") {
            loop {
                let line = read_line(&mut stream, &mut buf).await?;
                let len = usize::from_str_radix(&line, 16).map_err(io::Error::other)?;
                let mut chunk = read_exact(&mut stream, &mut buf, len.saturating_add(2)).await?;
                if len == 0 {
                    break;
                }
                chunk.truncate(len);
                req.body.append(&mut chunk);
            }
        } else {
            let len: usize = req
                .header("content-length")
                .map_or(Ok(0), str::parse)
                .map_err(io::Error::other)?;
            req.body = read_exact(&mut stream, &mut buf, len).await?;
        }
        let response = handler(&req);
        if response.is_empty() {
            return Ok(());
        }
        stream.write_all(&response).await?;
    }
}

async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    len: usize,
) -> io::Result<Vec<u8>> {
    while buf.len() < len {
        if stream.read_buf(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    let rest = buf.split_off(len);
    Ok(std::mem::replace(buf, rest))
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> io::Result<String> {
    loop {
        if let Some(at) = buf.windows(2).position(|w| w == b"\r\n") {
            let mut line = read_exact(stream, buf, at.saturating_add(2)).await?;
            line.truncate(at);
            return String::from_utf8(line).map_err(io::Error::other);
        }
        if stream.read_buf(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

pub(crate) fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len()).into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

pub(crate) fn random_bytes(max: usize) -> Vec<u8> {
    (0..rand::random_range(1..=max))
        .map(|_| rand::random())
        .collect()
}

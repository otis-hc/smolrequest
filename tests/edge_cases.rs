//! Edge cases of redirects, uploads, cancellation and connecting.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::{TestResult, random_bytes, response, serve};
use smolrequest::header::{HOST, HeaderMap, HeaderValue};
use smolrequest::{Client, Proxy, redirect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves one connection: reads the request head, then hands the socket over.
async fn raw_server<F>(
    script: impl FnOnce(tokio::net::TcpStream) -> F + Send + 'static,
) -> std::io::Result<SocketAddr>
where
    F: Future<Output = std::io::Result<()>> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await?);
        }
        script(stream).await
    });
    Ok(addr)
}

#[test]
fn a_policy_that_stops_returns_any_redirect() -> TestResult {
    common::run(async {
        let server =
            serve(|_| response("302 Found", &[("location", "ftp://a.test/")], b"")).await?;
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .build()?;
        assert_eq!(client.get(server.url("/")).send().await?.status(), 302);
        let following = Client::new().get(server.url("/")).send().await;
        assert!(following.err().ok_or("followed to ftp")?.is_redirect());
        Ok(())
    })
}

#[test]
fn sensitive_headers_stay_with_their_origin() -> TestResult {
    common::run(async {
        let other = serve(|req| {
            let seen = req.header("x-api-key").unwrap_or("none");
            response("200 OK", &[], seen.as_bytes())
        })
        .await?;
        let to = other.url("/");
        let origin = serve(move |_| response("302 Found", &[("location", &to)], b"")).await?;
        let mut key = HeaderValue::try_from(format!("{:x}", rand::random::<u128>()))?;
        key.set_sensitive(true);
        let mut defaults = HeaderMap::new();
        defaults.insert("x-api-key", key);
        let client = Client::builder().default_headers(defaults).build()?;
        let seen = client.get(origin.url("/")).send().await?.text().await?;
        assert_eq!(seen, "none");
        Ok(())
    })
}

#[test]
fn an_early_answer_to_an_unfinished_upload_is_returned() -> TestResult {
    common::run(async {
        let addr = raw_server(|mut stream| async move {
            let answer = response("413 Content Too Large", &[("connection", "close")], b"no");
            stream.write_all(&answer).await?;
            stream.shutdown().await?;
            // Reads on for a while, then closes with the upload unfinished.
            let mut taken = stream.take(1 << 20);
            tokio::io::copy(&mut taken, &mut tokio::io::sink()).await?;
            Ok(())
        })
        .await?;
        let res = Client::new()
            .post(format!("http://{addr}/"))
            .body(vec![0_u8; 32 << 20])
            .send()
            .await?;
        assert_eq!(res.status(), 413);
        Ok(())
    })
}

#[test]
fn a_cancelled_read_resumes_inside_the_trailers() -> TestResult {
    common::run(async {
        let body = random_bytes(4_096);
        let sent = body.clone();
        let addr = raw_server(|mut stream| async move {
            let head = format!(
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n",
                sent.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&sent).await?;
            stream.write_all(b"\r\n0\r\nx-a: 1\r\n").await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            stream.write_all(b"x-b: 2\r\n\r\n").await
        })
        .await?;
        let mut res = Client::new().get(format!("http://{addr}/")).send().await?;
        let mut got = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(50), res.chunk()).await {
                Ok(Ok(Some(chunk))) => got.extend_from_slice(&chunk),
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {}
            }
        }
        assert_eq!(got, body);
        Ok(())
    })
}

#[test]
fn a_length_on_an_interim_response_is_refused() -> TestResult {
    common::run(async {
        let server = serve(|req| {
            let mut out = b"HTTP/1.1 103 Early Hints\r\ncontent-length: 5\r\n\r\n".to_vec();
            out.extend(response("200 OK", &[], &req.body));
            out
        })
        .await?;
        let res = Client::new().get(server.url("/")).send().await;
        assert!(res.err().ok_or("accepted")?.is_request());
        Ok(())
    })
}

#[test]
fn two_host_headers_are_refused() -> TestResult {
    common::run(async {
        let server = serve(|_| response("200 OK", &[], b"")).await?;
        let twice = Client::new()
            .get(server.url("/"))
            .header(HOST, "a.test")
            .header(HOST, "b.test");
        assert!(twice.send().await.err().ok_or("sent")?.is_builder());
        Ok(())
    })
}

/// 192.0.2.0/24 (RFC 5737) is never assigned, so connecting there hangs or
/// fails, depending on the network.
#[test]
fn an_unresponsive_address_does_not_hold_up_the_next() -> TestResult {
    common::run(async {
        let server = serve(|_| response("200 OK", &[], b"")).await?;
        let dead: SocketAddr = "192.0.2.1:80".parse()?;
        let client = Client::builder()
            .resolve_to_addrs("multi.test", &[dead, server.addr])
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        let start = Instant::now();
        let url = format!("http://multi.test:{}/", server.addr.port());
        assert_eq!(client.get(url).send().await?.status(), 200);
        assert!(start.elapsed() < Duration::from_secs(2));
        Ok(())
    })
}

#[test]
fn urls_without_a_host_do_not_show_credentials() -> TestResult {
    let secret = format!("s{:x}", rand::random::<u64>());
    let request = Client::new().get(format!("user:{secret}@a.test")).build();
    let proxy = Proxy::all(format!("user:{secret}@a.test:99999"));
    for error in [request.err(), proxy.err()] {
        let error = error.ok_or("accepted")?;
        assert!(!format!("{error}{error:?}").contains(&secret), "{error}");
    }
    Ok(())
}

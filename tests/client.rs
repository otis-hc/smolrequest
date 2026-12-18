//! The async client against a scripted local server.

mod common;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{Req, TestResult, random_bytes, response, serve};
use smolrequest::dns::{Name, Resolve, Resolving};
use smolrequest::header::{AUTHORIZATION, HeaderMap};
use smolrequest::{Client, Proxy, retry};

#[test]
fn echoes_over_one_connection() -> TestResult {
    common::run(async {
        let server = serve(|req| response("200 OK", &[], &req.body)).await?;
        let client = Client::new();
        for _ in 0..3 {
            let body = random_bytes(100_000);
            let res = client
                .post(server.url("/"))
                .body(body.clone())
                .send()
                .await?;
            assert_eq!(res.content_length(), Some(u64::try_from(body.len())?));
            assert_eq!(res.bytes().await?, body);
        }
        assert_eq!(server.connections(), 1);
        Ok(())
    })
}

fn chunked(mut body: &[u8]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    while let Some((chunk, rest)) =
        body.split_at_checked(rand::random_range(1..=4096).min(body.len()))
    {
        if chunk.is_empty() {
            break;
        }
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
        body = rest;
    }
    out.extend_from_slice(b"0\r\nx-trailer: 1\r\n\r\n");
    out
}

#[test]
fn streams_chunked_bodies_and_reuses_the_connection() -> TestResult {
    common::run(async {
        let body = random_bytes(50_000);
        let wire = chunked(&body);
        let server = serve(move |_| wire.clone()).await?;
        let client = Client::new();
        let mut res = client.get(server.url("/")).send().await?;
        let mut got = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, body);
        assert_eq!(
            client.get(server.url("/")).send().await?.bytes().await?,
            body
        );
        assert_eq!(server.connections(), 1);
        Ok(())
    })
}

fn echo_auth(req: &Req) -> Vec<u8> {
    response(
        "200 OK",
        &[],
        req.header("authorization").unwrap_or("none").as_bytes(),
    )
}

#[test]
fn redirects_drop_credentials_across_origins() -> TestResult {
    common::run(async {
        let other = serve(echo_auth).await?;
        let to = other.url("/end");
        let origin = serve(move |req| match req.target() {
            "/cross" => response("307 Temporary Redirect", &[("location", &to)], b""),
            "/same" => response("302 Found", &[("location", "/end")], b""),
            "/loop" => response("302 Found", &[("location", "/loop")], b""),
            _ => echo_auth(req),
        })
        .await?;
        // A default header, merged once: redirects strip it like a
        // request's own.
        let token = format!("{:x}", rand::random::<u128>());
        let mut defaults = HeaderMap::new();
        defaults.insert(AUTHORIZATION, format!("Bearer {token}").parse()?);
        let client = Client::builder().default_headers(defaults).build()?;
        let get = |path| client.get(origin.url(path)).send();

        assert_eq!(get("/same").await?.text().await?, format!("Bearer {token}"));
        let res = get("/cross").await?;
        assert_eq!(res.url().port(), Some(other.addr.port()));
        assert_eq!(res.text().await?, "none");
        assert!(
            get("/loop")
                .await
                .err()
                .ok_or("endless redirects followed")?
                .is_redirect()
        );
        Ok(())
    })
}

#[test]
fn enforces_size_and_time_limits() -> TestResult {
    common::run(async {
        let body = random_bytes(10_000);
        let limit = body.len().saturating_sub(1);
        let server = serve(move |_| response("200 OK", &[], &body)).await?;
        let client = Client::builder()
            .max_response_body_size(limit)
            .read_timeout(Duration::from_millis(200))
            .build()?;
        let res = client.get(server.url("/")).send().await?;
        assert!(
            res.bytes()
                .await
                .err()
                .ok_or("oversized body read")?
                .is_body()
        );

        // The kernel completes the handshake; nothing ever answers.
        let silent = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/", silent.local_addr()?);
        assert!(
            client
                .get(url)
                .send()
                .await
                .err()
                .ok_or("no timeout")?
                .is_timeout()
        );
        Ok(())
    })
}

#[test]
fn http_proxy_gets_the_absolute_url_and_its_credentials() -> TestResult {
    common::run(async {
        let proxy = serve(|req| {
            let seen = format!(
                "{} {}",
                req.target(),
                req.header("proxy-authorization").unwrap_or("none")
            );
            response("200 OK", &[], seen.as_bytes())
        })
        .await?;
        let password = format!("{:x}", rand::random::<u64>());
        let client = Client::builder()
            .proxy(Proxy::http(proxy.addr.to_string())?.basic_auth("user", &password))
            .build()?;
        let seen = client
            .get("http://origin.test/a?b")
            .send()
            .await?
            .text()
            .await?;
        let (target, auth) = seen.split_once(' ').ok_or("no proxy request")?;
        assert_eq!(target, "http://origin.test/a?b");
        assert!(auth.starts_with("Basic "));
        // A proxy for http only leaves other schemes alone: nothing listens here.
        let direct = client.get("https://127.0.0.1:1/").send().await;
        assert!(direct.is_err(), "https went through an http proxy");
        Ok(())
    })
}

#[derive(Debug)]
struct To(SocketAddr);

impl Resolve for To {
    fn resolve(&self, name: Name) -> Resolving {
        let addr = self.0;
        Box::pin(async move {
            assert_eq!(name.as_str(), "service.test");
            let addrs: smolrequest::dns::Addrs = Box::new(std::iter::once(addr));
            Ok(addrs)
        })
    }
}

#[test]
fn retries_what_the_policy_classifies_with_a_custom_resolver() -> TestResult {
    common::run(async {
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        let server = serve(move |req| match count.fetch_add(1, Ordering::SeqCst) {
            0 => response("503 Service Unavailable", &[], b""),
            _ => response("200 OK", &[], &req.body),
        })
        .await?;
        let policy = retry::for_host("service.test").classify_fn(|rr| {
            if rr.status().is_some_and(|s| s.is_server_error()) {
                rr.retryable()
            } else {
                rr.success()
            }
        });
        let client = Client::builder()
            .dns_resolver(To(server.addr))
            .retry(policy)
            .build()?;
        let body = random_bytes(10_000);
        let url = format!("http://service.test:{}/", server.addr.port());
        let res = client.put(url).body(body.clone()).send().await?;
        assert_eq!(res.status(), 200);
        assert_eq!(res.bytes().await?, body);
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        Ok(())
    })
}

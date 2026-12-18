//! HTTPS against a local rustls server whose certificate chains to a test CA
//! (tests/fixtures; the CA's key was discarded after signing).
#![cfg(feature = "glomar")]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Handler, Req, TestResult, random_bytes, response, serve_conn};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use smolrequest::tls::Ech;
use smolrequest::{Certificate, Client, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn fixture(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", name]
        .iter()
        .collect()
}

/// A TLS echo server for `localhost`, and the CA its certificate chains to.
async fn tls_server() -> Result<(SocketAddr, Certificate), Box<dyn std::error::Error>> {
    let chain =
        CertificateDer::pem_file_iter(fixture("leaf.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(fixture("leaf.key"))?;
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(glomar_rustls::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handler: Handler = Arc::new(|req: &Req| match req.target() {
        "/down" => response("302 Found", &[("location", "http://localhost/")], b""),
        _ => response("200 OK", &[], &req.body),
    });
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, handler) = (acceptor.clone(), Arc::clone(&handler));
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    serve_conn(tls, handler).await.ok();
                }
            });
        }
    });
    Ok((
        addr,
        Certificate::from_pem(&std::fs::read(fixture("ca.pem"))?)?,
    ))
}

#[test]
fn verifies_and_never_downgrades() -> TestResult {
    common::run(async {
        let (addr, ca) = tls_server().await?;
        let client = Client::builder()
            .tls_certs_only([ca])
            .resolve("localhost", addr)
            .build()?;
        let url = format!("https://localhost:{}/", addr.port());
        let body = random_bytes(10_000);
        let res = client.post(&url).body(body.clone()).send().await?;
        assert_eq!(res.bytes().await?, body);
        let down = client.get(format!("{url}down")).send().await;
        assert!(down.err().ok_or("followed https to http")?.is_redirect());

        let untrusting = Client::builder().resolve("localhost", addr).build()?;
        let err = untrusting
            .get(&url)
            .send()
            .await
            .err()
            .ok_or("trusted the test CA")?;
        assert!(err.is_connect());
        Ok(())
    })
}

/// An HTTP proxy that opens one CONNECT tunnel, to `origin` whatever is asked.
async fn connect_proxy(origin: SocketAddr) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await?);
        }
        assert!(head.starts_with(b"CONNECT localhost:"));
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
        let mut server = TcpStream::connect(origin).await?;
        tokio::io::copy_bidirectional(&mut client, &mut server).await
    });
    Ok(addr)
}

#[test]
fn tunnels_through_a_proxy_and_required_ech_fails_closed() -> TestResult {
    common::run(async {
        let (addr, ca) = tls_server().await?;
        let proxy = connect_proxy(addr).await?;
        let client = Client::builder()
            .tls_certs_only([ca.clone()])
            .proxy(Proxy::https(proxy.to_string())?)
            .build()?;
        let body = random_bytes(10_000);
        let url = format!("https://localhost:{}/", addr.port());
        let res = client.post(&url).body(body.clone()).send().await?;
        assert_eq!(res.bytes().await?, body);

        // No resolver here serves HTTPS records, so there is no ECH config.
        let strict = Client::builder()
            .tls_certs_only([ca])
            .tls_ech(Ech::Required)
            .resolve("localhost", addr)
            .build()?;
        let err = strict
            .get(&url)
            .send()
            .await
            .err()
            .ok_or("sent without ECH")?;
        assert!(err.is_connect() && format!("{err:?}").contains("ECH"));

        // A tunnel would tell the proxy the name, so it is never opened.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let tunnelled = Client::builder()
            .tls_ech(Ech::Required)
            .proxy(Proxy::all(listener.local_addr()?.to_string())?)
            .build()?;
        let err = tunnelled
            .get(&url)
            .send()
            .await
            .err()
            .ok_or("sent without ECH")?;
        assert!(err.is_connect() && format!("{err:?}").contains("ECH"));
        let accepted = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(accepted.is_err(), "the proxy was contacted");
        Ok(())
    })
}

//! HTTP/2 with prior knowledge against an h2 server.
#![cfg(feature = "http2")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use common::{TestResult, random_bytes};
use smolrequest::{Client, Version};
use tokio::net::TcpListener;

async fn echo(
    mut req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) -> Result<(), h2::Error> {
    let mut body = Vec::new();
    while let Some(chunk) = req.body_mut().data().await {
        let chunk = chunk?;
        req.body_mut()
            .flow_control()
            .release_capacity(chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    let mut send = respond.send_response(http::Response::new(()), false)?;
    send.send_data(body.into(), true)
}

#[test]
fn multiplexes_requests_over_one_connection() -> TestResult {
    common::run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(tcp).await?;
                    while let Some(stream) = conn.accept().await {
                        let (req, respond) = stream?;
                        tokio::spawn(echo(req, respond));
                    }
                    Ok::<_, h2::Error>(())
                });
            }
        });

        let oversized = Client::builder().http2_max_frame_size(1 << 24).build();
        assert!(oversized.is_err(), "a frame size h2 rejects with a panic");
        let client = Client::builder().http2_prior_knowledge().build()?;
        let url = format!("http://{addr}/");
        let exchange = |client: Client, url: String| async move {
            let body = random_bytes(100_000);
            let res = client.post(url).body(body.clone()).send().await?;
            assert_eq!(res.version(), Version::HTTP_2);
            assert_eq!(res.bytes().await?, body);
            Ok::<_, smolrequest::Error>(())
        };
        exchange(client.clone(), url.clone()).await?;
        let tasks: Vec<_> = (0..4)
            .map(|_| tokio::spawn(exchange(client.clone(), url.clone())))
            .collect();
        for task in tasks {
            task.await??;
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        Ok(())
    })
}

/// Accepts connections and hands each request, with its responder, to `f`.
async fn serve_h2<F>(
    f: impl Fn(http::Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> F
    + Clone
    + Send
    + 'static,
) -> std::io::Result<String>
where
    F: Future<Output = Result<(), h2::Error>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/", listener.local_addr()?);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let f = f.clone();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(tcp).await?;
                while let Some(stream) = conn.accept().await {
                    let (req, respond) = stream?;
                    tokio::spawn(f(req, respond));
                }
                Ok::<_, h2::Error>(())
            });
        }
    });
    Ok(url)
}

#[test]
fn an_upload_refused_midway_is_retried_or_answered() -> TestResult {
    common::run(async {
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&attempts);
        let url = serve_h2(move |req, mut respond| {
            let attempt = seen.fetch_add(1, Ordering::SeqCst);
            async move {
                // Lets the upload fill its window first.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                if attempt == 0 {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                } else {
                    let answer = http::Response::builder().status(413).body(());
                    // Dropping the request then resets the stream with NO_ERROR.
                    respond.send_response(answer.unwrap_or_default(), true)?;
                }
                drop(req);
                Ok(())
            }
        })
        .await?;
        let client = Client::builder().http2_prior_knowledge().build()?;
        let res = client.post(url).body(vec![0_u8; 1 << 20]).send().await?;
        assert_eq!(res.status(), 413);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        Ok(())
    })
}

#[test]
fn an_explicit_host_becomes_the_authority() -> TestResult {
    common::run(async {
        let url = serve_h2(|req, mut respond| async move {
            let authority = req.uri().authority().map(ToString::to_string);
            let mut send = respond.send_response(http::Response::new(()), false)?;
            send.send_data(authority.unwrap_or_default().into(), true)
        })
        .await?;
        let client = Client::builder().http2_prior_knowledge().build()?;
        let res = client
            .get(url)
            .header("host", "virtual.test")
            .send()
            .await?;
        assert_eq!(res.text().await?, "virtual.test");
        Ok(())
    })
}

#[test]
fn an_idempotent_request_lost_with_its_connection_is_resent() -> TestResult {
    common::run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        // Each connection answers one request and breaks at the next.
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut conn = h2::server::handshake(tcp).await?;
                    let mut answered = false;
                    while let Some(stream) = conn.accept().await {
                        let (_, mut respond) = stream?;
                        if answered {
                            break;
                        }
                        respond.send_response(http::Response::new(()), true)?;
                        answered = true;
                    }
                    Ok::<_, h2::Error>(())
                });
            }
        });
        let client = Client::builder().http2_prior_knowledge().build()?;
        for _ in 0..2 {
            assert_eq!(client.get(&url).send().await?.status(), 200);
        }
        assert!(client.post(&url).send().await.is_err(), "a POST was resent");
        Ok(())
    })
}

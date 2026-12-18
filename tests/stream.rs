//! Streamed request and response bodies.
#![cfg(feature = "stream")]

mod common;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use common::{TestResult, random_bytes, response, serve};
use futures_core::Stream;
use smolrequest::{Body, Client};

struct Chunks(std::vec::IntoIter<Vec<u8>>);

impl Stream for Chunks {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.next().map(Ok))
    }
}

/// A body whose producer never yields.
struct Stalled;

impl Stream for Stalled {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Pending
    }
}

#[test]
fn a_stalled_upload_ends_at_the_total_timeout() -> TestResult {
    common::run(async {
        let server = serve(|req| response("200 OK", &[], &req.body)).await?;
        let client = Client::builder()
            .timeout(Duration::from_millis(200))
            .build()?;
        let err = client
            .post(server.url("/"))
            .body(Body::wrap_stream(Stalled))
            .send()
            .await
            .err()
            .ok_or("a stalled upload completed")?;
        assert!(err.is_timeout(), "{err:?}");
        Ok(())
    })
}

#[test]
fn streams_both_ways() -> TestResult {
    common::run(async {
        let server = serve(|req| response("200 OK", &[], &req.body)).await?;
        let chunks: Vec<Vec<u8>> = (0..rand::random_range(1..16))
            .map(|_| random_bytes(10_000))
            .collect();
        let body = chunks.concat();
        let res = Client::new()
            .post(server.url("/"))
            .body(Body::wrap_stream(Chunks(chunks.into_iter())))
            .send()
            .await?;
        let mut stream = std::pin::pin!(res.bytes_stream());
        let mut got = Vec::new();
        while let Some(chunk) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
            got.extend_from_slice(&chunk?);
        }
        assert_eq!(got, body);
        Ok(())
    })
}

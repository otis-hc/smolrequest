//! The blocking client against a scripted local server.
#![cfg(feature = "blocking")]

mod common;

use std::io::Read as _;
use std::net::TcpListener;
use std::time::Duration;

use common::{TestResult, random_bytes, response, serve};
use smolrequest::blocking::Client;

#[test]
fn reads_and_times_out() -> TestResult {
    let rt = tokio::runtime::Runtime::new()?;
    let server = rt.block_on(serve(|req| response("200 OK", &[], &req.body)))?;
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .build()?;

    let body = random_bytes(100_000);
    let mut res = client.post(server.url("/")).body(body.clone()).send()?;
    let mut got = Vec::new();
    res.read_to_end(&mut got)?;
    assert_eq!(got, body);

    let silent = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/", silent.local_addr()?);
    assert!(
        client
            .get(url)
            .send()
            .err()
            .ok_or("no timeout")?
            .is_timeout()
    );
    Ok(())
}

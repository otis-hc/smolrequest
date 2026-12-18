//! A blocking client, the async [`Client`](crate::Client) on a runtime of
//! its own.
//!
//! Like reqwest's, it panics when used from within an async runtime; call it
//! through [`tokio::task::spawn_blocking`] there.
//!
//! Its [`ClientBuilder::timeout`] defaults to 30 seconds and bounds waiting
//! for each response head and each read of a body, as reqwest's does.
//!
//! ```no_run
//! # fn run() -> Result<(), smolrequest::Error> {
//! let body = smolrequest::blocking::get("https://example.org")?.text()?;
//! # Ok(())
//! # }
//! ```

mod client;
mod request;
mod response;

use std::io;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::runtime::Runtime;

pub use self::client::{Client, ClientBuilder};
pub use self::request::RequestBuilder;
pub use self::response::Response;
use crate::error::timed_out;
pub use crate::{Body, Request};
use crate::{Error, IntoUrl};

/// Sends a `GET` request with a default [`Client`].
///
/// Each call builds a new client, pool and runtime; create a [`Client`] for
/// more than one request.
///
/// # Errors
///
/// If the client cannot be built, or as [`RequestBuilder::send`].
///
/// # Panics
///
/// If called from within an async runtime.
pub fn get<T: IntoUrl>(url: T) -> crate::Result<Response> {
    Client::builder().build()?.get(url).send()
}

/// Runs `fut` to completion, failing with `on_timeout` once `timeout` elapses.
/// Without a runtime, `fut` must be ready at once, as a buffered body is.
fn wait<T>(
    rt: Option<&Runtime>,
    timeout: Option<Duration>,
    on_timeout: fn(io::Error) -> Error,
    fut: impl Future<Output = crate::Result<T>>,
) -> crate::Result<T> {
    let Some(rt) = rt else {
        let mut cx = Context::from_waker(Waker::noop());
        return match pin!(fut).poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => Err(Error::body("response has no runtime to read from")),
        };
    };
    rt.block_on(async {
        match timeout {
            None => fut.await,
            Some(t) => tokio::time::timeout(t, fut)
                .await
                .unwrap_or_else(|_| Err(on_timeout(timed_out()))),
        }
    })
}

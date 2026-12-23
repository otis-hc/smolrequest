//! A hardened, lean HTTP client with [reqwest]'s API.
//!
//! - HTTP/1.1 through a strict parser of its own; HTTP/2 through [h2] with
//!   the `http2` feature.
//! - tokio and rustls; no hyper, tower or C. rustls's cryptography is
//!   [glomar]'s, in pure Rust, by default.
//! - Code written for reqwest 0.13 ports with a dependency rename, within
//!   the limits under [Differences from reqwest](#differences-from-reqwest).
//!
//! <div class="warning">
//!
//! Not independently audited. Any 0.x release may break the API.
//!
//! </div>
//!
//! # Quick start
//!
//! ```toml
//! [dependencies]
//! smolrequest = "0.1"
//! # or, in place of reqwest 0.13:
//! reqwest = { package = "smolrequest", version = "0.1" }
//! ```
//!
//! ```no_run
//! # async fn run() -> Result<(), smolrequest::Error> {
//! let client = smolrequest::Client::builder()
//!     .user_agent("my-app/1.0")
//!     .https_only(true)
//!     .build()?;
//! let response = client
//!     .post("https://example.org/upload")
//!     .bearer_auth("token")
//!     .body("hello")
//!     .send()
//!     .await?
//!     .error_for_status()?;
//! println!("{}", response.text().await?);
//! # Ok(())
//! # }
//! ```
//!
//! # Modules by task
//!
//! | Task | Where |
//! |---|---|
//! | Send requests | [`Client`], [`ClientBuilder`], [`RequestBuilder`] |
//! | Read responses | [`Response`]; [`Response::chunk`] streams the body |
//! | TLS versions, roots, CRLs, ECH | [`tls`] |
//! | Proxies | [`Proxy`], [`NoProxy`], [`ClientBuilder::proxy`] |
//! | Name resolution | [`dns`], [`ClientBuilder::dns_resolver`] |
//! | Retries | [`retry`], [`ClientBuilder::retry`] |
//! | Redirects | [`redirect`] |
//!
//! # Feature flags
//!
//! | Feature | Default | Effect |
//! |---|---|---|
//! | `default-tls`, `rustls` | yes | `https` through rustls, on the `glomar` backend |
//! | `rustls-no-provider` | | `https` through rustls on the process-default `CryptoProvider` |
//! | `glomar`, `aws-lc-rs`, `fips`, `ring` | `glomar` | rustls crypto backends; see [`tls`] |
//! | `http2` | | HTTP/2: over `https` by ALPN, over `http` with `http2_prior_knowledge` |
//! | `stream` | | `Body::wrap_stream`, `Response::bytes_stream`, `From<Response> for Body` |
//! | `dnscrypt` | | [dnscrypt] as the default resolver, with HTTPS records for ECH |
//! | `json` | | `RequestBuilder::json`, `Response::json` |
//! | `form` | | `RequestBuilder::form` |
//! | `query` | | `RequestBuilder::query` |
//! | `blocking` | | The `blocking` module |
//!
//! - With several backends on, the first of `fips`, `glomar`, `aws-lc-rs`
//!   and `ring` is used.
//! - Proxies (HTTP, HTTPS, SOCKS5), custom resolvers, retries, Unix sockets
//!   and TCP keepalive need no feature.
//!
//! # TLS
//!
//! The defaults, in full in [`tls`]:
//!
//! - **Versions:** TLS 1.3 only.
//! - **Cipher suite:** `TLS13_AES_256_GCM_SHA384` only; AES-128-GCM and
//!   ChaCha20-Poly1305 are opt-in with `tls_ciphers`.
//! - **Key exchange:** `X25519MLKEM768`, `SecP384r1MLKEM1024`,
//!   `SecP256r1MLKEM768`, `secp521r1`, `secp384r1`, in that order. Plain
//!   `x25519` and `secp256r1` are opt-in with `tls_kx_groups`, for servers
//!   that offer nothing else.
//! - **ECH:** a server's published config when the resolver serves HTTPS
//!   records, such as with the `dnscrypt` feature; GREASE otherwise.
//! - **ECH rejection:** a server that rejects an offered config fails the
//!   connection.
//! - **Roots:** Mozilla's, from `webpki-roots`.
//!
//! Standards: RFC 8446 (TLS 1.3), RFC 9849 (ECH), RFC 9848 (ECH in DNS),
//! RFC 9460 (HTTPS records).
//!
//! # Hardening
//!
//! - **Parsing:** responses are parsed strictly (RFC 9112). These fail the
//!   response and close the connection:
//!   - bare CR or LF, obs-fold, whitespace before a colon;
//!   - `Content-Length` with `Transfer-Encoding`, or a repeated or malformed
//!     `Content-Length`;
//!   - transfer codings other than `chunked`;
//!   - a length or coding on a 1xx or 204 response, other than
//!     `Content-Length: 0`;
//!   - malformed chunk extensions;
//!   - status codes outside 100..=599.
//! - **Pooling:** a connection goes back to the pool only after a body read
//!   to its end with nothing after it. At most 32 idle connections per host
//!   and 256 in all.
//! - **Limits:** 64 KiB of response head, 100 headers, 4 KiB chunk-size
//!   lines, 16 KiB of trailers, a 64 KiB HTTP/2 header list.
//! - **Buffered bodies:** 64 MiB for [`Response::bytes`], [`Response::text`]
//!   and `Response::json`; see [`ClientBuilder::max_response_body_size`].
//! - **Timeouts:** 30-second connect and read timeouts by default. The read
//!   timeout is an idle timeout on each read and write. A total timeout also
//!   bounds the wait on a streamed request body.
//! - **Redirects:** never from `https` to `http` or to another scheme.
//!   Leaving the origin drops credentials, cookies and any header value
//!   marked sensitive, default headers included. No `Referer` by default.
//! - **Request heads:** framing is the client's alone: set last, from the
//!   body, over every header source. Heads are checked again before
//!   writing, so a header value made with an unchecked constructor cannot
//!   split the request.
//! - **Proxy credentials:** sent only to the proxy, never to the origin.
//! - **Proxies:** never taken from the environment. [`NoProxy::from_env`]
//!   reads `NO_PROXY` only when called.
//! - **HTTP/2 server push:** off.
//! - **Retries:** by default only when the server refused or shut down
//!   before processing the request, plus one resend of an idempotent
//!   request on a pooled connection closed before any answer; see
//!   [`retry`]. Streamed bodies are never retried.
//! - **Credentials** in URLs and proxies: left out of errors' `Display` and `Debug`, of the
//!   `Debug` of requests, responses and redirect attempts, and of what retry
//!   classifiers see.
//! - **Sensitive headers:** `Authorization`, `Proxy-Authorization` and
//!   `Cookie` values are marked sensitive wherever they are set, so HTTP/2
//!   never indexes them.
//! - **`Debug`:** header values and bodies are left out of the `Debug` of
//!   clients, requests and responses; only header names are shown.
//! - **mTLS:** the client certificate is offered to servers, never to an
//!   `https` proxy.
//! - No `unsafe` code.
//!
//! # Differences from reqwest
//!
//! ## Left out
//!
//! Code relying on these fails to compile rather than behave differently:
//!
//! - HTTP/3.
//! - HTTP/2's adaptive window and keep-alive pings: not yet.
//! - Cookies, `multipart`, response decompression, charset decoding,
//!   connection upgrades and native-tls.
//! - `danger_accept_invalid_certs`, `danger_accept_invalid_hostnames`,
//!   `tls_sslkeylogfile` and the lenient HTTP/1 parser switches.
//! - The `http-body` and `tower` traits.
//! - Streamed bodies in the `blocking` client.
//!
//! ## Different behaviour
//!
//! - **Timeouts:** 30-second connect and read timeouts; reqwest has none.
//! - **`Referer`:** off by default; on in reqwest.
//! - **Buffered bodies:** limited to 64 MiB by default.
//! - **TLS:** 1.3 only, with the suites and groups under [TLS](#tls).
//! - **Proxies:** only those added; reqwest reads `HTTP_PROXY` and friends.
//! - **Redirects:** from `https` to `http` fail. Header values marked
//!   sensitive are dropped when leaving the origin.
//! - **Text:** [`Response::text`] always decodes UTF-8.
//! - **Roots:** Mozilla's, from `webpki-roots`, not the platform's verifier.
//! - **`no_proxy`:** [`ClientBuilder::no_proxy`] removes the proxies added
//!   before it.
//! - **ECH via proxies:** never sent through an HTTP proxy or with
//!   `socks5h`, as the proxy resolves the name; [`tls::Ech::Required`]
//!   fails there before the proxy is contacted.
//! - **Request framing:** `Transfer-Encoding` in request or default
//!   headers, method `CONNECT`, or a streamed body over HTTP/1.0 fails the
//!   request; `Content-Length` is always computed from the body. Proxy
//!   headers cannot set `Host`, `Content-Length` or `Transfer-Encoding`.
//!   More than one `Host` header fails the request.
//! - **`Proxy-Authorization`:** set on the [`Proxy`]; in request or default
//!   headers it fails the request.
//! - **Pooling:** at most 32 idle connections per host by default, and 256
//!   in all; reqwest has no limit.
//! - **HTTP/2 settings:** out-of-range values fail
//!   [`ClientBuilder::build`] instead of panicking.
//! - **`Debug`:** shows header names, not values.
//! - **[`Body`]:** not `Clone`, as it may hold a stream.
//!
//! ## Beyond reqwest
//!
//! - [`tls::Ech`] and [`ClientBuilder::tls_ech`]: require or turn off ECH.
//! - [`dns::Resolve::resolve_https`]: a custom resolver can serve HTTPS
//!   records.
//! - The `dnscrypt` feature, and `ClientBuilder::no_dnscrypt` to opt out.
//! - [`ClientBuilder::max_response_body_size`].
//! - The `glomar` backend.
//!
//! [reqwest]: https://docs.rs/reqwest/0.13
//! [glomar]: https://docs.rs/glomar
//! [h2]: https://docs.rs/h2/0.4
//! [dnscrypt]: https://docs.rs/dnscrypt/0.4
#![cfg_attr(
    not(feature = "__tls"),
    doc = "[`tls`]: https://docs.rs/smolrequest/latest/smolrequest/tls/index.html",
    doc = "[`tls::Ech::Required`]: https://docs.rs/smolrequest/latest/smolrequest/tls/enum.Ech.html#variant.Required",
    doc = "[`tls::Ech`]: https://docs.rs/smolrequest/latest/smolrequest/tls/enum.Ech.html",
    doc = "[`ClientBuilder::tls_ech`]: https://docs.rs/smolrequest/latest/smolrequest/struct.ClientBuilder.html#method.tls_ech"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "tests report failure by panicking"
    )
)]

#[cfg(feature = "blocking")]
#[cfg_attr(docsrs, doc(cfg(feature = "blocking")))]
pub mod blocking;
mod body;
mod client;
mod conn;
mod connect;
pub mod dns;
mod error;
mod http1;
#[cfg(feature = "http2")]
mod http2;
mod into_url;
mod pool;
mod proxy;
pub mod redirect;
mod request;
mod response;
pub mod retry;
#[cfg(feature = "__tls")]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        feature = "default-tls",
        feature = "rustls",
        feature = "rustls-no-provider"
    )))
)]
pub mod tls;
mod util;

pub use http::header;
pub use http::{Method, StatusCode, Version};
pub use url::Url;

pub use body::Body;
pub use client::{Client, ClientBuilder};
pub use error::{Error, Result};
pub use into_url::IntoUrl;
pub use proxy::{NoProxy, Proxy};
pub use request::{Request, RequestBuilder};
pub use response::{Response, ResponseBuilderExt};
#[cfg(feature = "__tls")]
pub use tls::{Certificate, Identity};

/// Sends a `GET` request with a default [`Client`].
///
/// Each call builds a new client and pool; create a [`Client`] for more than
/// one request.
///
/// # Errors
///
/// If the client cannot be built, or as [`RequestBuilder::send`].
///
/// # Example
///
/// ```no_run
/// # async fn run() -> Result<(), smolrequest::Error> {
/// let body = smolrequest::get("https://example.org").await?.text().await?;
/// # Ok(())
/// # }
/// ```
pub async fn get<T: IntoUrl>(url: T) -> Result<Response> {
    Client::builder().build()?.get(url).send().await
}

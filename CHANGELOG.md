# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a minor bump (`0.x`) is where breaking changes land; patch releases stay
compatible.

## [Unreleased]

### Fixed

- One unresponsive address, such as a broken IPv6 route, no longer uses up
  the whole connect timeout: the next one is tried beside it after 250 ms
  (RFC 8305).
- A redirect policy that stops, such as `redirect::Policy::none()`, now
  returns a redirect to `http` from `https`, or to another scheme, instead
  of an error. Following one still fails.
- A server that answers and closes before it has read the whole request
  body, for example with 413, now gives that response instead of a broken
  pipe error, over HTTP/1.1 and HTTP/2 (RFC 9112, section 9.5; RFC 9113,
  section 8.1).
- An HTTP/2 upload refused midway with `REFUSED_STREAM` is now retried, as
  the default retry policy promises.
- An idempotent request on a pooled HTTP/2 connection that the server closed
  without a `GOAWAY` is resent once on a new connection, as over HTTP/1.1.
  With the blocking client, the first request after such a close always
  failed.
- `Response::chunk` can be cancelled inside a chunked body's trailers, for
  example by a timeout, and called again. It failed with a chunk size
  error.
- An explicit `Host` header is sent as `:authority` over HTTP/2. It was
  dropped, so the request went to the URL's host.
- `socks5` proxies are given the port set with `ClientBuilder::resolve`
  when the URL has none.
- `NoProxy` matches fully qualified names, such as `example.org.`.
- `retry::Builder::max_extra_load` clamps infinity to 1000, not 0.

### Security

- URLs with no host are masked in errors but for their scheme.
  `user:password@host`, given as a URL or proxy without `http://`, showed
  the password.
- Redirects that leave the origin also drop every header whose value is
  marked sensitive, such as an API key.
- A length or coding on a 1xx response fails the response, as documented.
  Interim responses were not checked.
- More than one `Host` header fails the request (RFC 9112, section 3.2).

## [0.1.1] - 2026-12-19

### Added

- `ClientBuilder::tls_kx_groups` and `ClientBuilder::tls_ciphers`, with
  `tls::KxGroup` and `tls::Cipher`, to choose the key exchange groups and
  ciphers offered and their order. Plain `x25519` and `secp256r1`, and
  AES-128-GCM and ChaCha20-Poly1305, can now be opted into for servers that
  offer nothing else. The defaults are unchanged.

### Changed

- The aws-lc-rs and fips backends now offer `SecP384r1MLKEM1024`, which
  rustls 0.23.49 added to aws-lc-rs.

## [0.1.0] - 2026-12-18

The first release.

### Added

- reqwest 0.13's API: `Client`, `ClientBuilder`, `RequestBuilder`,
  `Request`, `Response`, `Body`, `Error`, `Proxy`, `NoProxy`, and the
  `redirect`, `retry`, `dns`, `tls` and `blocking` modules, on an HTTP/1.1
  implementation of its own over tokio and rustls. Deliberate differences
  are listed in the crate docs, and in `tools/allow/api-compat.allow` for
  `scripts/api-compat.sh`, which checks the API against reqwest 0.13.5.
- HTTP/2 through `h2`, behind the `http2` feature: ALPN on `https`,
  `http2_prior_knowledge` on `http`, and the `http2_*` window, frame and
  header-list settings.
- Streamed bodies behind the `stream` feature: `Body::wrap_stream`,
  `Response::bytes_stream` and `From<Response> for Body`.
- rustls backends: `glomar` (the default), `aws-lc-rs`, `fips` and `ring`,
  or the process-default `CryptoProvider` with `rustls-no-provider`. TLS is
  optional, as in reqwest.
- Proxies: HTTP, HTTPS, SOCKS5 and SOCKS5h, with credentials and custom
  headers.
- Encrypted Client Hello from HTTPS records (RFC 9460, RFC 9848), GREASE
  otherwise; `tls::Ech` and `ClientBuilder::tls_ech` require it or turn it
  off. `dns::Resolve::resolve_https` lets a custom resolver serve HTTPS
  records.
- The `dnscrypt` feature: `DNSCrypt` as the default resolver, and the
  source of ECH configs; `ClientBuilder::no_dnscrypt` opts out.
- `ClientBuilder::max_response_body_size`, a limit on buffered bodies.
- Docs: a README for crates.io (features, install, example, TLS
  defaults, development scripts) and crate docs for docs.rs (quick
  start, feature flags, hardening, differences from reqwest, including
  what goes beyond it).

### Security

- Strict RFC 9112 response parsing: anything a lenient parser could read
  differently fails the response and closes its connection. Framing fields
  are checked on bodyless responses too, and chunk extensions against
  their grammar.
- Bounded buffers, 30-second connect and read timeouts, and a 64 MiB
  limit on buffered bodies by default. Bytes already read by the blocking
  `Response` count towards that limit. A total timeout also bounds the wait
  on a streamed request body.
- At most 32 idle connections per host by default and 256 in all; pooled
  proxy connections are keyed by the proxy's identity, not its `Debug`
  text.
- Out-of-range HTTP/2 window and frame sizes fail `ClientBuilder::build`
  rather than panicking in `h2`.
- TLS 1.3 only by default, with `TLS13_AES_256_GCM_SHA384` and
  post-quantum hybrid key exchange first; certificate checks cannot be
  turned off. `tls_certs_only` replaces every root added before it.
- The client certificate is never offered to an `https` proxy.
  `Ech::Required` fails a request through a proxy that would learn the
  name before the proxy is contacted.
- HTTPS records are looked up at the port-prefixed name for ports other
  than 443, and a set with a malformed record, or with `mandatory` keys out
  of order or missing, is not used (RFC 9460).
- Redirects never go from `https` to `http`, and drop credentials when
  they leave the origin, default headers included. No proxies are read from
  the environment.
- Request framing is the client's alone: it is set last, from the body, so
  no header source can override it. `Transfer-Encoding` in request or
  default headers, a streamed body over HTTP/1.0, and proxy headers setting
  `Host`, `Content-Length` or `Transfer-Encoding` are refused.
- `Proxy-Authorization` is sent only to the proxy: set in request or
  default headers, it fails the request.
- Credentials in URLs are masked in the `Display` and `Debug` output of
  errors, requests, responses, redirect attempts and retry outcomes.
  `Authorization`, `Proxy-Authorization` and `Cookie` values are marked
  sensitive wherever they are set, so HTTP/2 never indexes them. The
  `Debug` output of clients, requests and responses shows header names
  only.

[0.1.1]: https://crates.io/crates/smolrequest/0.1.1
[0.1.0]: https://crates.io/crates/smolrequest/0.1.0

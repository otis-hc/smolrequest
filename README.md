# smolrequest

[![docs.rs](https://img.shields.io/docsrs/smolrequest)](https://docs.rs/smolrequest)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](https://crates.io/crates/smolrequest)
[![License](https://img.shields.io/badge/license-0BSD%20OR%20Apache--2.0-blue)](#license)

An HTTP client with [reqwest](https://docs.rs/reqwest/0.13)'s API, made
smaller and stricter: its own HTTP/1.1 parser, TLS 1.3 with post-quantum
key exchange and ECH, no C.

> [!CAUTION]
> Not independently audited. Any 0.x release may break the API.

## Features

- **Drop-in:** code written for reqwest 0.13 compiles after a
  dependency rename, unless it uses a part that is left out.
- **HTTP/1.1:** a strict parser of its own (RFC 9112); no hyper or tower.
- **HTTP/2:** through [h2](https://docs.rs/h2/0.4), with the `http2`
  feature.
- **TLS:** rustls, by default on [glomar](https://docs.rs/glomar)'s
  pure-Rust cryptography.
- **ECH:** from HTTPS DNS records, which
  [dnscrypt](https://docs.rs/dnscrypt/0.4) serves; GREASE otherwise.
- **Bounded:** 30-second connect and read timeouts, a 64 MiB limit on
  buffered bodies.
- **Small:** 56 crates with default features on Linux; 42 without TLS.
- **No `unsafe`** code.

## Install

```toml
[dependencies]
smolrequest = "0.1"
```

To try it in place of reqwest 0.13, rename the dependency:

```toml
reqwest = { package = "smolrequest", version = "0.1" }
```

- **Left out:** cookies, decompression, multipart, HTTP/3. Code using
  them fails to compile rather than behave differently.
- **Stricter defaults:** TLS 1.3 only, no `Referer`, no proxies from
  the environment, no redirects from `https` to `http`.

The full list is
[in the docs](https://docs.rs/smolrequest/latest/smolrequest/#differences-from-reqwest).

## Example

```rust
let client = smolrequest::Client::builder()
    .user_agent("my-app/1.0")
    .https_only(true)
    .build()?;
let text = client
    .get("https://example.org")
    .send()
    .await?
    .error_for_status()?
    .text()
    .await?;
```

A complete example is in the
[quick start](https://docs.rs/smolrequest/latest/smolrequest/#quick-start).

## TLS defaults

- **Versions:** TLS 1.3 only.
- **Cipher suite:** `TLS13_AES_256_GCM_SHA384` only; AES-128-GCM and
  ChaCha20-Poly1305 are opt-in with `tls_ciphers`.
- **Key exchange:** `X25519MLKEM768`, `SecP384r1MLKEM1024`,
  `SecP256r1MLKEM768`, `secp521r1`, `secp384r1`; plain `x25519` and
  `secp256r1` are opt-in with `tls_kx_groups`, for servers that offer
  nothing else.
- **ECH:** a server's published config when the resolver serves HTTPS
  records; GREASE otherwise.

Details per backend are
[in the `tls` module](https://docs.rs/smolrequest/latest/smolrequest/tls/).

## Cargo features

| Feature | Default | What it adds |
|---|---|---|
| `default-tls`, `rustls` | yes | `https` through rustls on `glomar` |
| `rustls-no-provider` | | rustls on the process-default provider |
| `glomar`, `aws-lc-rs`, `fips`, `ring` | `glomar` | rustls crypto backends |
| `http2` | | HTTP/2, by ALPN or prior knowledge |
| `stream` | | Streamed request and response bodies |
| `dnscrypt` | | DNSCrypt resolver, with ECH configs |
| `json`, `form`, `query` | | serde bodies and query strings |
| `blocking` | | A blocking client, as reqwest's |

- With several backends on, `fips` wins, then `glomar`, `aws-lc-rs`,
  `ring`.
- Proxies (HTTP, HTTPS, SOCKS5), custom resolvers, retries, Unix
  sockets and TCP keepalive need no feature.

## Docs

- [Quick start](https://docs.rs/smolrequest/latest/smolrequest/#quick-start)
- [Modules by task](https://docs.rs/smolrequest/latest/smolrequest/#modules-by-task)
- [Hardening](https://docs.rs/smolrequest/latest/smolrequest/#hardening)
- [Differences from reqwest](https://docs.rs/smolrequest/latest/smolrequest/#differences-from-reqwest)
- [TLS configuration](https://docs.rs/smolrequest/latest/smolrequest/tls/)

## Development

- `scripts/check.sh`: the full gate for the host. `--quick` runs
  formatting, then clippy and tests on default and all features.
- `scripts/status.sh`: which gates passed on the current tree.
- `scripts/api-compat.sh`: checks the API against reqwest 0.13
  (nightly rustdoc JSON). Deliberate gaps are in
  `tools/allow/api-compat.allow`.

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

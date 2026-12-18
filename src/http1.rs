//! HTTP/1.1 message syntax (RFC 9112), parsed strictly: anything a lenient
//! peer or intermediary could read differently is rejected, not repaired.
//! That rules out bare CR or LF, obs-fold, whitespace before a field's colon,
//! `Content-Length` together with `Transfer-Encoding`, repeated
//! `Content-Length`, transfer codings other than `chunked`, a length or
//! coding on a 1xx or 204 response, malformed chunk extensions, and status
//! codes outside 100..=599.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Version};
use url::Url;

use crate::error::Protocol;

/// Status line plus header section, terminator included.
pub(crate) const MAX_HEAD: usize = 65_536;
/// A chunk-size line, extensions included.
pub(crate) const MAX_CHUNK_LINE: usize = 4096;
/// The whole trailer section.
pub(crate) const MAX_TRAILERS: usize = 16_384;

#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) version: Version,
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    Empty,
    Length(u64),
    Chunked,
    /// Delimited by the server closing the connection.
    Close,
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Every CR is followed by LF and every LF preceded by CR.
fn crlf_only(buf: &[u8]) -> bool {
    buf.first() != Some(&b'\n')
        && buf.last() != Some(&b'\r')
        && buf
            .windows(2)
            .all(|w| matches!(w, [a, b] if (*a == b'\r') == (*b == b'\n')))
}

const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn trim_start_ows(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s
        && is_ows(*first)
    {
        s = rest;
    }
    s
}

const fn trim_ows(s: &[u8]) -> &[u8] {
    let mut s = trim_start_ows(s);
    while let [rest @ .., last] = s
        && is_ows(*last)
    {
        s = rest;
    }
    s
}

/// HTAB, SP, VCHAR or obs-text: no control characters.
const fn is_text(b: u8) -> bool {
    b == b'\t' || (b >= b' ' && b != 0x7f)
}

/// Parses a response head, `head` ending with its empty line.
pub(crate) fn parse_head(head: &[u8], max_headers: usize) -> Result<Head, Protocol> {
    let head = head.strip_suffix(b"\r\n\r\n").ok_or(Protocol::Incomplete)?;
    if !crlf_only(head) {
        return Err(Protocol::HeaderLine);
    }
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let (version, status) = parse_status_line(lines.next().unwrap_or_default())?;
    let mut headers = HeaderMap::new();
    for line in lines {
        if headers.len() >= max_headers {
            return Err(Protocol::TooManyHeaders);
        }
        let (name, value) = parse_field(line)?;
        headers.append(name, value);
    }
    Ok(Head {
        version,
        status,
        headers,
    })
}

fn parse_status_line(line: &[u8]) -> Result<(Version, StatusCode), Protocol> {
    let (version, rest) = if let Some(rest) = line.strip_prefix(b"HTTP/1.1 ") {
        (Version::HTTP_11, rest)
    } else if let Some(rest) = line.strip_prefix(b"HTTP/1.0 ") {
        (Version::HTTP_10, rest)
    } else {
        return Err(Protocol::StatusLine);
    };
    let (code, reason) = rest.split_at_checked(3).ok_or(Protocol::StatusLine)?;
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(Protocol::StatusLine);
    }
    let status = StatusCode::from_bytes(code).map_err(|_| Protocol::StatusLine)?;
    if status.as_u16() > 599 {
        return Err(Protocol::StatusLine);
    }
    // The reason phrase is meaningless (RFC 9112, section 4); many servers
    // omit it and its leading SP.
    match reason {
        [] => Ok((version, status)),
        [b' ', reason @ ..] if reason.iter().all(|&b| is_text(b)) => Ok((version, status)),
        _ => Err(Protocol::StatusLine),
    }
}

/// A `field-name ":" OWS field-value OWS` line. A leading SP or HTAB
/// (obs-fold) or whitespace before the colon fails the name's token check.
pub(crate) fn parse_field(line: &[u8]) -> Result<(HeaderName, HeaderValue), Protocol> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(Protocol::HeaderLine)?;
    let (name, value) = line.split_at(colon);
    let value = trim_ows(value.strip_prefix(b":").unwrap_or(value));
    if !value.iter().all(|&b| is_text(b)) {
        return Err(Protocol::HeaderLine);
    }
    let name = HeaderName::from_bytes(name).map_err(|_| Protocol::HeaderLine)?;
    let value = HeaderValue::from_bytes(value).map_err(|_| Protocol::HeaderLine)?;
    Ok((name, value))
}

/// How the body of a response to `method` is delimited (RFC 9112, section
/// 6.3). The framing fields are checked even where there is no body.
pub(crate) fn framing(method: &Method, head: &Head) -> Result<Framing, Protocol> {
    let declared = declared_framing(head)?;
    let status = head.status;
    if *method == Method::HEAD || status == StatusCode::NOT_MODIFIED {
        return Ok(Framing::Empty);
    }
    if status.is_informational() || status == StatusCode::NO_CONTENT {
        // A zero length is common and harmless; anything else would make a
        // lenient parser read a body (RFC 9112, sections 6.1 and 6.2).
        return match declared {
            Framing::Close | Framing::Length(0) => Ok(Framing::Empty),
            _ => Err(Protocol::UnexpectedBody),
        };
    }
    Ok(declared)
}

fn declared_framing(head: &Head) -> Result<Framing, Protocol> {
    let mut te = head.headers.get_all(header::TRANSFER_ENCODING).iter();
    let mut cl = head.headers.get_all(header::CONTENT_LENGTH).iter();
    match (te.next(), cl.next()) {
        (Some(_), Some(_)) => Err(Protocol::ConflictingFraming),
        (Some(coding), None) => {
            // We never send TE, so `chunked` is the only coding a server may
            // use, and HTTP/1.0 has no transfer codings at all.
            if head.version == Version::HTTP_11
                && te.next().is_none()
                && trim_ows(coding.as_bytes()).eq_ignore_ascii_case(b"chunked")
            {
                Ok(Framing::Chunked)
            } else {
                Err(Protocol::TransferEncoding)
            }
        }
        (None, Some(len)) if cl.next().is_none() => parse_decimal(len.as_bytes())
            .map(Framing::Length)
            .ok_or(Protocol::ContentLength),
        (None, Some(_)) => Err(Protocol::ContentLength),
        (None, None) => Ok(Framing::Close),
    }
}

pub(crate) fn parse_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |n, &b| {
        b.is_ascii_digit()
            .then(|| n.checked_mul(10)?.checked_add(u64::from(b & 0x0f)))
            .flatten()
    })
}

/// A `chunk-size [ chunk-ext ]` line; extensions are checked, then ignored.
pub(crate) fn parse_chunk_size(line: &[u8]) -> Result<u64, Protocol> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (hex, ext) = line.split_at(digits);
    if hex.is_empty() || hex.len() > 16 || !chunk_ext_ok(ext) {
        return Err(Protocol::ChunkSize);
    }
    hex.iter()
        .try_fold(0_u64, |n, &b| {
            let digit = char::from(b).to_digit(16).map(u64::from)?;
            n.checked_mul(16)?.checked_add(digit)
        })
        .ok_or(Protocol::ChunkSize)
}

/// `*( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`, the
/// value a token or quoted-string (RFC 9112, section 7.1.1).
fn chunk_ext_ok(mut ext: &[u8]) -> bool {
    loop {
        let Some(rest) = trim_start_ows(ext).strip_prefix(b";") else {
            return ext.is_empty();
        };
        let Some(rest) = token(trim_start_ows(rest)) else {
            return false;
        };
        ext = rest;
        if let Some(value) = trim_start_ows(ext).strip_prefix(b"=") {
            let value = trim_start_ows(value);
            let Some(rest) = token(value).or_else(|| quoted_string(value)) else {
                return false;
            };
            ext = rest;
        }
    }
}

/// What follows a token (RFC 9110, section 5.6.2) at the start of `s`.
fn token(s: &[u8]) -> Option<&[u8]> {
    let is_tchar = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    let len = s.iter().take_while(|b| is_tchar(b)).count();
    (len > 0).then(|| s.split_at(len).1)
}

/// What follows a quoted-string (RFC 9110, section 5.6.4) at the start of
/// `s`.
fn quoted_string(s: &[u8]) -> Option<&[u8]> {
    let mut rest = s.strip_prefix(b"\"")?;
    loop {
        match rest {
            [b'"', after @ ..] => return Some(after),
            [b'\\', quoted, after @ ..] if is_text(*quoted) => rest = after,
            [b, after @ ..] if is_text(*b) && *b != b'\\' => rest = after,
            _ => return None,
        }
    }
}

/// How a request names its target (RFC 9112, section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// `/path?query`, to an origin server.
    Origin,
    /// `http://host:port/path?query`, to an HTTP proxy.
    Absolute,
}

/// Writes the request line and header section. The values were checked by
/// `http` and `url` already; checking again keeps a value made with
/// `HeaderValue::from_maybe_shared_unchecked` from splitting the request.
pub(crate) fn encode_head(
    method: &Method,
    url: &Url,
    target: Target,
    version: Version,
    headers: &HeaderMap,
    title_case: bool,
) -> Result<Vec<u8>, &'static str> {
    let path = url.path();
    let query = url.query();
    let in_target = |s: &str| s.bytes().all(|b| b.is_ascii_graphic());
    if !in_target(path) || !query.is_none_or(in_target) {
        return Err("request target has characters HTTP/1.1 cannot carry");
    }
    let version = match version {
        Version::HTTP_11 => " HTTP/1.1\r\n",
        Version::HTTP_10 => " HTTP/1.0\r\n",
        _ => return Err("only HTTP/1.0 and HTTP/1.1 are supported here"),
    };

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    if target == Target::Absolute {
        let Some(host) = url.host_str() else {
            return Err("request URL has no host");
        };
        out.extend_from_slice(format!("{}://{host}", url.scheme()).as_bytes());
        if let Some(port) = url.port() {
            out.extend_from_slice(format!(":{port}").as_bytes());
        }
    }
    out.extend_from_slice(path.as_bytes());
    if let Some(query) = query {
        out.push(b'?');
        out.extend_from_slice(query.as_bytes());
    }
    out.extend_from_slice(version.as_bytes());
    encode_fields(&mut out, headers, title_case)?;
    Ok(out)
}

/// A `CONNECT` request for `authority`, `host:port` (RFC 9110, section
/// 9.3.6).
pub(crate) fn encode_connect(
    authority: &str,
    auth: Option<&HeaderValue>,
    extra: &HeaderMap,
) -> Result<Vec<u8>, &'static str> {
    if !authority.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("proxy target has characters HTTP/1.1 cannot carry");
    }
    let mut headers = extra.clone();
    headers.insert(
        header::HOST,
        HeaderValue::try_from(authority).map_err(|_| "invalid proxy target")?,
    );
    if let Some(auth) = auth {
        headers.insert(header::PROXY_AUTHORIZATION, auth.clone());
    }
    let mut out = format!("CONNECT {authority} HTTP/1.1\r\n").into_bytes();
    encode_fields(&mut out, &headers, false)?;
    Ok(out)
}

fn encode_fields(
    out: &mut Vec<u8>,
    headers: &HeaderMap,
    title_case: bool,
) -> Result<(), &'static str> {
    for (name, value) in headers {
        if !value.as_bytes().iter().all(|&b| is_text(b)) {
            return Err("header value has control characters");
        }
        if title_case {
            let mut upper = true;
            out.extend(name.as_str().bytes().map(|b| {
                let b = if upper { b.to_ascii_uppercase() } else { b };
                upper = b == b'-';
                b
            }));
        } else {
            out.extend_from_slice(name.as_str().as_bytes());
        }
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Whether a `Connection` header lists `close`.
pub(crate) fn wants_close(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONNECTION).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|token| trim_ows(token).eq_ignore_ascii_case(b"close"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &str) -> Result<Head, Protocol> {
        parse_head(raw.as_bytes(), 100)
    }

    fn framing_of(raw: &str) -> Result<Framing, Protocol> {
        framing(&Method::GET, &head(raw)?)
    }

    #[test]
    fn accepts_well_formed_heads() {
        let h = head("HTTP/1.1 200 OK\r\nContent-Length:  12 \r\nX-A: b\tc\r\n\r\n").unwrap();
        assert_eq!(h.status, StatusCode::OK);
        assert_eq!(h.headers["x-a"], "b\tc");
        assert_eq!(framing(&Method::GET, &h), Ok(Framing::Length(12)));
        assert_eq!(framing(&Method::HEAD, &h), Ok(Framing::Empty));
        assert_eq!(framing_of("HTTP/1.1 204\r\n\r\n"), Ok(Framing::Empty));
        assert_eq!(
            framing_of("HTTP/1.1 204\r\nContent-Length: 0\r\n\r\n"),
            Ok(Framing::Empty)
        );
        assert_eq!(
            framing_of("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"),
            Ok(Framing::Chunked)
        );
        assert_eq!(framing_of("HTTP/1.0 200 OK\r\n\r\n"), Ok(Framing::Close));
    }

    /// Each of these is read differently by some parser, the classic request
    /// smuggling and response splitting vectors among them.
    #[test]
    fn rejects_ambiguous_heads() {
        let bad = [
            "HTTP/1.1 200 OK\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX : a\r\n\r\n",
            "HTTP/1.1 200 OK\r\n: a\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX: a\0b\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 600 OK\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "http/1.1 200 OK\r\n\r\n",
            "\r\nHTTP/1.1 200 OK\r\n\r\n",
        ];
        for raw in bad {
            assert!(head(raw).is_err(), "{raw:?}");
        }
        let bad_framing = [
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1, 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 1, 1\r\n\r\n",
        ];
        for raw in bad_framing {
            assert!(framing_of(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn encodes_absolute_and_title_case_heads() {
        let url = Url::parse("http://user:pw@example.org/a?b#c").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("v"));
        let head = encode_head(
            &Method::GET,
            &url,
            Target::Absolute,
            Version::HTTP_11,
            &headers,
            true,
        )
        .unwrap();
        assert_eq!(
            head,
            b"GET http://example.org/a?b HTTP/1.1\r\nX-Api-Key: v\r\n\r\n"
        );

        let auth = HeaderValue::from_static("Basic eDp5");
        let connect = encode_connect("[::1]:443", Some(&auth), &HeaderMap::new()).unwrap();
        assert_eq!(
            connect,
            b"CONNECT [::1]:443 HTTP/1.1\r\nhost: [::1]:443\r\nproxy-authorization: Basic eDp5\r\n\r\n"
        );
    }

    #[test]
    fn chunk_sizes() {
        assert_eq!(parse_chunk_size(b"1aF"), Ok(0x1af));
        assert_eq!(parse_chunk_size(b"0 ; name=\"v\""), Ok(0));
        assert_eq!(parse_chunk_size(b"ffffffffffffffff"), Ok(u64::MAX));
        assert_eq!(parse_chunk_size(b"1;a;b=c ;d = \"e\\\"f\""), Ok(1));
        for bad in [
            &b""[..],
            b"x",
            b"1 2",
            b"-1",
            b"0x1",
            b"1;\0",
            b"1 ",
            b"1;",
            b"1;a ",
            b"1;=b",
            b"1;a=",
            b"1;a=\"x",
            b"1;a=b c",
            b"10000000000000000",
        ] {
            assert!(parse_chunk_size(bad).is_err(), "{bad:?}");
        }
    }
}

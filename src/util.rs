use std::fmt;

use http::HeaderMap;
use http::header::{self, HeaderName, HeaderValue, InvalidHeaderValue};
use url::Url;

/// `url` with its username and password masked, for `Debug` and `Display`.
/// With no host, all but the scheme is: `user:password@host` parses as a URL
/// of scheme `user`.
pub(crate) fn redacted(url: &Url) -> Url {
    if !url.has_host()
        && let Ok(masked) = Url::parse(&format!("{}:***", url.scheme()))
    {
        return masked;
    }
    let mut url = url.clone();
    // These fail only for URLs that cannot hold credentials, so have none.
    if !url.username().is_empty() {
        url.set_username("***").ok();
    }
    if url.password().is_some() {
        url.set_password(Some("***")).ok();
    }
    url
}

/// `url` with no username or password.
pub(crate) fn without_credentials(url: &Url) -> Url {
    let mut url = url.clone();
    // As in `redacted`, these fail only when there is nothing to remove.
    url.set_username("").ok();
    url.set_password(None).ok();
    url
}

/// Base64 with padding (RFC 4648, section 4), for `Authorization: Basic`.
pub(crate) fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |n: u32, shift: u32| {
        let i = usize::try_from(n.wrapping_shr(shift) & 63).unwrap_or_default();
        ALPHABET.get(i).map_or('=', |&c| char::from(c))
    };
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let mut b = [0_u8; 3];
        for (dst, src) in b.iter_mut().zip(chunk) {
            *dst = *src;
        }
        let [b0, b1, b2] = b;
        let n = u32::from_be_bytes([0, b0, b1, b2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() {
                sextet(n, shift)
            } else {
                '='
            });
        }
    }
    out
}

/// Decodes `%XX` escapes (RFC 3986, section 2.1); a `%` not followed by two
/// hex digits is kept as is, as browsers do.
pub(crate) fn percent_decode(input: &str) -> Vec<u8> {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input.as_bytes();
    while let [first, tail @ ..] = rest {
        if let (b'%', [hi, lo, after @ ..]) = (first, tail)
            && let (Some(hi), Some(lo)) = (hex(*hi), hex(*lo))
        {
            out.push(hi.wrapping_shl(4) | lo);
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// `Authorization: Basic` (RFC 7617) for these credentials, marked sensitive.
pub(crate) fn basic_auth(
    username: &[u8],
    password: &[u8],
) -> Result<HeaderValue, InvalidHeaderValue> {
    let mut credentials = Vec::with_capacity(
        username
            .len()
            .saturating_add(password.len())
            .saturating_add(1),
    );
    credentials.extend_from_slice(username);
    credentials.push(b':');
    credentials.extend_from_slice(password);
    let mut value = HeaderValue::try_from(format!("Basic {}", base64(&credentials)))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Runs two futures concurrently on the current task.
#[cfg(feature = "__tls")]
pub(crate) async fn join<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    use std::future::poll_fn;
    use std::pin::pin;
    use std::task::Poll;

    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut out_a, mut out_b) = (None, None);
    poll_fn(|cx| {
        if out_a.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            out_a = Some(v);
        }
        if out_b.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            out_b = Some(v);
        }
        match (out_a.take(), out_b.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                (out_a, out_b) = (a, b);
                Poll::Pending
            }
        }
    })
    .await
}

/// Headers holding credentials, marked sensitive wherever they are set: kept
/// out of `HeaderMap`'s `Debug`, and never indexed by HPACK (RFC 7541,
/// section 7.1.3).
pub(crate) fn is_credential(name: &HeaderName) -> bool {
    name == header::AUTHORIZATION || name == header::PROXY_AUTHORIZATION || name == header::COOKIE
}

pub(crate) fn mark_credentials(headers: &mut HeaderMap) {
    for (name, value) in headers {
        if is_credential(name) {
            value.set_sensitive(true);
        }
    }
}

/// A header map's `Debug` with names only: any value may be a secret.
pub(crate) struct HeaderNames<'a>(pub(crate) &'a HeaderMap);

impl fmt::Debug for HeaderNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

/// Replaces each name in `dst` that `src` has, keeping all of `src`'s values
/// and marking credentials sensitive.
pub(crate) fn replace_headers(dst: &mut HeaderMap, mut src: HeaderMap) {
    mark_credentials(&mut src);
    let mut last = None;
    for (name, value) in src {
        match name {
            Some(name) => {
                dst.insert(&name, value);
                last = Some(name);
            }
            None => {
                if let Some(name) = &last {
                    dst.append(name, value);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, output) in vectors {
            assert_eq!(super::base64(input.as_bytes()), output);
        }
    }

    #[test]
    fn output_masks_url_credentials_and_header_values() {
        use http::StatusCode;
        use url::Url;

        use crate::{Error, Method, Request, Response, ResponseBuilderExt};

        let (user, pass) = (
            format!("u{:x}", rand::random::<u64>()),
            format!("p{:x}", rand::random::<u64>()),
        );
        let secret = format!("s{:x}", rand::random::<u64>());
        let url = Url::parse(&format!("https://{user}:{pass}@example.org/a")).unwrap();
        let response = Response::from(
            http::Response::builder()
                .url(url.clone())
                .header("set-cookie", &secret)
                .body("")
                .unwrap(),
        );
        let mut request = Request::new(Method::GET, url.clone());
        request
            .headers_mut()
            .insert("x-api-key", secret.parse().unwrap());
        let error = Error::status_code(url.clone(), StatusCode::NOT_FOUND);
        let retried = crate::retry::Req::new(Method::GET, &url);
        let shown = format!("{request:?}{response:?}{error:?}{error}{retried:?}");
        assert!(shown.contains("***:***@example.org"), "{shown}");
        assert!(shown.contains("x-api-key") && shown.contains("set-cookie"));
        for hidden in [&user, &pass, &secret] {
            assert!(!shown.contains(hidden.as_str()), "{shown}");
        }
    }

    #[test]
    fn percent_decode_roundtrips_and_keeps_stray_percents() {
        let raw: Vec<u8> = (0..rand::random_range(1..64))
            .map(|_| rand::random())
            .collect();
        let encoded = raw
            .iter()
            .map(|b| format!("%{b:02x}"))
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(super::percent_decode(&encoded), raw);
        assert_eq!(super::percent_decode("a%2%zz%"), b"a%2%zz%");
    }
}

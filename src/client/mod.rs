mod builder;

use std::sync::Arc;
use std::time::Duration;
use std::{fmt, io};

use http::header::{self, HeaderMap, HeaderValue};
use http::{Extensions, Method, StatusCode, Version};
use tokio::time::Instant;
use url::Url;

pub use self::builder::ClientBuilder;
#[cfg(all(unix, feature = "blocking"))]
pub(crate) use self::builder::UnixSocketProvider;
use crate::body::{Body, Payload};
use crate::conn::{BodyState, Conn};
use crate::connect::Connector;
use crate::error::{Protocol, timed_out};
use crate::http1::{self, Framing, Head, Target};
use crate::pool::{Key, Pool};
use crate::proxy::Intercepted;
use crate::redirect::{self, ActionKind, Policy};
use crate::response::{ConnBody, Parts, Source};
use crate::{Error, IntoUrl, Proxy, Request, RequestBuilder, Response, retry, util};

/// 100 Continue and 103 Early Hints may precede the final response.
const MAX_INTERIM: usize = 8;
/// A body up to this size goes out in the same write as the head.
const COALESCE: usize = 16_384;

pub(crate) fn scheme_supported(url: &Url) -> bool {
    url.scheme() == "http" || (cfg!(feature = "__tls") && url.scheme() == "https")
}

/// An HTTP client, holding a connection pool. Cloning it is cheap and
/// shares the pool, so create one and reuse it.
///
/// # Example
///
/// ```no_run
/// # async fn run() -> Result<(), smolrequest::Error> {
/// let client = smolrequest::Client::new();
/// let body = client.get("https://example.org").send().await?.text().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientRef>,
}

struct ClientRef {
    headers: HeaderMap,
    redirect: Policy,
    referer: bool,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    https_only: bool,
    max_headers: usize,
    max_body: usize,
    title_case_headers: bool,
    proxies: Vec<Proxy>,
    retry: retry::Policy,
    /// `None` with `http1_only`.
    #[cfg(feature = "http2")]
    h2: Option<crate::http2::Config>,
    connector: Connector,
    pool: Arc<Pool>,
}

/// A request body across retries and redirects: bytes are resent, a
/// stream is sent once.
struct Outgoing {
    body: Option<Body>,
    spent: bool,
}

impl Outgoing {
    fn next(&mut self) -> Option<Payload> {
        let body = self.body.as_ref()?;
        if let Some(copy) = body.try_clone() {
            return Some(copy.into_payload());
        }
        self.spent = true;
        self.body.take().map(Body::into_payload)
    }

    fn replayable(&self) -> bool {
        !self.spent && self.body.as_ref().is_none_or(|b| b.as_bytes().is_some())
    }

    fn len(&self) -> Option<u64> {
        self.body.as_ref().and_then(Body::len)
    }

    fn streamed(&self) -> bool {
        self.body.as_ref().is_some_and(|b| b.as_bytes().is_none())
    }
}

/// A new connection, by protocol.
enum Fresh {
    H1(Conn),
    #[cfg(feature = "http2")]
    H2(crate::http2::H2),
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// Constructs a client with the defaults of [`ClientBuilder::new`].
    ///
    /// # Panics
    ///
    /// If the TLS backend cannot be initialised, as in reqwest. Use
    /// [`Client::builder`] to handle that as an error.
    #[must_use]
    #[allow(
        clippy::expect_used,
        reason = "reqwest's Client::new panics the same way"
    )]
    pub fn new() -> Self {
        ClientBuilder::new().build().expect("Client::new()")
    }

    /// Creates a [`ClientBuilder`].
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Starts a `GET` request.
    pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    /// Starts a `POST` request.
    pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    /// Starts a `PUT` request.
    pub fn put<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    /// Starts a `PATCH` request.
    pub fn patch<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }

    /// Starts a `DELETE` request.
    pub fn delete<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    /// Starts a `HEAD` request.
    pub fn head<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    /// Starts a request with any method but `CONNECT`, which fails when
    /// sent.
    pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        let request = url.into_url().map(|url| Request::new(method, url));
        RequestBuilder::new(self.clone(), request)
    }

    /// Executes a request, following redirects and retrying as the policy
    /// allows.
    ///
    /// # Errors
    ///
    /// If the request could not be sent, the response was malformed, a
    /// timeout elapsed or a redirect was refused.
    pub fn execute(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response, Error>> + use<> {
        let client = self.clone();
        async move { client.run(request).await }
    }

    async fn run(&self, mut req: Request) -> crate::Result<Response> {
        self.prepare(&mut req)
            .map_err(|e| e.with_url(req.url().clone()))?;
        let deadline = req
            .timeout()
            .copied()
            .or(self.inner.timeout)
            .and_then(|t| Instant::now().checked_add(t));
        let mut body = Outgoing {
            body: req.body_mut().take(),
            spent: false,
        };
        let mut previous = Vec::new();
        loop {
            let response = self
                .send_retrying(&req, &mut body, deadline)
                .await
                .map_err(|e| e.with_url(req.url().clone()))?;
            let status = response.status();
            if !redirect::is_redirect(status) {
                return Ok(response);
            }
            let Some(next) = response
                .headers()
                .get(header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .and_then(|l| req.url().join(l).ok())
            else {
                return Ok(response);
            };
            previous.push(req.url().clone());
            match self.inner.redirect.check(status, &next, &previous) {
                ActionKind::Follow => {}
                ActionKind::Stop => return Ok(response),
                ActionKind::Error(e) => return Err(Error::redirect(e).with_url(next)),
            }
            if let Some(refused) = redirect::refused(req.url(), &next) {
                return Err(Error::redirect(refused).with_url(next));
            }
            let (method, keep_body) = redirect::next_method(status, req.method());
            // A streamed body is gone, so the redirect is the answer.
            if keep_body && !body.replayable() {
                return Ok(response);
            }
            drop(response);
            if !keep_body {
                body.body = None;
            }
            self.redirect_request(&mut req, method, keep_body, next);
        }
    }

    fn redirect_request(&self, req: &mut Request, method: Method, keep_body: bool, next: Url) {
        let from = req.url().clone();
        let referer = self.inner.referer.then(|| redirect::referer(&from, &next));
        redirect::strip_for_redirect(req.headers_mut(), &from, &next, keep_body);
        match referer {
            Some(Some(referer)) => {
                req.headers_mut().insert(header::REFERER, referer);
            }
            Some(None) => {
                req.headers_mut().remove(header::REFERER);
            }
            None => {}
        }
        *req.method_mut() = method;
        *req.url_mut() = next;
    }

    /// Merges the client's default headers into the request once, so that
    /// redirects strip them like any other, and checks what the caller set.
    fn prepare(&self, req: &mut Request) -> crate::Result<()> {
        if *req.method() == Method::CONNECT {
            return Err(Error::builder("CONNECT is not supported"));
        }
        if req.version() == Version::HTTP_10 && req.body().is_some_and(|b| b.as_bytes().is_none()) {
            return Err(Error::builder("HTTP/1.0 cannot carry a streamed body"));
        }
        let headers = req.headers_mut();
        for name in self.inner.headers.keys() {
            if !headers.contains_key(name) {
                for value in self.inner.headers.get_all(name) {
                    headers.append(name, value.clone());
                }
            }
        }
        if headers.contains_key(header::TRANSFER_ENCODING) {
            return Err(Error::builder(
                "Transfer-Encoding is set by the client, not by request headers",
            ));
        }
        // Servers disagree on which one counts (RFC 9112, section 3.2).
        if headers.get_all(header::HOST).iter().nth(1).is_some() {
            return Err(Error::builder("more than one Host header"));
        }
        // Only the proxy may see it, so it is set on the `Proxy`.
        if headers.contains_key(header::PROXY_AUTHORIZATION) {
            return Err(Error::builder(
                "Proxy-Authorization is set with Proxy::basic_auth or Proxy::custom_http_auth",
            ));
        }
        Ok(())
    }

    async fn send_retrying(
        &self,
        req: &Request,
        body: &mut Outgoing,
        deadline: Option<Instant>,
    ) -> crate::Result<Response> {
        let mut retries = 0_u32;
        let mut retry_req = None;
        loop {
            let result = self.send(req, body, deadline).await;
            let outcome = result.as_ref().map(Response::status);
            let retry_req =
                retry_req.get_or_insert_with(|| retry::Req::new(req.method().clone(), req.url()));
            if !(body.replayable() && self.inner.retry.retry(retry_req, outcome, retries)) {
                return result;
            }
            retries = retries.saturating_add(1);
        }
    }

    fn proxy_for(&self, url: &Url) -> crate::Result<Option<Intercepted>> {
        #[cfg(unix)]
        if self.inner.connector.unix_socket.is_some() {
            return Ok(None);
        }
        self.inner
            .proxies
            .iter()
            .find_map(|p| p.intercept(url))
            .transpose()
    }

    /// One request and response, without redirects or retries but for a
    /// pooled connection the server had closed.
    async fn send(
        &self,
        req: &Request,
        body: &mut Outgoing,
        deadline: Option<Instant>,
    ) -> crate::Result<Response> {
        let url = req.url();
        if !scheme_supported(url) || (self.inner.https_only && url.scheme() != "https") {
            return Err(Error::bad_scheme(url.clone()));
        }
        let proxy = self.proxy_for(url)?;
        let key = Key::of(url, proxy.as_ref()).ok_or_else(|| Error::bad_scheme(url.clone()))?;
        let absolute = proxy.as_ref().is_some_and(Intercepted::is_http) && url.scheme() == "http";

        #[cfg(feature = "http2")]
        if let Some(mut h2) = self.inner.pool.h2(&key) {
            // Nothing was sent on it yet, so a dead connection is replaced.
            let timing = crate::conn::Deadline {
                idle: self.inner.read_timeout,
                at: deadline,
            };
            if crate::http2::ready(&mut h2.sender, &timing).await.is_ok() {
                match self.send_h2(h2, &key, req, body, deadline).await {
                    // Resent once, as on HTTP/1.1 below.
                    Err(e)
                        if crate::http2::connection_lost(&e)
                            && req.method().is_idempotent()
                            && body.replayable() => {}
                    result => return result,
                }
            } else {
                self.inner.pool.remove_h2(&key);
            }
        }

        let mut encoded = None;
        let mut pooled = self.inner.pool.take(&key);
        loop {
            let reused = pooled.is_some();
            let mut conn = match pooled.take() {
                Some(conn) => conn,
                None => match self
                    .connect(url, proxy.as_ref(), absolute, deadline)
                    .await?
                {
                    Fresh::H1(conn) => conn,
                    #[cfg(feature = "http2")]
                    Fresh::H2(h2) => {
                        self.inner.pool.put_h2(key.clone(), h2.clone());
                        return self.send_h2(h2, &key, req, body, deadline).await;
                    }
                },
            };
            conn.start(deadline);
            let (head, close) = match &encoded {
                Some(encoded) => encoded,
                None => encoded.insert(self.encode(
                    req,
                    body,
                    absolute.then_some(proxy.as_ref()).flatten(),
                )?),
            };
            let max_headers = self.inner.max_headers;
            match roundtrip(&mut conn, req.method(), head, body.next(), max_headers).await {
                Ok((head, sent)) => {
                    return self.response(req, head, conn, key, *close || !sent);
                }
                // A pooled connection the server closed as we sent: retried
                // once, on a new one, if nothing came back and the method
                // is idempotent (RFC 9110, section 9.2.2).
                Err(e)
                    if reused
                        && !conn.received()
                        && e.kind() != io::ErrorKind::TimedOut
                        && req.method().is_idempotent()
                        && body.replayable() => {}
                Err(e) => return Err(Error::request(e)),
            }
        }
    }

    /// The headers a request goes out with, from every source. Framing comes
    /// last, so no header set elsewhere can contradict it.
    fn headers(
        req: &Request,
        body: &Outgoing,
        http_proxy: Option<&Intercepted>,
    ) -> crate::Result<HeaderMap> {
        let url = req.url();
        let mut headers = HeaderMap::with_capacity(req.headers().len().saturating_add(4));
        if !req.headers().contains_key(header::HOST) {
            headers.insert(header::HOST, host_header(url)?);
        }
        headers.extend(req.headers().clone());
        if !headers.contains_key(header::AUTHORIZATION)
            && let Some(auth) = url_credentials(url)?
        {
            headers.insert(header::AUTHORIZATION, auth);
        }
        if let Some(proxy) = http_proxy {
            if let Some(auth) = &proxy.auth {
                headers.insert(header::PROXY_AUTHORIZATION, auth.clone());
            }
            for name in proxy.headers.keys() {
                if !headers.contains_key(name) {
                    for value in proxy.headers.get_all(name) {
                        headers.append(name, value.clone());
                    }
                }
            }
        }
        util::mark_credentials(&mut headers);
        headers.remove(header::TRANSFER_ENCODING);
        headers.remove(header::CONTENT_LENGTH);
        // No length for empty content a method does not expect (RFC 9110,
        // section 8.6).
        let expects_content = matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH);
        let len = body.len().unwrap_or(0);
        if body.streamed() {
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        } else if len > 0 || expects_content {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        }
        Ok(headers)
    }

    /// The HTTP/1 request head, and whether it closes the connection.
    fn encode(
        &self,
        req: &Request,
        body: &Outgoing,
        http_proxy: Option<&Intercepted>,
    ) -> crate::Result<(Vec<u8>, bool)> {
        let headers = Self::headers(req, body, http_proxy)?;
        let target = if http_proxy.is_some() {
            Target::Absolute
        } else {
            Target::Origin
        };
        let close = req.version() == Version::HTTP_10 || http1::wants_close(&headers);
        let head = http1::encode_head(
            req.method(),
            req.url(),
            target,
            req.version(),
            &headers,
            self.inner.title_case_headers,
        )
        .map_err(Error::builder)?;
        Ok((head, close))
    }

    async fn connect(
        &self,
        url: &Url,
        proxy: Option<&Intercepted>,
        absolute: bool,
        deadline: Option<Instant>,
    ) -> crate::Result<Fresh> {
        let limit = self
            .inner
            .connect_timeout
            .and_then(|t| Instant::now().checked_add(t));
        let until = match (limit, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let connecting = self.connect_inner(url, proxy, absolute);
        match until {
            None => connecting.await,
            Some(until) => tokio::time::timeout_at(until, connecting)
                .await
                .map_err(|_| Error::connect(timed_out()))?,
        }
    }

    async fn connect_inner(
        &self,
        url: &Url,
        proxy: Option<&Intercepted>,
        absolute: bool,
    ) -> crate::Result<Fresh> {
        let connected = self.inner.connector.connect(url, proxy).await?;
        #[cfg(feature = "http2")]
        if let Some(config) = &self.inner.h2
            && !absolute
            && (connected.h2 || config.prior_knowledge)
        {
            let sender = crate::http2::handshake(connected.stream, config)
                .await
                .map_err(Error::connect)?;
            return Ok(Fresh::H2(crate::http2::H2 {
                sender,
                remote: connected.remote,
                #[cfg(feature = "__tls")]
                tls_info: connected.tls_info,
            }));
        }
        let _ = absolute;
        let conn = Conn::new(connected.stream, connected.remote, self.inner.read_timeout);
        #[cfg(feature = "__tls")]
        let conn = conn.with_tls_info(connected.tls_info);
        Ok(Fresh::H1(conn))
    }

    #[cfg(feature = "http2")]
    async fn send_h2(
        &self,
        mut h2: crate::http2::H2,
        key: &Key,
        req: &Request,
        body: &mut Outgoing,
        deadline: Option<Instant>,
    ) -> crate::Result<Response> {
        let mut headers = Self::headers(req, body, None)?;
        let host = headers
            .remove(header::HOST)
            .ok_or_else(|| Error::bad_scheme(req.url().clone()))?;
        crate::http2::strip_for_h2(&mut headers);
        let mut request = http::Request::builder()
            .method(req.method().clone())
            .uri(h2_uri(req.url(), &host)?)
            .version(Version::HTTP_2)
            .body(())
            .map_err(Error::builder)?;
        *request.headers_mut() = headers;
        let timing = crate::conn::Deadline {
            idle: self.inner.read_timeout,
            at: deadline,
        };
        let sent = crate::http2::send(
            &mut h2.sender,
            request,
            body.next(),
            &timing,
            self.inner.max_headers,
        )
        .await;
        let (parts, recv) = match sent {
            Ok(sent) => sent,
            Err(e) => {
                // The next request opens a new connection.
                self.inner.pool.remove_h2(key);
                return Err(e);
            }
        };
        let empty = *req.method() == Method::HEAD
            || parts.status == StatusCode::NO_CONTENT
            || parts.status == StatusCode::NOT_MODIFIED;
        #[cfg(feature = "__tls")]
        let extensions = extensions(h2.tls_info);
        #[cfg(not(feature = "__tls"))]
        let extensions = Extensions::new();
        let parts = Parts {
            content_length: if empty {
                Some(0)
            } else {
                crate::http2::content_length(&parts.headers)
            },
            status: parts.status,
            version: Version::HTTP_2,
            headers: parts.headers,
            url: req.url().clone(),
            remote_addr: h2.remote,
            extensions,
            max_body: self.inner.max_body,
        };
        Ok(Response::new(
            parts,
            Source::H2(crate::http2::H2Body::new(recv, timing)),
        ))
    }

    fn response(
        &self,
        req: &Request,
        head: Head,
        conn: Conn,
        key: Key,
        close: bool,
    ) -> crate::Result<Response> {
        let framing = http1::framing(req.method(), &head).map_err(Error::request)?;
        let reusable = !close
            && head.version == Version::HTTP_11
            && !http1::wants_close(&head.headers)
            && framing != Framing::Close;
        let (state, content_length) = match framing {
            Framing::Empty => (BodyState::Done, Some(0)),
            Framing::Length(n) => (BodyState::Length(n), Some(n)),
            Framing::Chunked => (BodyState::ChunkSize, None),
            Framing::Close => (BodyState::Close, None),
        };
        #[cfg(feature = "__tls")]
        let extensions = extensions(conn.tls_info().cloned());
        #[cfg(not(feature = "__tls"))]
        let extensions = Extensions::new();
        let parts = Parts {
            status: head.status,
            version: head.version,
            headers: head.headers,
            url: req.url().clone(),
            remote_addr: conn.remote_addr(),
            extensions,
            content_length,
            max_body: self.inner.max_body,
        };
        let body = ConnBody {
            conn,
            state,
            reuse: reusable.then(|| (Arc::clone(&self.inner.pool), key)),
        };
        Ok(Response::new(parts, Source::Conn(Box::new(body))))
    }
}

/// Sends a request and reads the response's head. False if the server
/// answered and closed before taking the whole request, as it may to refuse
/// a body (RFC 9112, section 9.5).
async fn roundtrip(
    conn: &mut Conn,
    method: &Method,
    head: &[u8],
    body: Option<Payload>,
    max_headers: usize,
) -> io::Result<(Head, bool)> {
    let Err(e) = write_request(conn, head, body).await else {
        return Ok((read_response_head(conn, method, max_headers).await?, true));
    };
    let closed = matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    );
    if closed && let Ok(head) = read_response_head(conn, method, max_headers).await {
        return Ok((head, false));
    }
    Err(e)
}

async fn write_request(conn: &mut Conn, head: &[u8], body: Option<Payload>) -> io::Result<()> {
    match body {
        None => conn.write_all(head).await,
        Some(Payload::Bytes(body)) if body.len() <= COALESCE => {
            let mut out = Vec::with_capacity(head.len().saturating_add(body.len()));
            out.extend_from_slice(head);
            out.extend_from_slice(&body);
            conn.write_all(&out).await
        }
        Some(Payload::Bytes(body)) => {
            conn.write_all(head).await?;
            conn.write_all(&body).await
        }
        #[cfg(feature = "stream")]
        Some(Payload::Stream(body)) => {
            conn.write_all(head).await?;
            conn.write_chunked(body).await
        }
    }
}

/// The head of the final response, past any interim ones.
async fn read_response_head(
    conn: &mut Conn,
    method: &Method,
    max_headers: usize,
) -> io::Result<Head> {
    for _ in 0..MAX_INTERIM {
        let head = conn.read_head(max_headers).await?;
        if head.status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(Protocol::SwitchingProtocols.into());
        }
        if !head.status.is_informational() {
            return Ok(head);
        }
        http1::framing(method, &head)?;
    }
    Err(Protocol::TooManyInterim.into())
}

#[cfg(feature = "__tls")]
fn extensions(tls_info: Option<crate::tls::TlsInfo>) -> Extensions {
    let mut extensions = Extensions::new();
    if let Some(info) = tls_info {
        extensions.insert(info);
    }
    extensions
}

fn host_header(url: &Url) -> crate::Result<HeaderValue> {
    let host = url
        .host_str()
        .ok_or_else(|| Error::bad_scheme(url.clone()))?;
    let value = url
        .port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    HeaderValue::try_from(value).map_err(Error::builder)
}

/// `scheme://host/path?query`, `host` being what HTTP/1.1 sends as `Host`.
#[cfg(feature = "http2")]
fn h2_uri(url: &Url, host: &HeaderValue) -> crate::Result<http::Uri> {
    let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
    http::Uri::builder()
        .scheme(url.scheme())
        .authority(host.as_bytes())
        .path_and_query(format!("{}{query}", url.path()))
        .build()
        .map_err(Error::builder)
}

/// `Authorization: Basic` from the URL's userinfo, if it has any.
fn url_credentials(url: &Url) -> crate::Result<Option<HeaderValue>> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    util::basic_auth(
        &util::percent_decode(url.username()),
        &util::percent_decode(url.password().unwrap_or_default()),
    )
    .map(Some)
    .map_err(Error::builder)
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("default_headers", &util::HeaderNames(&self.inner.headers))
            .field("redirect", &self.inner.redirect)
            .field("timeout", &self.inner.timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: Method) -> Request {
        Request::new(method, Url::parse("http://example.org/").unwrap())
    }

    fn wire_headers(client: &Client, method: Method, body: Option<Body>) -> HeaderMap {
        let mut req = request(method);
        client.prepare(&mut req).unwrap();
        Client::headers(&req, &Outgoing { body, spent: false }, None).unwrap()
    }

    #[test]
    fn content_length_only_for_content_or_methods_expecting_it() {
        let client = Client::new();
        let length = |method, body| {
            wire_headers(&client, method, body)
                .get(header::CONTENT_LENGTH)
                .cloned()
        };
        let body: Vec<u8> = (0..rand::random_range(1..4096))
            .map(|_| rand::random())
            .collect();
        let len = HeaderValue::from(body.len());
        assert_eq!(length(Method::GET, Some(Body::default())), None);
        assert_eq!(length(Method::DELETE, None), None);
        assert_eq!(length(Method::POST, None), Some(HeaderValue::from(0)));
        assert_eq!(length(Method::GET, Some(body.into())), Some(len));
    }

    #[test]
    fn credentials_are_sent_as_sensitive() {
        let cookie = format!("id={:x}", rand::random::<u128>());
        let mut defaults = HeaderMap::new();
        defaults.insert(header::COOKIE, HeaderValue::try_from(cookie).unwrap());
        let client = Client::builder().default_headers(defaults).build().unwrap();
        let headers = wire_headers(&client, Method::GET, None);
        assert!(headers[header::COOKIE].is_sensitive());
        assert!(!headers[header::ACCEPT].is_sensitive());
    }

    #[test]
    fn reserved_headers_fail_from_any_source() {
        let secret = HeaderValue::try_from(format!("Basic {:x}", rand::random::<u128>())).unwrap();
        let mut req = request(Method::GET);
        req.headers_mut()
            .insert(header::PROXY_AUTHORIZATION, secret);
        assert!(Client::new().prepare(&mut req).is_err());

        let mut framing = HeaderMap::new();
        framing.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        let client = Client::builder()
            .default_headers(framing.clone())
            .build()
            .unwrap();
        assert!(client.prepare(&mut request(Method::GET)).is_err());

        let proxy = Proxy::all("http://127.0.0.1:1").unwrap().headers(framing);
        assert!(Client::builder().proxy(proxy).build().is_err());
    }
}

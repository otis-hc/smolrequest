use std::fmt;
use std::time::Duration;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Extensions, Method, Version};
#[cfg(any(feature = "json", feature = "form", feature = "query"))]
use serde::Serialize;
use url::Url;

use crate::{Body, Client, Error, Response, util};

/// A request which can be executed with [`Client::execute`].
pub struct Request {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Option<Body>,
    timeout: Option<Duration>,
    version: Version,
    extensions: Extensions,
}

/// A builder to construct the properties of a [`Request`].
///
/// To construct a `RequestBuilder`, refer to the [`Client`] documentation.
#[must_use = "RequestBuilder does nothing until you 'send' it"]
pub struct RequestBuilder {
    client: Client,
    request: crate::Result<Request>,
}

impl Request {
    /// Constructs a new request.
    #[must_use]
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            version: Version::HTTP_11,
            extensions: Extensions::new(),
        }
    }

    /// Gets the method.
    #[must_use]
    pub const fn method(&self) -> &Method {
        &self.method
    }

    /// Gets a mutable reference to the method.
    pub const fn method_mut(&mut self) -> &mut Method {
        &mut self.method
    }

    /// Gets the URL.
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// Gets a mutable reference to the URL.
    pub const fn url_mut(&mut self) -> &mut Url {
        &mut self.url
    }

    /// Gets the headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Gets a mutable reference to the headers.
    pub const fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// Gets the body.
    #[must_use]
    pub const fn body(&self) -> Option<&Body> {
        self.body.as_ref()
    }

    /// Gets a mutable reference to the body.
    pub const fn body_mut(&mut self) -> &mut Option<Body> {
        &mut self.body
    }

    /// Gets the extensions.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Gets a mutable reference to the extensions.
    pub const fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    /// Gets the timeout.
    #[must_use]
    pub const fn timeout(&self) -> Option<&Duration> {
        self.timeout.as_ref()
    }

    /// Gets a mutable reference to the timeout.
    pub const fn timeout_mut(&mut self) -> &mut Option<Duration> {
        &mut self.timeout
    }

    /// Gets the HTTP version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Gets a mutable reference to the HTTP version.
    pub const fn version_mut(&mut self) -> &mut Version {
        &mut self.version
    }

    /// Clones the request, `None` if its body is a stream. Extensions are
    /// not cloned.
    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        let body = match &self.body {
            Some(body) => Some(body.try_clone()?),
            None => None,
        };
        Some(Self {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body,
            timeout: self.timeout,
            version: self.version,
            extensions: Extensions::new(),
        })
    }
}

impl RequestBuilder {
    pub(crate) const fn new(client: Client, request: crate::Result<Request>) -> Self {
        Self { client, request }
    }

    /// Assembles a builder from a client and a request.
    pub const fn from_parts(client: Client, request: Request) -> Self {
        Self {
            client,
            request: Ok(request),
        }
    }

    fn header_sensitive<K, V>(mut self, key: K, value: V, sensitive: bool) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        if let Ok(req) = &mut self.request {
            match (HeaderName::try_from(key), HeaderValue::try_from(value)) {
                (Ok(key), Ok(mut value)) => {
                    if sensitive || util::is_credential(&key) {
                        value.set_sensitive(true);
                    }
                    req.headers.append(key, value);
                }
                (Err(e), _) => self.request = Err(Error::builder(e.into())),
                (_, Err(e)) => self.request = Err(Error::builder(e.into())),
            }
        }
        self
    }

    /// Adds a header to this request. `Authorization`,
    /// `Proxy-Authorization` and `Cookie` values are marked sensitive.
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header_sensitive(key, value, false)
    }

    /// Merges headers into this request, replacing any of the same name.
    /// Credentials are marked sensitive, as with [`RequestBuilder::header`].
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        if let Ok(req) = &mut self.request {
            util::replace_headers(&mut req.headers, headers);
        }
        self
    }

    /// Enables HTTP basic authentication. The header is marked sensitive.
    pub fn basic_auth<U, P>(self, username: U, password: Option<P>) -> Self
    where
        U: fmt::Display,
        P: fmt::Display,
    {
        let credentials = password.map_or_else(
            || format!("{username}:"),
            |password| format!("{username}:{password}"),
        );
        let value = format!("Basic {}", util::base64(credentials.as_bytes()));
        self.header_sensitive(header::AUTHORIZATION, value, true)
    }

    /// Enables HTTP bearer authentication. The header is marked sensitive.
    pub fn bearer_auth<T>(self, token: T) -> Self
    where
        T: fmt::Display,
    {
        self.header_sensitive(header::AUTHORIZATION, format!("Bearer {token}"), true)
    }

    /// Sets the request body.
    pub fn body<T: Into<Body>>(mut self, body: T) -> Self {
        if let Ok(req) = &mut self.request {
            req.body = Some(body.into());
        }
        self
    }

    /// Sets a timeout for this request, from the start of connecting until
    /// the response body has been read. It overrides the client's.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        if let Ok(req) = &mut self.request {
            req.timeout = Some(timeout);
        }
        self
    }

    /// Appends URL-encoded pairs to the URL's query string.
    #[cfg(feature = "query")]
    #[cfg_attr(docsrs, doc(cfg(feature = "query")))]
    pub fn query<T: Serialize + ?Sized>(mut self, query: &T) -> Self {
        let mut error = None;
        if let Ok(req) = &mut self.request {
            let url = &mut req.url;
            {
                let mut pairs = url.query_pairs_mut();
                if let Err(e) = query.serialize(serde_urlencoded::Serializer::new(&mut pairs)) {
                    error = Some(Error::builder(e));
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
        }
        if let Some(e) = error {
            self.request = Err(e);
        }
        self
    }

    /// Sets the HTTP version: HTTP/1.1, the default, or HTTP/1.0.
    pub const fn version(mut self, version: Version) -> Self {
        if let Ok(req) = &mut self.request {
            req.version = version;
        }
        self
    }

    /// Sends a URL-encoded form body, setting `Content-Type:
    /// application/x-www-form-urlencoded` unless already set.
    #[cfg(feature = "form")]
    #[cfg_attr(docsrs, doc(cfg(feature = "form")))]
    pub fn form<T: Serialize + ?Sized>(mut self, form: &T) -> Self {
        if let Ok(req) = &mut self.request {
            match serde_urlencoded::to_string(form) {
                Ok(body) => {
                    req.headers
                        .entry(header::CONTENT_TYPE)
                        .or_insert(HeaderValue::from_static(
                            "application/x-www-form-urlencoded",
                        ));
                    req.body = Some(body.into());
                }
                Err(e) => self.request = Err(Error::builder(e)),
            }
        }
        self
    }

    /// Sends a JSON body, setting `Content-Type: application/json` unless
    /// already set.
    #[cfg(feature = "json")]
    #[cfg_attr(docsrs, doc(cfg(feature = "json")))]
    pub fn json<T: Serialize + ?Sized>(mut self, json: &T) -> Self {
        if let Ok(req) = &mut self.request {
            match serde_json::to_vec(json) {
                Ok(body) => {
                    req.headers
                        .entry(header::CONTENT_TYPE)
                        .or_insert(HeaderValue::from_static("application/json"));
                    req.body = Some(body.into());
                }
                Err(e) => self.request = Err(Error::builder(e)),
            }
        }
        self
    }

    /// Builds the request.
    ///
    /// # Errors
    ///
    /// If any builder step failed, such as an invalid URL or header.
    pub fn build(self) -> crate::Result<Request> {
        self.request
    }

    /// Builds the request, also returning the client.
    pub fn build_split(self) -> (Client, crate::Result<Request>) {
        (self.client, self.request)
    }

    /// Sends the request, resolving to the response once its head arrives.
    ///
    /// # Errors
    ///
    /// If a builder step failed, the request could not be sent, the response
    /// was malformed, a timeout elapsed or a redirect was refused.
    #[allow(clippy::manual_async_fn, reason = "reqwest's signature")]
    pub fn send(self) -> impl Future<Output = Result<Response, Error>> {
        async move { self.client.execute(self.request?).await }
    }

    /// Clones the builder, `None` if a step failed or the body is a stream.
    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        let request = match &self.request {
            Ok(req) => Ok(req.try_clone()?),
            Err(_) => return None,
        };
        Some(Self {
            client: self.client.clone(),
            request,
        })
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &util::redacted(&self.url).as_str())
            .field("headers", &util::HeaderNames(&self.headers))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.request {
            Ok(req) => req.fmt(f),
            Err(e) => f.debug_tuple("RequestBuilder").field(e).finish(),
        }
    }
}

impl<T: Into<Body>> TryFrom<http::Request<T>> for Request {
    type Error = Error;

    fn try_from(req: http::Request<T>) -> crate::Result<Self> {
        let (parts, body) = req.into_parts();
        let url = Url::parse(&parts.uri.to_string()).map_err(Error::builder)?;
        Ok(Self {
            method: parts.method,
            url,
            headers: parts.headers,
            body: Some(body.into()),
            timeout: None,
            version: parts.version,
            extensions: parts.extensions,
        })
    }
}

impl TryFrom<Request> for http::Request<Body> {
    type Error = Error;

    fn try_from(req: Request) -> crate::Result<Self> {
        let mut out = http::Request::builder()
            .method(req.method)
            .uri(req.url.as_str())
            .version(req.version)
            .body(req.body.unwrap_or_default())
            .map_err(Error::builder)?;
        *out.headers_mut() = req.headers;
        *out.extensions_mut() = req.extensions;
        Ok(out)
    }
}

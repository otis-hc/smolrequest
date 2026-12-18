use std::fmt;
use std::time::Duration;

use http::Version;
use http::header::{HeaderMap, HeaderName, HeaderValue};
#[cfg(any(feature = "json", feature = "form", feature = "query"))]
use serde::Serialize;

use super::{Client, Response};
use crate::{Body, Request};

/// A builder to construct the properties of a [`Request`].
///
/// To construct a `RequestBuilder`, refer to the [`Client`] documentation.
#[must_use = "RequestBuilder does nothing until you 'send' it"]
pub struct RequestBuilder {
    client: Client,
    inner: crate::RequestBuilder,
}

macro_rules! delegate {
    ($($name:ident$(<$g:ident: $bound:path>)?($($arg:ident: $ty:ty),*);)*) => {$(
        #[doc = concat!("See [`crate::RequestBuilder::", stringify!($name), "`].")]
        pub fn $name$(<$g: $bound>)?(self, $($arg: $ty),*) -> Self {
            Self { inner: self.inner.$name($($arg),*), ..self }
        }
    )*};
}

impl RequestBuilder {
    pub(super) const fn new(client: Client, inner: crate::RequestBuilder) -> Self {
        Self { client, inner }
    }

    /// Assembles a builder from a client and a request.
    pub fn from_parts(client: Client, request: Request) -> Self {
        let inner = crate::RequestBuilder::from_parts(client.inner.clone(), request);
        Self { client, inner }
    }

    /// See [`crate::RequestBuilder::header`].
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self {
            inner: self.inner.header(key, value),
            ..self
        }
    }

    /// See [`crate::RequestBuilder::basic_auth`].
    pub fn basic_auth<U: fmt::Display, P: fmt::Display>(
        self,
        username: U,
        password: Option<P>,
    ) -> Self {
        Self {
            inner: self.inner.basic_auth(username, password),
            ..self
        }
    }

    delegate! {
        headers(headers: HeaderMap);
        bearer_auth<T: fmt::Display>(token: T);
        body<T: Into<Body>>(body: T);
        timeout(timeout: Duration);
        version(version: Version);
    }

    /// See [`crate::RequestBuilder::query`].
    #[cfg(feature = "query")]
    #[cfg_attr(docsrs, doc(cfg(feature = "query")))]
    pub fn query<T: Serialize + ?Sized>(self, query: &T) -> Self {
        Self {
            inner: self.inner.query(query),
            ..self
        }
    }

    /// See [`crate::RequestBuilder::form`].
    #[cfg(feature = "form")]
    #[cfg_attr(docsrs, doc(cfg(feature = "form")))]
    pub fn form<T: Serialize + ?Sized>(self, form: &T) -> Self {
        Self {
            inner: self.inner.form(form),
            ..self
        }
    }

    /// See [`crate::RequestBuilder::json`].
    #[cfg(feature = "json")]
    #[cfg_attr(docsrs, doc(cfg(feature = "json")))]
    pub fn json<T: Serialize + ?Sized>(self, json: &T) -> Self {
        Self {
            inner: self.inner.json(json),
            ..self
        }
    }

    /// Builds the request.
    ///
    /// # Errors
    ///
    /// If any builder step failed, such as an invalid URL or header.
    pub fn build(self) -> crate::Result<Request> {
        self.inner.build()
    }

    /// Builds the request, also returning the client.
    pub fn build_split(self) -> (Client, crate::Result<Request>) {
        (self.client, self.inner.build())
    }

    /// Sends the request, returning once the response head arrives.
    ///
    /// # Errors
    ///
    /// As [`crate::RequestBuilder::send`], and if the client's timeout
    /// elapses.
    ///
    /// # Panics
    ///
    /// If called from within an async runtime.
    pub fn send(self) -> crate::Result<Response> {
        self.client.execute(self.inner.build()?)
    }

    /// Clones the builder. `None` if a builder step failed.
    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        Some(Self {
            client: self.client.clone(),
            inner: self.inner.try_clone()?,
        })
    }
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

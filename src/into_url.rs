use url::Url;

/// A trait to try to convert some type into a [`Url`].
///
/// This trait is sealed: only smolrequest implements it.
pub trait IntoUrl: sealed::IntoUrlSealed {}

impl IntoUrl for Url {}
impl IntoUrl for String {}
impl IntoUrl for &str {}
impl IntoUrl for &String {}

pub(crate) mod sealed {
    use url::Url;

    pub trait IntoUrlSealed {
        fn into_url(self) -> crate::Result<Url>;

        fn url_str(&self) -> &str;
    }

    impl IntoUrlSealed for Url {
        fn into_url(self) -> crate::Result<Url> {
            if self.has_host() {
                Ok(self)
            } else {
                Err(crate::Error::bad_scheme(self))
            }
        }

        fn url_str(&self) -> &str {
            self.as_str()
        }
    }

    impl IntoUrlSealed for &str {
        fn into_url(self) -> crate::Result<Url> {
            Url::parse(self).map_err(crate::Error::builder)?.into_url()
        }

        fn url_str(&self) -> &str {
            self
        }
    }

    impl IntoUrlSealed for &String {
        fn into_url(self) -> crate::Result<Url> {
            String::as_str(self).into_url()
        }

        fn url_str(&self) -> &str {
            self
        }
    }

    impl IntoUrlSealed for String {
        fn into_url(self) -> crate::Result<Url> {
            self.as_str().into_url()
        }

        fn url_str(&self) -> &str {
            self
        }
    }
}

//! TLS configuration: rustls, by default on glomar's pure-Rust cryptography.
//!
//! # Defaults
//!
//! - TLS 1.3 only; [`ClientBuilder::tls_version_min`] can allow TLS 1.2.
//! - AES-256-GCM only: `TLS13_AES_256_GCM_SHA384`, and with TLS 1.2 the
//!   `ECDHE_*_WITH_AES_256_GCM_SHA384` suites.
//! - Key exchange, most preferred first: `X25519MLKEM768`,
//!   `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `secp521r1`, `secp384r1`.
//!   Plain `x25519` and `secp256r1` are never offered. A backend offers the
//!   ones it has: aws-lc-rs and fips lack `SecP384r1MLKEM1024` and
//!   `secp521r1`, and ring has only `secp384r1`.
//! - Encrypted Client Hello ([`Ech`]): with a resolver that serves HTTPS
//!   records, such as `DNSCrypt` (the `dnscrypt` feature), a server's
//!   published ECH config is always used, and otherwise a GREASE ECH
//!   extension is sent (RFC 9849). ECH needs TLS 1.3 only and an HPKE
//!   backend: glomar, aws-lc-rs or fips. fips sends no GREASE, which needs
//!   X25519.
//!
//! The crypto backend is picked by Cargo feature. With several on, the first
//! of `fips`, `glomar`, `aws-lc-rs` and `ring` is used. With none, the
//! process-default [`CryptoProvider`](rustls::crypto::CryptoProvider) is, as
//! installed with `CryptoProvider::install_default`. A fully custom
//! [`rustls::ClientConfig`] can also be passed to
//! [`ClientBuilder::tls_backend_preconfigured`], which replaces all of the
//! above and turns ECH off.
//!
//! [`ClientBuilder::tls_version_min`]: crate::ClientBuilder::tls_version_min
//! [`ClientBuilder::tls_backend_preconfigured`]: crate::ClientBuilder::tls_backend_preconfigured

mod config;

use std::fmt;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};

pub(crate) use config::{TlsConfigs, TlsSettings};

/// A certificate to trust as a root.
#[derive(Clone)]
pub struct Certificate {
    der: CertificateDer<'static>,
}

impl Certificate {
    /// Creates a certificate from DER. It is parsed when the client is built.
    ///
    /// # Errors
    ///
    /// Never; the `Result` is reqwest's signature.
    pub fn from_der(der: &[u8]) -> crate::Result<Self> {
        Ok(Self {
            der: CertificateDer::from(der.to_vec()),
        })
    }

    /// Creates a certificate from the first PEM `CERTIFICATE` block.
    ///
    /// # Errors
    ///
    /// If `pem` holds no certificate block.
    pub fn from_pem(pem: &[u8]) -> crate::Result<Self> {
        let der = CertificateDer::from_pem_slice(pem).map_err(crate::Error::builder)?;
        Ok(Self { der })
    }

    /// Creates certificates from every PEM `CERTIFICATE` block in a bundle.
    ///
    /// # Errors
    ///
    /// If a block is malformed.
    pub fn from_pem_bundle(pem_bundle: &[u8]) -> crate::Result<Vec<Self>> {
        CertificateDer::pem_slice_iter(pem_bundle)
            .map(|der| der.map(|der| Self { der }).map_err(crate::Error::builder))
            .collect()
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate").finish_non_exhaustive()
    }
}

/// A client certificate chain and its private key, for mutual TLS.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    /// Parses a PEM buffer holding a private key and at least one
    /// certificate, the client's own first.
    ///
    /// # Errors
    ///
    /// If either is missing or malformed.
    pub fn from_pem(buf: &[u8]) -> crate::Result<Self> {
        let key = PrivateKeyDer::from_pem_slice(buf).map_err(crate::Error::builder)?;
        let chain = CertificateDer::pem_slice_iter(buf)
            .collect::<Result<Vec<_>, _>>()
            .map_err(crate::Error::builder)?;
        if chain.is_empty() {
            return Err(crate::Error::builder("no certificate in the identity PEM"));
        }
        Ok(Self { chain, key })
    }
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

/// A certificate revocation list. Once any is added, every certificate of
/// a server's chain must be covered by one and not revoked.
#[derive(Clone)]
pub struct CertificateRevocationList {
    der: CertificateRevocationListDer<'static>,
}

impl CertificateRevocationList {
    /// Creates a CRL from the first PEM `X509 CRL` block. It is parsed when
    /// the client is built.
    ///
    /// # Errors
    ///
    /// If `pem` holds no CRL block.
    pub fn from_pem(pem: &[u8]) -> crate::Result<Self> {
        let der =
            CertificateRevocationListDer::from_pem_slice(pem).map_err(crate::Error::builder)?;
        Ok(Self { der })
    }

    /// Creates CRLs from every PEM `X509 CRL` block in a bundle.
    ///
    /// # Errors
    ///
    /// If a block is malformed.
    pub fn from_pem_bundle(pem_bundle: &[u8]) -> crate::Result<Vec<Self>> {
        CertificateRevocationListDer::pem_slice_iter(pem_bundle)
            .map(|der| der.map(|der| Self { der }).map_err(crate::Error::builder))
            .collect()
    }
}

impl fmt::Debug for CertificateRevocationList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateRevocationList")
            .finish_non_exhaustive()
    }
}

/// What a TLS connection negotiated, in a response's extensions when
/// [`ClientBuilder::tls_info`](crate::ClientBuilder::tls_info) is on.
#[derive(Clone)]
pub struct TlsInfo {
    pub(crate) peer_certificate: Option<Vec<u8>>,
    pub(crate) version: Option<Version>,
}

impl TlsInfo {
    /// The server's DER-encoded leaf certificate.
    #[must_use]
    pub fn peer_certificate(&self) -> Option<&[u8]> {
        self.peer_certificate.as_deref()
    }

    /// The negotiated TLS version.
    #[must_use]
    pub const fn version(&self) -> Option<Version> {
        self.version
    }
}

impl fmt::Debug for TlsInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsInfo")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// A TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version(InnerVersion);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum InnerVersion {
    Tls1_0,
    Tls1_1,
    Tls1_2,
    Tls1_3,
}

impl Version {
    /// TLS 1.0. Not supported: a range holding only it fails to build.
    pub const TLS_1_0: Self = Self(InnerVersion::Tls1_0);
    /// TLS 1.1. Not supported: a range holding only it fails to build.
    pub const TLS_1_1: Self = Self(InnerVersion::Tls1_1);
    /// TLS 1.2. Off unless set with `tls_version_min`.
    pub const TLS_1_2: Self = Self(InnerVersion::Tls1_2);
    /// TLS 1.3, the default and only version offered.
    pub const TLS_1_3: Self = Self(InnerVersion::Tls1_3);
}

/// How Encrypted Client Hello (RFC 9849) is used. ECH configs are taken
/// from the HTTPS records (RFC 9848) that the client's resolver serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ech {
    /// The default: ECH whenever a server publishes a config, GREASE
    /// otherwise. Once a config is found, the connection never falls back
    /// to a plain `ClientHello`.
    #[default]
    Opportunistic,
    /// Fails any `https` connection for which no ECH config is found, so the
    /// server's name is never sent in the clear. Through an HTTP proxy or
    /// `socks5h`, which resolve the name and so learn it, a request to a
    /// domain fails before the proxy is contacted.
    Required,
    /// Neither ECH nor GREASE.
    Disabled,
}

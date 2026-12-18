use std::sync::Arc;

use rustls::client::{
    EchConfig, EchGreaseConfig, EchMode, ResolvesClientCert, WebPkiServerVerifier,
};
use rustls::crypto::hpke::{Hpke, HpkePublicKey};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::EchConfigListBytes;
use rustls::sign::CertifiedKey;
use rustls::{CipherSuite, ClientConfig, RootCertStore, SignatureScheme, SupportedProtocolVersion};

use super::{Certificate, CertificateRevocationList, Ech, Identity, Version};
use crate::Error;

/// IANA TLS Supported Groups, most preferred first: `X25519MLKEM768`,
/// `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `secp521r1`, `secp384r1`.
const GROUPS: [u16; 5] = [0x11ec, 0x11ed, 0x11eb, 0x0019, 0x0018];

const SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// An X25519 public key's length, for the GREASE placeholder.
const X25519_LEN: usize = 32;

#[derive(Clone, Debug)]
pub(crate) struct TlsSettings {
    pub(crate) built_in_roots: bool,
    pub(crate) roots: Vec<Certificate>,
    pub(crate) crls: Vec<CertificateRevocationList>,
    pub(crate) identity: Option<Identity>,
    pub(crate) min: Option<Version>,
    pub(crate) max: Option<Version>,
    pub(crate) sni: bool,
    pub(crate) ech: Ech,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            built_in_roots: true,
            roots: Vec::new(),
            crls: Vec::new(),
            identity: None,
            min: None,
            max: None,
            sni: true,
            ech: Ech::default(),
        }
    }
}

/// The client configs of one [`crate::Client`].
#[derive(Debug)]
pub(crate) struct TlsConfigs {
    server: Arc<ClientConfig>,
    proxy: Arc<ClientConfig>,
    ech: Option<EchFactory>,
    ech_required: bool,
}

/// Builds a config per ECH config list, sharing everything else, session
/// resumption included, with the client's own config.
#[derive(Debug)]
struct EchFactory {
    provider: Arc<CryptoProvider>,
    verifier: Arc<WebPkiServerVerifier>,
    suites: &'static [&'static dyn Hpke],
    template: Arc<ClientConfig>,
}

impl TlsSettings {
    pub(crate) fn build(&self, alpn: Vec<Vec<u8>>) -> crate::Result<TlsConfigs> {
        let min = self.min.unwrap_or(Version::TLS_1_3);
        let versions: Vec<&'static SupportedProtocolVersion> = [
            (Version::TLS_1_2, &rustls::version::TLS12),
            (Version::TLS_1_3, &rustls::version::TLS13),
        ]
        .into_iter()
        .filter(|(v, _)| *v >= min && self.max.is_none_or(|max| *v <= max))
        .map(|(_, v)| v)
        .collect();
        if versions.is_empty() {
            return Err(Error::builder("no supported TLS version in range"));
        }

        let backend = backend()?;
        let provider = Arc::new(CryptoProvider {
            cipher_suites: backend
                .provider
                .cipher_suites
                .iter()
                .copied()
                .filter(|s| SUITES.contains(&s.suite()) && versions.contains(&s.version()))
                .collect(),
            kx_groups: GROUPS
                .iter()
                .filter_map(|&id| {
                    backend
                        .groups
                        .iter()
                        .copied()
                        .find(|g| u16::from(g.name()) == id)
                })
                .collect(),
            ..backend.provider
        });
        if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
            return Err(Error::builder(
                "the TLS backend has no AES-256-GCM suite or no allowed key exchange group",
            ));
        }

        let mut roots = RootCertStore::empty();
        if self.built_in_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for cert in &self.roots {
            roots.add(cert.der.clone()).map_err(Error::builder)?;
        }
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .with_crls(self.crls.iter().map(|crl| crl.der.clone()))
                .build()
                .map_err(Error::builder)?;

        let ech_usable = versions == [&rustls::version::TLS13]
            && self.ech != Ech::Disabled
            && !backend.hpke.is_empty();
        if self.ech == Ech::Required && !ech_usable {
            return Err(Error::builder(
                "ECH needs TLS 1.3 only and a backend with HPKE: glomar, aws-lc-rs or fips",
            ));
        }
        let grease = match backend.grease {
            Some(suite) if ech_usable => Some(grease(suite, &provider)?),
            _ => None,
        };

        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = match grease {
            Some(mode) => builder.with_ech(mode),
            None => builder.with_protocol_versions(&versions),
        }
        .map_err(Error::builder)?
        .with_webpki_verifier(Arc::clone(&verifier));
        let mut server = match &self.identity {
            Some(id) => builder
                .with_client_auth_cert(id.chain.clone(), id.key.clone_key())
                .map_err(Error::builder)?,
            None => builder.with_no_client_auth(),
        };
        server.enable_sni = self.sni;
        server.alpn_protocols = alpn;
        let server = Arc::new(server);
        Ok(TlsConfigs {
            proxy: proxy_config(&server),
            ech: ech_usable.then(|| EchFactory {
                provider,
                verifier,
                suites: backend.hpke,
                template: Arc::clone(&server),
            }),
            ech_required: self.ech == Ech::Required,
            server,
        })
    }
}

fn grease(suite: &'static dyn Hpke, provider: &CryptoProvider) -> crate::Result<EchMode> {
    let mut placeholder = vec![0; X25519_LEN];
    provider
        .secure_random
        .fill(&mut placeholder)
        .map_err(|_| Error::builder("the TLS backend's random generator failed"))?;
    Ok(EchGreaseConfig::new(suite, HpkePublicKey(placeholder)).into())
}

/// HTTPS proxies speak HTTP/1.1 only, never see ECH configs, and are never
/// offered the client certificate meant for servers.
fn proxy_config(server: &ClientConfig) -> Arc<ClientConfig> {
    let mut proxy = server.clone();
    proxy.alpn_protocols = vec![b"http/1.1".to_vec()];
    proxy.client_auth_cert_resolver = Arc::new(NoClientCert);
    Arc::new(proxy)
}

#[derive(Debug)]
struct NoClientCert;

impl ResolvesClientCert for NoClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

impl TlsConfigs {
    /// Takes over a caller's config, replacing only its ALPN list.
    pub(crate) fn preconfigured(mut config: ClientConfig, alpn: Vec<Vec<u8>>) -> Self {
        config.alpn_protocols = alpn;
        let server = Arc::new(config);
        Self {
            proxy: proxy_config(&server),
            server,
            ech: None,
            ech_required: false,
        }
    }

    pub(crate) fn proxy(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.proxy)
    }

    /// For a server named by IP address, which gets no SNI and so no ECH.
    pub(crate) fn for_ip(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.server)
    }

    pub(crate) const fn wants_ech(&self) -> bool {
        self.ech.is_some()
    }

    pub(crate) const fn ech_required(&self) -> bool {
        self.ech_required
    }

    /// For a server named by domain, with the ECH config list its HTTPS
    /// record published, if any, and whether the config offers ECH. A list
    /// with no config this client supports counts as none (RFC 9849,
    /// section 6.1).
    pub(crate) fn for_name(&self, ech: Option<&[u8]>) -> crate::Result<(Arc<ClientConfig>, bool)> {
        let config = match (&self.ech, ech) {
            (Some(factory), Some(list)) => {
                EchConfig::new(EchConfigListBytes::from(list.to_vec()), factory.suites).ok()
            }
            _ => None,
        };
        match (&self.ech, config) {
            (Some(factory), Some(config)) => Ok((factory.build(config)?, true)),
            _ if self.ech_required => Err(Error::connect("no usable ECH config for the server")),
            _ => Ok((Arc::clone(&self.server), false)),
        }
    }
}

impl EchFactory {
    fn build(&self, config: EchConfig) -> crate::Result<Arc<ClientConfig>> {
        let mut out = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_ech(EchMode::Enable(config))
            .map_err(Error::connect)?
            .with_webpki_verifier(Arc::clone(&self.verifier))
            .with_client_cert_resolver(Arc::clone(&self.template.client_auth_cert_resolver));
        out.enable_sni = self.template.enable_sni;
        out.alpn_protocols.clone_from(&self.template.alpn_protocols);
        out.resumption = self.template.resumption.clone();
        Ok(Arc::new(out))
    }
}

/// A backend's provider and what it offers beyond its defaults.
struct Backend {
    provider: CryptoProvider,
    groups: Vec<&'static dyn SupportedKxGroup>,
    hpke: &'static [&'static dyn Hpke],
    grease: Option<&'static dyn Hpke>,
}

// `fips` wins when both are on, as with `--all-features`.
#[cfg(all(feature = "fips", feature = "glomar"))]
use glomar_rustls as _;

#[cfg(feature = "fips")]
fn builtin() -> Backend {
    use rustls::crypto::aws_lc_rs::{hpke, kx_group};
    static FIPS_HPKE: [&dyn Hpke; 6] = [
        hpke::DH_KEM_P256_HKDF_SHA256_AES_128,
        hpke::DH_KEM_P256_HKDF_SHA256_AES_256,
        hpke::DH_KEM_P384_HKDF_SHA384_AES_128,
        hpke::DH_KEM_P384_HKDF_SHA384_AES_256,
        hpke::DH_KEM_P521_HKDF_SHA512_AES_128,
        hpke::DH_KEM_P521_HKDF_SHA512_AES_256,
    ];
    Backend {
        provider: rustls::crypto::default_fips_provider(),
        groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1,
        ],
        hpke: &FIPS_HPKE,
        // GREASE needs an X25519 suite, which is not FIPS-approved.
        grease: None,
    }
}

#[cfg(all(feature = "glomar", not(feature = "fips")))]
fn builtin() -> Backend {
    Backend {
        provider: glomar_rustls::default_provider(),
        groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
        hpke: glomar_rustls::hpke::ALL_SUPPORTED_SUITES,
        grease: Some(glomar_rustls::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128),
    }
}

#[cfg(all(feature = "aws-lc-rs", not(any(feature = "fips", feature = "glomar"))))]
fn builtin() -> Backend {
    use rustls::crypto::aws_lc_rs::{hpke, kx_group};
    Backend {
        provider: rustls::crypto::aws_lc_rs::default_provider(),
        groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1,
        ],
        hpke: hpke::ALL_SUPPORTED_SUITES,
        grease: Some(hpke::DH_KEM_X25519_HKDF_SHA256_AES_128),
    }
}

#[cfg(all(
    feature = "ring",
    not(any(feature = "fips", feature = "glomar", feature = "aws-lc-rs"))
))]
fn builtin() -> Backend {
    #[allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates ring for lacking ML-KEM; it is kept as an opt-in backend"
    )]
    let provider = rustls::crypto::ring::default_provider();
    Backend {
        provider,
        // ring has no P-521 and no ML-KEM.
        groups: vec![rustls::crypto::ring::kx_group::SECP384R1],
        hpke: &[],
        grease: None,
    }
}

#[cfg(any(
    feature = "fips",
    feature = "glomar",
    feature = "aws-lc-rs",
    feature = "ring"
))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "fallible without a built-in backend"
)]
fn backend() -> crate::Result<Backend> {
    Ok(builtin())
}

#[cfg(not(any(
    feature = "fips",
    feature = "glomar",
    feature = "aws-lc-rs",
    feature = "ring"
)))]
fn backend() -> crate::Result<Backend> {
    let provider = CryptoProvider::get_default()
        .ok_or_else(|| Error::builder("no TLS backend feature and no default CryptoProvider"))?;
    Ok(Backend {
        groups: provider.kx_groups.clone(),
        provider: CryptoProvider::clone(provider),
        hpke: &[],
        grease: None,
    })
}

#[cfg(all(test, feature = "glomar", not(feature = "fips")))]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_tls13_aes256_and_the_listed_groups() {
        let configs = TlsSettings::default()
            .build(vec![b"http/1.1".to_vec()])
            .unwrap();
        let provider = configs.server.crypto_provider();
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        assert_eq!(suites, [CipherSuite::TLS13_AES_256_GCM_SHA384]);
        let groups: Vec<u16> = provider
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(groups, GROUPS);
        assert!(configs.wants_ech());
        assert!(configs.for_name(Some(b"\x00\x01\x00")).is_ok());

        let tls12 = TlsSettings {
            min: Some(Version::TLS_1_2),
            ech: Ech::Required,
            ..TlsSettings::default()
        };
        assert!(tls12.build(Vec::new()).is_err(), "ECH with TLS 1.2 allowed");
    }
}

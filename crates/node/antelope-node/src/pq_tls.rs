//! Stage 0 zero-fork pure-Rust hybrid post-quantum TLS 1.3 (`X25519MLKEM768`, IANA `0x11ec`)
//! provider for `rustls 0.23`.
//!
//! Security & build invariants:
//! - Pure-Rust FIPS 203 `ML-KEM-768` + `X25519` hybrid key exchange implemented directly over
//!   `antelope_crypto::kem::X25519MlKem768KeyPair` and `x25519_mlkem768_encapsulate`.
//! - Exact IETF `draft-ietf-tls-ecdhe-mlkem` wire framing:
//!   - `NamedGroup::X25519MLKEM768` (`0x11ec`)
//!   - Client key share: `1,216` bytes (`mlkem768_ek(1184) || x25519_pk(32)`)
//!   - Server key share: `1,120` bytes (`mlkem768_ct(1088) || x25519_pk(32)`)
//!   - Shared secret: `64` bytes (`mlkem768_ss(32) || x25519_ss(32)`), zeroized on drop.
//! - Zero `unsafe` code, zero `openssl-sys`, zero `native-tls`, zero `aws-lc-rs`.
//! - Hybrid mode (`pq_only_kex == false`) prefers `X25519MLKEM768` first with transparent
//!   classical fallback (`X25519`, `secp256r1`, `secp384r1`) for interoperable HTTPS/RPC peers.
//! - Strict PQ-only mode (`pq_only_kex == true`) locks TLS to `TLSv1.3` and exclusively
//!   `X25519MLKEM768`, rejecting classical-only peers cleanly during the handshake.

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use antelope_crypto::kem::{
    TLS_NAMED_GROUP_X25519MLKEM768, X25519_MLKEM768_CLIENT_SHARE_LEN,
    X25519_MLKEM768_SERVER_SHARE_LEN, X25519_MLKEM768_SHARED_SECRET_LEN, X25519MlKem768KeyPair,
    x25519_mlkem768_encapsulate,
};
use anyhow::{Context, Result, bail};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    ring as rustls_ring,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{
    ClientConfig, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore, ServerConfig,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Compile-time invariant check ensuring our IANA codepoint constant matches `rustls`.
const _: () = {
    assert!(TLS_NAMED_GROUP_X25519MLKEM768 == 0x11ec);
    assert!(X25519_MLKEM768_CLIENT_SHARE_LEN == 1_216);
    assert!(X25519_MLKEM768_SERVER_SHARE_LEN == 1_120);
    assert!(X25519_MLKEM768_SHARED_SECRET_LEN == 64);
};

/// Pure-Rust IETF `X25519MLKEM768` (`NamedGroup::X25519MLKEM768`, `0x11ec`) TLS 1.3
/// hybrid key exchange group backed by `antelope_crypto::kem`.
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

struct X25519MlKem768Group;

impl fmt::Debug for X25519MlKem768Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::X25519MLKEM768.fmt(f)
    }
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(ActiveX25519MlKem768 {
            keypair: X25519MlKem768KeyPair::generate(),
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, rustls::Error> {
        let (server_share, shared_secret) = x25519_mlkem768_encapsulate(peer_pub_key)
            .map_err(|_| rustls::Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share.as_slice().to_vec(),
            secret: SharedSecret::from(shared_secret.as_bytes().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    keypair: X25519MlKem768KeyPair,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        let shared_secret = self
            .keypair
            .decapsulate(peer_pub_key)
            .map_err(|_| rustls::Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(shared_secret.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.keypair.client_share().as_slice()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Returns `true` when the pure-Rust hybrid `X25519MLKEM768` TLS 1.3 provider is active.
#[must_use]
pub fn is_hybrid_pq_tls_active() -> bool {
    let provider = hybrid_pq_crypto_provider(false);
    provider
        .kx_groups
        .first()
        .is_some_and(|kx| kx.name() == NamedGroup::X25519MLKEM768)
}

/// Builds a pure-Rust `rustls 0.23` [`CryptoProvider`] starting from
/// `rustls::crypto::ring::default_provider()` with [`X25519_MLKEM768`] (`0x11ec`)
/// placed **first** in `kx_groups`.
///
/// - When `pq_only_kex == false`: `kx_groups` is `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`
///   so TLS 1.3 peers negotiate hybrid PQ automatically while legacy classical peers fall back
///   transparently.
/// - When `pq_only_kex == true`: `kx_groups` contains ONLY `[X25519MLKEM768]` and `cipher_suites`
///   is restricted to TLS 1.3 suites so classical-only peers are rejected during handshake.
#[must_use]
pub fn hybrid_pq_crypto_provider(pq_only_kex: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls_ring::default_provider();
    if pq_only_kex {
        provider
            .cipher_suites
            .retain(|suite| suite.version() == &rustls::version::TLS13);
        provider.kx_groups = vec![X25519_MLKEM768];
    } else {
        provider.kx_groups = vec![
            X25519_MLKEM768,
            rustls_ring::kx_group::X25519,
            rustls_ring::kx_group::SECP256R1,
            rustls_ring::kx_group::SECP384R1,
        ];
    }
    Arc::new(provider)
}

/// Loads OS-trusted root certificates via `rustls-native-certs`.
pub fn load_native_root_cert_store() -> Result<RootCertStore> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    if added == 0 && !native.errors.is_empty() {
        let details: Vec<String> = native.errors.iter().map(ToString::to_string).collect();
        bail!(
            "failed to load native OS root certificates: {}",
            details.join("; ")
        );
    }
    Ok(roots)
}

/// Builds a hybrid PQ TLS [`ClientConfig`] backed by an explicit [`RootCertStore`].
pub fn build_hybrid_tls_client_config_with_roots(
    roots: RootCertStore,
    pq_only_kex: bool,
) -> Result<ClientConfig> {
    let provider = hybrid_pq_crypto_provider(pq_only_kex);
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if pq_only_kex {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to configure TLS 1.3 protocol version for PQ-only client")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("failed to configure safe default TLS protocol versions for hybrid client")?
    };
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

/// Builds a hybrid PQ TLS [`ClientConfig`] trusting PEM-encoded CA/root certificate(s).
pub fn build_hybrid_tls_client_config_from_pem(
    ca_certs_pem: &[u8],
    pq_only_kex: bool,
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for cert_res in CertificateDer::pem_slice_iter(ca_certs_pem) {
        let cert = cert_res.context("failed to parse CA certificate PEM")?;
        roots
            .add(cert)
            .context("failed to add CA certificate to root store")?;
        count += 1;
    }
    anyhow::ensure!(count > 0, "no PEM CERTIFICATE blocks found in CA bundle");
    build_hybrid_tls_client_config_with_roots(roots, pq_only_kex)
}

/// Builds a hybrid PQ TLS [`ClientConfig`] using the OS native trust store (`rustls-native-certs`).
///
/// Prefers `X25519MLKEM768` (`0x11ec`) on TLS 1.3, with transparent classical fallback when
/// `pq_only_kex == false` or strict PQ-only enforcement when `pq_only_kex == true`.
pub fn build_hybrid_tls_client_config(pq_only_kex: bool) -> Result<ClientConfig> {
    let roots = load_native_root_cert_store()?;
    build_hybrid_tls_client_config_with_roots(roots, pq_only_kex)
}

/// Builds a hybrid PQ TLS [`ServerConfig`] from PEM-encoded certificate chain and private key bytes.
///
/// Supports PKCS#8 (`BEGIN PRIVATE KEY`), PKCS#1 RSA (`BEGIN RSA PRIVATE KEY`), and
/// SEC1 EC (`BEGIN EC PRIVATE KEY`) PEM encodings via `rustls-pki-types`.
pub fn build_hybrid_tls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    pq_only_kex: bool,
) -> Result<ServerConfig> {
    let mut certs = Vec::new();
    for cert_res in CertificateDer::pem_slice_iter(cert_pem) {
        let cert = cert_res.context("failed to parse server certificate PEM")?;
        certs.push(cert);
    }
    anyhow::ensure!(
        !certs.is_empty(),
        "no PEM CERTIFICATE blocks found in server certificate chain"
    );

    let key =
        PrivateKeyDer::from_pem_slice(key_pem).context("failed to parse server private key PEM")?;

    let provider = hybrid_pq_crypto_provider(pq_only_kex);
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if pq_only_kex {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to configure TLS 1.3 protocol version for PQ-only server")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("failed to configure safe default TLS protocol versions for hybrid server")?
    };

    builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build hybrid PQ TLS ServerConfig from certificate and private key")
}

/// Loads PEM certificate chain and private key from disk and constructs a hybrid PQ [`ServerConfig`].
pub fn build_hybrid_tls_server_config_from_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    pq_only_kex: bool,
) -> Result<ServerConfig> {
    let cert_path = cert_path.as_ref();
    let key_path = key_path.as_ref();
    let cert_pem = fs::read(cert_path).with_context(|| {
        format!(
            "failed reading TLS certificate PEM from {}",
            cert_path.display()
        )
    })?;
    let key_pem = fs::read(key_path).with_context(|| {
        format!(
            "failed reading TLS private key PEM from {}",
            key_path.display()
        )
    })?;
    build_hybrid_tls_server_config(&cert_pem, &key_pem, pq_only_kex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kx_group_round_trips_exact_ietf_wire_lengths() {
        assert_eq!(X25519_MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(
            u16::from(X25519_MLKEM768.name()),
            TLS_NAMED_GROUP_X25519MLKEM768
        );
        assert!(X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519_MLKEM768.ffdhe_group().is_none());

        let client_kx = X25519_MLKEM768.start().expect("client start");
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client_kx.pub_key().len(), X25519_MLKEM768_CLIENT_SHARE_LEN);

        let server_done = X25519_MLKEM768
            .start_and_complete(client_kx.pub_key())
            .expect("server encapsulate");
        assert_eq!(server_done.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server_done.pub_key.len(), X25519_MLKEM768_SERVER_SHARE_LEN);
        assert_eq!(
            server_done.secret.secret_bytes().len(),
            X25519_MLKEM768_SHARED_SECRET_LEN
        );

        let client_secret = client_kx
            .complete(&server_done.pub_key)
            .expect("client decapsulate");
        assert_eq!(
            client_secret.secret_bytes(),
            server_done.secret.secret_bytes()
        );

        // Truncated peer shares must fail closed with PeerMisbehaved::InvalidKeyShare.
        assert!(X25519_MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        let bad_client = X25519_MLKEM768.start().expect("client start");
        assert!(bad_client.complete(&[0u8; 32]).is_err());
    }

    #[test]
    fn crypto_provider_orders_x25519mlkem768_first_and_enforces_pq_only_mode() {
        let hybrid = hybrid_pq_crypto_provider(false);
        assert_eq!(hybrid.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(
            hybrid
                .kx_groups
                .iter()
                .any(|kx| kx.name() == NamedGroup::X25519)
        );
        assert!(
            hybrid
                .kx_groups
                .iter()
                .any(|kx| kx.name() == NamedGroup::secp256r1)
        );

        let strict = hybrid_pq_crypto_provider(true);
        assert_eq!(strict.kx_groups.len(), 1);
        assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(
            strict
                .cipher_suites
                .iter()
                .all(|cs| cs.version() == &rustls::version::TLS13)
        );
        assert!(is_hybrid_pq_tls_active());
    }
}

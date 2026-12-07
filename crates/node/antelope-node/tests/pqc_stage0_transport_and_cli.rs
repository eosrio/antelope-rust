//! Track P1 Wave 2 (Stage 0 Zero-Fork Transport, Signed Manifests, PQ Keygen & Telemetry)
//! end-to-end integration and adversarial verification tests for `antelope-node`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use antelope_crypto::{
    LocalKeyStore, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, PrivateKey,
    lms_public_key_from_str, lms_secret_state_from_str, lms_signature_from_str, lms_verify_pop,
    mldsa_public_key_from_str, mldsa_signature_from_str, mldsa_verify_pop,
    parse_signature_provider_lines, sha256,
};
use antelope_node::config::{NodeConfigFile, RunCliOverrides, resolve_run_options};
use antelope_node::manifest::{
    MANIFEST_ALGORITHM_MLDSA87, MANIFEST_VERSION_V1, SignedArtifactManifest, sign_artifact_file,
    verify_artifact_manifest, verify_artifact_manifest_file, write_manifest_file,
};
use antelope_node::monitor::{
    BlockLogBoundsFn, MonitorConfig, MonitorServer, TelemetryHub, TelemetryInit,
    render_prometheus_metrics,
};
use antelope_node::p2p_server::P2pServerHandle;
use antelope_node::pq_tls::{
    build_hybrid_tls_client_config, build_hybrid_tls_client_config_from_pem,
    build_hybrid_tls_server_config, build_hybrid_tls_server_config_from_files,
    hybrid_pq_crypto_provider, is_hybrid_pq_tls_active,
};
use antelope_node::rpc::RpcBlockClient;
use antelope_primitives::{Checksum256, TimingSpec};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

// ---------------------------------------------------------------------------
// Minimal pure-Rust RFC 5280 Ed25519 X.509 v3 certificate generator for tests
// (zero `unsafe`, zero extra crates beyond `ring` already in `Cargo.lock`)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        let be = (len as u16).to_be_bytes();
        vec![0x82, be[0], be[1]]
    } else {
        panic!("DER length too large for test cert: {len}");
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x31, &body)
}

fn der_oid(encoded_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_body)
}

fn der_int_u8(val: u8) -> Vec<u8> {
    der_tlv(0x02, &[val])
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519), parameters absent per RFC 8410 §3.
    der_seq(&[der_oid(&[0x2b, 0x65, 0x70])])
}

fn der_common_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (id-at-commonName)
    let atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[atv])])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid_bytes)];
    if critical {
        fields.push(der_tlv(0x01, &[0xff]));
    }
    fields.push(der_octet_string(value_der));
    der_seq(&fields)
}

fn build_ed25519_cert_der(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pubkey: &[u8],
    issuer_signer: &Ed25519KeyPair,
    is_ca: bool,
) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_int_u8(2)); // v3
    let serial_num = der_int_u8(serial);
    let sig_alg = der_ed25519_alg_id();
    let issuer = der_common_name(issuer_cn);
    // RFC 5280 UTCTime valid from 2020-01-01 to 2049-01-01.
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"490101000000Z"),
    ]);
    let subject = der_common_name(subject_cn);
    let spki = der_seq(&[der_ed25519_alg_id(), der_bit_string(0, subject_pubkey)]);

    let mut exts = Vec::new();
    if is_ca {
        // BasicConstraints: CA:TRUE (OID 2.5.29.19)
        let bc = der_seq(&[der_tlv(0x01, &[0xff])]);
        exts.push(der_extension(&[0x55, 0x1d, 0x13], true, &bc));
        // KeyUsage: digitalSignature (bit 0) + keyCertSign (bit 5) + cRLSign (bit 6)
        let ku = der_bit_string(1, &[0x86]);
        exts.push(der_extension(&[0x55, 0x1d, 0x0f], true, &ku));
    } else {
        // BasicConstraints: CA:FALSE
        let bc = der_seq(&[]);
        exts.push(der_extension(&[0x55, 0x1d, 0x13], true, &bc));
        // KeyUsage: digitalSignature (bit 0)
        let ku = der_bit_string(7, &[0x80]);
        exts.push(der_extension(&[0x55, 0x1d, 0x0f], true, &ku));
        // ExtendedKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
        let eku = der_seq(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_extension(&[0x55, 0x1d, 0x25], false, &eku));
        // SubjectAlternativeName: DNS:localhost + IP:127.0.0.1
        let san = der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])]);
        exts.push(der_extension(&[0x55, 0x1d, 0x11], false, &san));
    }
    let extensions = der_tlv(0xa3, &der_seq(&exts));

    let tbs = der_seq(&[
        version, serial_num, sig_alg, issuer, validity, subject, spki, extensions,
    ]);
    let sig = issuer_signer.sign(&tbs);
    der_seq(&[tbs, der_ed25519_alg_id(), der_bit_string(0, sig.as_ref())])
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

struct EphemeralTestPki {
    ca_cert_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
}

fn generate_ephemeral_localhost_pki() -> EphemeralTestPki {
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate CA Ed25519 key");
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).expect("parse CA keypair");
    let ca_cert_der = build_ed25519_cert_der(
        1,
        "antelope-test-ca",
        "antelope-test-ca",
        ca_kp.public_key().as_ref(),
        &ca_kp,
        true,
    );

    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate leaf Ed25519 key");
    let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).expect("parse leaf keypair");
    let leaf_cert_der = build_ed25519_cert_der(
        2,
        "antelope-test-ca",
        "localhost",
        leaf_kp.public_key().as_ref(),
        &ca_kp,
        false,
    );

    EphemeralTestPki {
        ca_cert_pem: encode_pem("CERTIFICATE", &ca_cert_der),
        server_cert_pem: encode_pem("CERTIFICATE", &leaf_cert_der),
        server_key_pem: encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref()),
    }
}

fn build_classical_only_client_config(ca_cert_pem: &[u8]) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_cert_pem) {
        roots.add(cert.expect("ca cert")).expect("add root");
    }
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("safe default versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn build_classical_only_server_config(cert_pem: &[u8], key_pem: &[u8]) -> ServerConfig {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.expect("server cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).expect("server key");
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("safe default versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("classical server config")
}

// ---------------------------------------------------------------------------
// 1. Real Loopback TLS 1.3 Hybrid X25519MLKEM768 Handshake & Payload Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_tls13_negotiates_x25519mlkem768_and_transfers_bidirectional_payload() {
    let pki = generate_ephemeral_localhost_pki();

    let server_cfg =
        build_hybrid_tls_server_config(&pki.server_cert_pem, &pki.server_key_pem, false)
            .expect("build hybrid server config");
    let client_cfg = build_hybrid_tls_client_config_from_pem(&pki.ca_cert_pem, false)
        .expect("build hybrid client config");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TLS listener");
    let addr = listener.local_addr().expect("local_addr");

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let client_msg = b"ANTELOPE-STAGE0-HYBRID-X25519MLKEM768-PING-PAYLOAD-0123456789abcdef";
    let server_reply = b"ANTELOPE-STAGE0-HYBRID-X25519MLKEM768-PONG-ACK-fedcba9876543210";

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept TCP");
        let mut tls = acceptor.accept(tcp).await.expect("server TLS handshake");
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        let kex = conn
            .negotiated_key_exchange_group()
            .expect("server must report negotiated key exchange group");
        assert_eq!(kex.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(kex.name()), 0x11ec);

        let mut buf = vec![0u8; client_msg.len()];
        tls.read_exact(&mut buf).await.expect("server read payload");
        assert_eq!(buf.as_slice(), client_msg);

        tls.write_all(server_reply)
            .await
            .expect("server write reply");
        tls.shutdown().await.expect("server TLS shutdown");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect TCP");
    let server_name = ServerName::try_from("localhost").expect("valid DNS name");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("client TLS handshake");

    {
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        let kex = conn
            .negotiated_key_exchange_group()
            .expect("client must report negotiated key exchange group");
        assert_eq!(kex.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(kex.name()), 0x11ec);
    }

    tls.write_all(client_msg)
        .await
        .expect("client write payload");
    tls.flush().await.expect("client flush");

    let mut reply_buf = vec![0u8; server_reply.len()];
    tls.read_exact(&mut reply_buf)
        .await
        .expect("client read reply");
    assert_eq!(reply_buf.as_slice(), server_reply);

    server_task.await.expect("server task completed cleanly");
}

#[tokio::test]
async fn hybrid_client_falls_back_transparently_to_classical_server() {
    let pki = generate_ephemeral_localhost_pki();
    let classical_server_cfg =
        build_classical_only_server_config(&pki.server_cert_pem, &pki.server_key_pem);
    let hybrid_client_cfg = build_hybrid_tls_client_config_from_pem(&pki.ca_cert_pem, false)
        .expect("hybrid client config");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(Arc::new(classical_server_cfg));
    let connector = TlsConnector::from(Arc::new(hybrid_client_cfg));

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor
            .accept(tcp)
            .await
            .expect("classical fallback accept");
        let kex = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("kex group");
        assert_eq!(kex.name(), NamedGroup::X25519);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.expect("write");
        tls.shutdown().await.expect("shutdown");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("hybrid client fallback handshake");
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("kex")
            .name(),
        NamedGroup::X25519
    );
    tls.write_all(b"ping").await.expect("write");
    tls.flush().await.expect("flush");
    let mut resp = [0u8; 4];
    tls.read_exact(&mut resp).await.expect("read");
    assert_eq!(&resp, b"pong");

    server_task.await.expect("server join");
}

#[tokio::test]
async fn strict_pq_only_server_rejects_classical_only_client_and_accepts_pq_client() {
    let pki = generate_ephemeral_localhost_pki();

    // Also test loading from disk via build_hybrid_tls_server_config_from_files.
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("server.crt.pem");
    let key_path = dir.path().join("server.key.pem");
    std::fs::write(&cert_path, &pki.server_cert_pem).expect("write cert");
    std::fs::write(&key_path, &pki.server_key_pem).expect("write key");

    let pq_only_server = build_hybrid_tls_server_config_from_files(&cert_path, &key_path, true)
        .expect("build PQ-only server config from files");
    let acceptor = TlsAcceptor::from(Arc::new(pq_only_server));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    // 1. Classical-only client MUST be cleanly rejected by the PQ-only server.
    let acceptor_reject = acceptor.clone();
    let server_reject_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept classical attempt");
        let res = acceptor_reject.accept(tcp).await;
        assert!(
            res.is_err(),
            "PQ-only server MUST reject classical-only TLS client"
        );
        listener
    });

    let classical_client = build_classical_only_client_config(&pki.ca_cert_pem);
    let classical_connector = TlsConnector::from(Arc::new(classical_client));
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let client_res = classical_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(
        client_res.is_err(),
        "classical-only client handshake against PQ-only server MUST fail"
    );

    let listener = server_reject_task.await.expect("reject task joined");

    // 2. PQ-only client MUST succeed against the same PQ-only server with X25519MLKEM768.
    let server_ok_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept PQ-only client");
        let mut tls = acceptor.accept(tcp).await.expect("PQ-only server accept");
        let kex = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("negotiated group");
        assert_eq!(kex.name(), NamedGroup::X25519MLKEM768);
        let mut buf = [0u8; 7];
        tls.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"pq-only");
        tls.write_all(b"pq-done").await.expect("write");
        tls.shutdown().await.expect("shutdown");
    });

    let pq_only_client = build_hybrid_tls_client_config_from_pem(&pki.ca_cert_pem, true)
        .expect("PQ-only client config");
    let pq_connector = TlsConnector::from(Arc::new(pq_only_client));
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut tls = pq_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("PQ-only handshake succeeds");
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("kex")
            .name(),
        NamedGroup::X25519MLKEM768
    );
    tls.write_all(b"pq-only").await.expect("write");
    tls.flush().await.expect("flush");
    let mut reply = [0u8; 7];
    tls.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"pq-done");

    server_ok_task.await.expect("PQ-only server task joined");
}

#[test]
fn rpc_client_native_tls_and_p2p_config_fields_preserve_backward_compatibility() {
    assert!(is_hybrid_pq_tls_active());
    assert_eq!(
        hybrid_pq_crypto_provider(false).kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(hybrid_pq_crypto_provider(true).kx_groups.len(), 1);

    // Native root store builders + RpcBlockClient HTTPS preconfigured hybrid TLS build cleanly.
    let _hybrid_client =
        build_hybrid_tls_client_config(false).expect("hybrid native-roots client config");
    let _strict_client =
        build_hybrid_tls_client_config(true).expect("strict PQ native-roots client config");
    let rpc = RpcBlockClient::new("https://rpc.example.org", Duration::from_secs(5))
        .expect("RpcBlockClient with hybrid PQ TLS");
    assert_eq!(rpc.base_url(), "https://rpc.example.org");

    // Existing config without pq_tls/tls_cert/tls_key defaults to pq_tls = false.
    let legacy_toml = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[p2p]
peers = ["peer.example.org:9876"]
"#;
    let legacy_cfg = NodeConfigFile::from_toml_str(legacy_toml).expect("legacy config valid");
    let legacy_resolved =
        resolve_run_options(Some(legacy_cfg), RunCliOverrides::default()).expect("resolves");
    assert!(!legacy_resolved.p2p_pq_tls);
    assert!(legacy_resolved.p2p_tls_cert.is_none());
    assert!(legacy_resolved.p2p_tls_key.is_none());

    // Opt-in [p2p] pq_tls + tls_cert + tls_key parses and resolves cleanly.
    let pq_toml = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[p2p]
listen = "127.0.0.1:9876"
pq_tls = true
tls_cert = "certs/node.crt.pem"
tls_key = "certs/node.key.pem"
"#;
    let pq_cfg = NodeConfigFile::from_toml_str(pq_toml).expect("PQ TLS config valid");
    let pq_resolved =
        resolve_run_options(Some(pq_cfg), RunCliOverrides::default()).expect("resolves");
    assert!(pq_resolved.p2p_pq_tls);
    assert_eq!(
        pq_resolved.p2p_tls_cert,
        Some(PathBuf::from("certs/node.crt.pem"))
    );
    assert_eq!(
        pq_resolved.p2p_tls_key,
        Some(PathBuf::from("certs/node.key.pem"))
    );

    // Mismatched half-configured TLS pair (cert without key) fails closed.
    let half_toml = r#"
[chain]
spec = "specs/alcor-testnet.toml"

[p2p]
pq_tls = true
tls_cert = "certs/node.crt.pem"
"#;
    let half_cfg = NodeConfigFile::from_toml_str(half_toml).expect("TOML parses");
    assert!(
        resolve_run_options(Some(half_cfg), RunCliOverrides::default()).is_err(),
        "tls_cert without tls_key must fail closed"
    );

    // Unknown field in [p2p] still fails closed under #[serde(deny_unknown_fields)].
    let bad_toml = r#"
[p2p]
pq_tls_unknown = true
"#;
    assert!(NodeConfigFile::from_toml_str(bad_toml).is_err());
}

// ---------------------------------------------------------------------------
// 2. Signed Artifact Manifest E2E (Library + Real CLI Binary) & 1-Bit Tamper
// ---------------------------------------------------------------------------

#[test]
fn manifest_sign_and_verify_e2e_fails_closed_on_any_1bit_tamper() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_antelope-node");
    let provider_path = dir.path().join("mldsa_signer.txt");
    let artifact_path = dir.path().join("snapshot-00424242.bin");
    let manifest_path = dir.path().join("snapshot-00424242.manifest.json");
    let chain_id_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Generate real ML-DSA-87 signing key via CLI into --provider-out.
    let keygen_out = Command::new(bin)
        .args([
            "keygen",
            "--type",
            "mldsa",
            "--provider-out",
            provider_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run antelope-node keygen --type mldsa");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let keygen_json: serde_json::Value =
        serde_json::from_slice(&keygen_out.stdout).expect("valid keygen JSON");
    let pub_mldsa = keygen_json["public_key"]
        .as_str()
        .expect("public_key")
        .to_owned();

    // Write deterministic test snapshot artifact.
    let original_bytes = b"ANTELOPE-V8-PORTABLE-SNAPSHOT-TEST-PAYLOAD-000111222333444555666777";
    std::fs::write(&artifact_path, original_bytes).expect("write artifact");

    // Sign via CLI `antelope-node snapshot sign`.
    let sign_out = Command::new(bin)
        .args([
            "snapshot",
            "sign",
            "--file",
            artifact_path.to_str().unwrap(),
            "--key-file",
            provider_path.to_str().unwrap(),
            "--out",
            manifest_path.to_str().unwrap(),
            "--chain-id",
            chain_id_hex,
            "--block-num",
            "424242",
            "--json",
        ])
        .output()
        .expect("run antelope-node snapshot sign");
    assert!(
        sign_out.status.success(),
        "snapshot sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let sign_stdout = String::from_utf8_lossy(&sign_out.stdout);
    assert!(
        !sign_stdout.contains("PVT_MLDSA_"),
        "snapshot sign stdout must never leak private keys"
    );

    // Inspect written manifest structure.
    let manifest_raw = std::fs::read_to_string(&manifest_path).expect("read manifest");
    let manifest: SignedArtifactManifest =
        serde_json::from_str(&manifest_raw).expect("parse SignedArtifactManifest");
    assert_eq!(manifest.version, MANIFEST_VERSION_V1);
    assert_eq!(manifest.algorithm, MANIFEST_ALGORITHM_MLDSA87);
    assert_eq!(manifest.artifact_name, "snapshot-00424242.bin");
    assert_eq!(manifest.size_bytes, original_bytes.len() as u64);
    assert_eq!(manifest.sha256.len(), 64);
    assert_eq!(manifest.sha384.len(), 96);
    assert_eq!(manifest.chain_id.as_deref(), Some(chain_id_hex));
    assert_eq!(manifest.block_num, Some(424_242));
    assert_eq!(manifest.pub_mldsa, pub_mldsa);
    assert!(manifest.sig_mldsa.starts_with("SIG_MLDSA_"));

    // Verify via CLI `antelope-node snapshot verify` with pinned --pubkey.
    let verify_out = Command::new(bin)
        .args([
            "snapshot",
            "verify",
            "--file",
            artifact_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--pubkey",
            &pub_mldsa,
            "--json",
        ])
        .output()
        .expect("run antelope-node snapshot verify");
    assert!(
        verify_out.status.success(),
        "snapshot verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("verify JSON");
    assert_eq!(verify_json["verified"], true);
    assert_eq!(verify_json["block_num"], 424_242);

    // Library verification also succeeds.
    let lib_report =
        verify_artifact_manifest_file(&artifact_path, &manifest_path, Some(&pub_mldsa))
            .expect("library verify");
    assert!(lib_report.verified);

    // --- Adversarial 1-bit tamper matrix (EVERY vector MUST fail closed!) ---

    // A. 1-bit flip in the artifact file -> BOTH CLI and library fail closed.
    let tampered_artifact = dir.path().join("snapshot-tampered.bin");
    let mut flipped_bytes = original_bytes.to_vec();
    flipped_bytes[17] ^= 0x01;
    std::fs::write(&tampered_artifact, &flipped_bytes).expect("write tampered artifact");
    assert!(
        verify_artifact_manifest_file(&tampered_artifact, &manifest_path, Some(&pub_mldsa))
            .is_err(),
        "1-bit artifact tamper must fail closed"
    );
    let bad_cli = Command::new(bin)
        .args([
            "snapshot",
            "verify",
            "--file",
            tampered_artifact.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("run tampered verify");
    assert!(
        !bad_cli.status.success(),
        "CLI verify must exit non-zero on artifact tamper"
    );

    // B. Wrong pinned --pubkey -> fails closed.
    let other_pk = MlDsaSecretKey::generate_from_seed(&[0x99u8; 32])
        .public_key()
        .to_pub_string();
    assert!(
        verify_artifact_manifest(&artifact_path, &manifest, Some(&other_pk)).is_err(),
        "wrong pinned pubkey must fail closed"
    );

    // C. 1-bit / 1-field tamper in every single manifest JSON field -> fails closed!
    let mut m_block = manifest.clone();
    m_block.block_num = Some(424_243);
    assert!(verify_artifact_manifest(&artifact_path, &m_block, None).is_err());

    let mut m_chain = manifest.clone();
    m_chain.chain_id = Some("f".repeat(64));
    assert!(verify_artifact_manifest(&artifact_path, &m_chain, None).is_err());

    let mut m_name = manifest.clone();
    m_name.artifact_name = "other-snapshot.bin".to_owned();
    assert!(verify_artifact_manifest(&artifact_path, &m_name, None).is_err());

    let mut m_ts = manifest.clone();
    m_ts.timestamp_utc = "2099-01-01T00:00:00Z".to_owned();
    assert!(verify_artifact_manifest(&artifact_path, &m_ts, None).is_err());

    let mut m_sha256 = manifest.clone();
    let mut sha_chars: Vec<char> = m_sha256.sha256.chars().collect();
    sha_chars[0] = if sha_chars[0] == 'a' { 'b' } else { 'a' };
    m_sha256.sha256 = sha_chars.into_iter().collect();
    assert!(verify_artifact_manifest(&artifact_path, &m_sha256, None).is_err());

    let mut m_sha384 = manifest.clone();
    let mut sha384_chars: Vec<char> = m_sha384.sha384.chars().collect();
    sha384_chars[0] = if sha384_chars[0] == 'a' { 'b' } else { 'a' };
    m_sha384.sha384 = sha384_chars.into_iter().collect();
    assert!(verify_artifact_manifest(&artifact_path, &m_sha384, None).is_err());

    // D. 1-bit tamper in ML-DSA-87 signature -> fails closed.
    let mut m_sig = manifest.clone();
    let raw_sig = mldsa_signature_from_str(&m_sig.sig_mldsa).expect("decode sig");
    let mut bad_sig_bytes = *raw_sig.as_bytes();
    bad_sig_bytes[100] ^= 0x01;
    m_sig.sig_mldsa = MlDsaSignature::from_bytes(bad_sig_bytes).to_sig_string();
    let bad_sig_manifest_path = dir.path().join("bad-sig.manifest.json");
    write_manifest_file(&bad_sig_manifest_path, &m_sig).expect("write bad sig manifest");
    assert!(verify_artifact_manifest_file(&artifact_path, &bad_sig_manifest_path, None).is_err());

    // E. Injected unknown JSON field -> fails closed via deny_unknown_fields.
    let mut json_val: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("parse raw json");
    json_val
        .as_object_mut()
        .unwrap()
        .insert("evil_extra".to_owned(), serde_json::Value::from(true));
    let injected_path = dir.path().join("injected.manifest.json");
    std::fs::write(
        &injected_path,
        serde_json::to_string_pretty(&json_val).unwrap(),
    )
    .expect("write injected");
    assert!(
        verify_artifact_manifest_file(&artifact_path, &injected_path, None).is_err(),
        "unknown JSON field in manifest must fail closed"
    );

    // F. Library sign_artifact_file round-trip with fresh seed key.
    let direct_sk = MlDsaSecretKey::generate_from_seed(&[0x42u8; 32]);
    let direct_manifest =
        sign_artifact_file(&artifact_path, &direct_sk, None, None).expect("direct sign");
    let direct_report = verify_artifact_manifest(
        &artifact_path,
        &direct_manifest,
        Some(&direct_sk.public_key().to_pub_string()),
    )
    .expect("direct verify");
    assert!(direct_report.verified);
}

// ---------------------------------------------------------------------------
// 3. CLI `keygen --type mldsa` & `--type lms --lms-height 5` E2E Tests
// ---------------------------------------------------------------------------

#[test]
fn cli_keygen_mldsa_and_lms_redacts_secrets_and_loads_into_local_keystore() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_antelope-node");
    let provider_file = dir.path().join("providers.txt");

    // 1. ML-DSA-87 keygen (--json + --provider-out)
    let mldsa_out = Command::new(bin)
        .args([
            "keygen",
            "--type",
            "mldsa",
            "--provider-out",
            provider_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run keygen --type mldsa");
    assert!(
        mldsa_out.status.success(),
        "mldsa keygen failed: {}",
        String::from_utf8_lossy(&mldsa_out.stderr)
    );
    let mldsa_stdout = String::from_utf8(mldsa_out.stdout).expect("utf8 stdout");
    assert!(
        !mldsa_stdout.contains("PVT_MLDSA_") && !mldsa_stdout.contains("private_key"),
        "stdout MUST redact ML-DSA private key when --provider-out is set: {mldsa_stdout}"
    );
    let mldsa_json: serde_json::Value =
        serde_json::from_str(&mldsa_stdout).expect("valid mldsa JSON");
    assert_eq!(mldsa_json["type"], "mldsa");
    let mldsa_pk_str = mldsa_json["public_key"].as_str().expect("mldsa pub");
    let mldsa_pop_str = mldsa_json["proof_of_possession"]
        .as_str()
        .expect("mldsa pop");
    assert!(mldsa_pk_str.starts_with("PUB_MLDSA_"));
    assert!(mldsa_pop_str.starts_with("SIG_MLDSA_"));
    let mldsa_pk: MlDsaPublicKey =
        mldsa_public_key_from_str(mldsa_pk_str).expect("parse PUB_MLDSA_");
    let mldsa_pop: MlDsaSignature =
        mldsa_signature_from_str(mldsa_pop_str).expect("parse SIG_MLDSA_");
    assert!(
        mldsa_verify_pop(&mldsa_pk, &mldsa_pop).expect("verify mldsa pop"),
        "ML-DSA-87 PoP must verify cleanly"
    );

    // 2. LMS H5/W4 keygen (--json + --provider-out)
    let lms_w4_out = Command::new(bin)
        .args([
            "keygen",
            "--type",
            "lms",
            "--lms-height",
            "5",
            "--lms-winternitz",
            "4",
            "--provider-out",
            provider_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run keygen --type lms H5/W4");
    assert!(
        lms_w4_out.status.success(),
        "lms W4 keygen failed: {}",
        String::from_utf8_lossy(&lms_w4_out.stderr)
    );
    let lms_w4_stdout = String::from_utf8(lms_w4_out.stdout).expect("utf8 stdout");
    assert!(
        !lms_w4_stdout.contains("PVT_LMS_") && !lms_w4_stdout.contains("private_key"),
        "stdout MUST redact LMS private key when --provider-out is set: {lms_w4_stdout}"
    );
    let lms_w4_json: serde_json::Value =
        serde_json::from_str(&lms_w4_stdout).expect("valid lms JSON");
    assert_eq!(lms_w4_json["type"], "lms");
    assert_eq!(lms_w4_json["lms_height"], 5);
    assert_eq!(lms_w4_json["lms_winternitz"], 4);
    assert_eq!(lms_w4_json["lms_max_leaves"], 32);
    assert_eq!(lms_w4_json["lms_leaves_remaining"], 31);
    let lms_pk_str = lms_w4_json["public_key"].as_str().expect("lms pub");
    let lms_pop_str = lms_w4_json["proof_of_possession"]
        .as_str()
        .expect("lms pop");
    assert!(lms_pk_str.starts_with("PUB_LMS_"));
    assert!(lms_pop_str.starts_with("SIG_LMS_"));
    let lms_pk = lms_public_key_from_str(lms_pk_str).expect("parse PUB_LMS_");
    let lms_pop = lms_signature_from_str(lms_pop_str).expect("parse SIG_LMS_");
    assert_eq!(lms_pop.leaf_index, 0, "PoP uses leaf q=0");
    assert!(
        lms_verify_pop(&lms_pk, &lms_pop).expect("verify lms pop"),
        "LMS PoP must verify cleanly"
    );

    // 3. LMS H5/W8 keygen (plain-text mode + --provider-out redaction check)
    let lms_w8_out = Command::new(bin)
        .args([
            "keygen",
            "--type",
            "lms",
            "--lms-height",
            "5",
            "--lms-winternitz",
            "8",
            "--provider-out",
            provider_file.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen --type lms H5/W8");
    assert!(
        lms_w8_out.status.success(),
        "lms W8 keygen failed: {}",
        String::from_utf8_lossy(&lms_w8_out.stderr)
    );
    let lms_w8_stdout = String::from_utf8(lms_w8_out.stdout).expect("utf8 stdout");
    assert!(lms_w8_stdout.contains("public_key: PUB_LMS_"));
    assert!(lms_w8_stdout.contains("proof_of_possession: SIG_LMS_"));
    assert!(
        !lms_w8_stdout.contains("PVT_LMS_") && !lms_w8_stdout.contains("private_key:"),
        "plain-text stdout MUST redact LMS private key when --provider-out is set"
    );

    // 4. Classical keygen regression check (`bls`, `k1`, `r1` still work identically).
    for kind in ["bls", "k1", "r1"] {
        let out = Command::new(bin)
            .args([
                "keygen",
                "--type",
                kind,
                "--provider-out",
                provider_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run classical keygen");
        assert!(
            out.status.success(),
            "classical keygen --type {kind} regressed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).expect("utf8");
        assert!(!text.contains("PVT_") && !text.contains("private_key"));
    }

    // 5. Verify ALL written provider entries load cleanly into `LocalKeyStore`, sign digests,
    //    and persisted LMS states start at next_leaf_index == 1 (zero leaf-0 reuse!).
    let contents = std::fs::read_to_string(&provider_file).expect("read provider file");
    let entries =
        parse_signature_provider_lines(&contents).expect("all generated entries parse cleanly");
    assert_eq!(entries.len(), 6);

    let mut store = LocalKeyStore::new();
    for entry in entries {
        store.insert_provider_entry(entry);
    }
    assert_eq!(store.block_key_count(), 5); // mldsa + lms_w4 + lms_w8 + k1 + r1
    assert_eq!(store.finalizer_key_count(), 1); // bls

    // Confirm persisted PVT_LMS_ lines start at leaf 1 (never reusing PoP leaf 0).
    let mut lms_lines_checked = 0usize;
    for line in contents.lines() {
        if let Some((_, rhs)) = line.split_once("=KEY:")
            && rhs.starts_with("PVT_LMS_")
        {
            let state = lms_secret_state_from_str(rhs).expect("restore LMS state from provider");
            assert_eq!(
                state.next_leaf_index(),
                1,
                "persisted PVT_LMS_ must start at leaf 1 after leaf 0 PoP"
            );
            assert_eq!(state.leaves_remaining(), 31);
            lms_lines_checked += 1;
        }
    }
    assert_eq!(lms_lines_checked, 2);

    // Confirm loaded ML-DSA and LMS keys in LocalKeyStore actually sign digests.
    let digest = sha256(b"pqc-stage0-keystore-sign-test");
    let mldsa_wire_pk = mldsa_pk.to_wire();
    let mldsa_sk = store
        .get_block_key(&mldsa_wire_pk)
        .expect("mldsa key present in LocalKeyStore");
    assert!(matches!(mldsa_sk, PrivateKey::MlDsa(_)));
    let mldsa_wire_sig = mldsa_sk.sign_digest(&digest).expect("mldsa sign digest");
    assert!(matches!(
        mldsa_wire_sig,
        antelope_primitives::WireSignature::MlDsa { .. }
    ));

    let lms_wire_pk = lms_pk.to_wire();
    let lms_sk = store
        .get_block_key(&lms_wire_pk)
        .expect("lms key present in LocalKeyStore");
    assert!(matches!(lms_sk, PrivateKey::Lms(_)));
    let lms_wire_sig = lms_sk.sign_digest(&digest).expect("lms sign digest");
    assert!(matches!(
        lms_wire_sig,
        antelope_primitives::WireSignature::Lms { .. }
    ));
}

// ---------------------------------------------------------------------------
// 4. Monitor Prometheus PQ TLS & Finalizer Leaf Metrics Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn monitor_prometheus_exposes_hybrid_pq_tls_and_finalizer_leaf_gauges() {
    let hub = TelemetryHub::new(TelemetryInit {
        network: "pq-devnet".to_owned(),
        chain_id: Checksum256::from_bytes([0x11; 32]),
        backend: "mem",
        engine: "wasmi",
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 1_767_225_600_000,
            blocks_per_round: 12,
        },
        boot_mode_label: "test".to_owned(),
        data_dir: PathBuf::from("unused"),
        state_path: None,
        blocks_dir: PathBuf::from("unused/blocks"),
        fork_db_path: PathBuf::from("unused/fork_db.dat"),
        configured_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        p2p_listen: None,
        monitor_listen: None,
        deep_api_listen: None,
        wormdb_endpoint: None,
        producer_names: Vec::new(),
        finalizer_keys_count: 1,
    });

    // Default snapshot has hybrid PQ TLS active and optional leaf gauges unset.
    let snap0 = hub.snapshot(0, 0, 0);
    assert!(snap0.tls_hybrid_pq_enabled);
    assert!(snap0.finalizer_pq_leaves_remaining.is_none());
    assert!(snap0.finalizer_pq_leaves_max.is_none());
    let prom0 = render_prometheus_metrics(&snap0);
    assert!(prom0.contains("antelope_tls_hybrid_pq_enabled 1"));
    assert!(!prom0.contains("antelope_finalizer_pq_leaves_remaining"));
    assert!(!prom0.contains("antelope_finalizer_pq_leaves_max"));

    // Populate stateful PQ finalizer leaf telemetry and verify live HTTP `/metrics` & `/api/snapshot`.
    hub.set_finalizer_pq_leaves(32_750, 32_768);
    let cfg = MonitorConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        max_connections: 8,
        stream_interval_ms: 500,
    };
    let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
    let bounds: BlockLogBoundsFn = Arc::new(|| (0, 0));
    let handle = MonitorServer::bind(cfg, Arc::clone(&hub), p2p_slot, bounds)
        .await
        .expect("bind monitor server");
    let addr = handle.local_addr();

    let mut s = TcpStream::connect(addr).await.expect("connect /metrics");
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write");
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw).await;
    let prom_http = String::from_utf8_lossy(&raw);
    assert!(prom_http.starts_with("HTTP/1.1 200 OK"));
    assert!(prom_http.contains("antelope_tls_hybrid_pq_enabled 1"));
    assert!(prom_http.contains("antelope_finalizer_pq_leaves_remaining 32750"));
    assert!(prom_http.contains("antelope_finalizer_pq_leaves_max 32768"));

    let mut s2 = TcpStream::connect(addr)
        .await
        .expect("connect /api/snapshot");
    s2.write_all(b"GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write");
    let mut raw2 = Vec::new();
    let _ = s2.read_to_end(&mut raw2).await;
    let json_http = String::from_utf8_lossy(&raw2);
    let (_, body) = json_http.split_once("\r\n\r\n").expect("split http");
    let val: serde_json::Value = serde_json::from_str(body).expect("valid snapshot json");
    assert_eq!(val["tls_hybrid_pq_enabled"], true);
    assert_eq!(val["finalizer_pq_leaves_remaining"], 32_750);
    assert_eq!(val["finalizer_pq_leaves_max"], 32_768);

    // Toggle hybrid PQ TLS gauge to disabled and confirm 0 output.
    hub.set_tls_hybrid_pq_enabled(false);
    hub.clear_finalizer_pq_leaves();
    let prom1 = render_prometheus_metrics(&hub.snapshot(0, 0, 0));
    assert!(prom1.contains("antelope_tls_hybrid_pq_enabled 0"));
    assert!(!prom1.contains("antelope_finalizer_pq_leaves_remaining"));

    handle.wait_stopped().await;
}

//! Mutually authenticated, forward-secret encrypted TCP peer transport for networked
//! `antelope-mpc` committee nodes (`AMPC01`).
//!
//! Security properties (mirroring `[ha_mesh]` with zero `unsafe` code):
//! 1. Static pinned Ed25519 peer identities (`MeshIdentityPublic` allowlist) prevent MITM and
//!    unauthorized peers from joining any DKG, refresh, OT, or signing round.
//! 2. Per-connection ephemeral X25519 Diffie-Hellman (`MeshEphemeralKeyPair`) provides forward
//!    secrecy for every peer-to-peer share delivery and OT exchange.
//! 3. `±30s` timestamp window + random 32-byte nonces + transcript-bound `HKDF-SHA256` key
//!    derivation prevent handshake replay.
//! 4. Directional `ChaCha20-Poly1305` AEAD with strictly monotonic `u64` nonces and frame-counter
//!    AAD authenticates and encrypts every message up to `8 MiB`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use antelope_crypto::{
    MESH_SIGNATURE_LEN, MESH_X25519_LEN, MeshEphemeralKeyPair, MeshIdentityPublic,
    MeshIdentitySecret, sha256,
};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{MpcError, MpcResult};

/// 6-byte wire magic & version (`Antelope MPC v01`).
pub const MPC_P2P_MAGIC: &[u8; 6] = b"AMPC01";
/// Maximum encrypted frame payload (`8 MiB` — comfortably fits 64x16 OT matrices).
pub const MAX_PEER_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Anti-replay handshake clock skew window (`30 seconds`).
pub const MAX_HANDSHAKE_SKEW_MS: u64 = 30_000;
/// Peer socket I/O timeout (`15 seconds`).
pub const PEER_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded TCP connect timeout for standard peer RPC rounds (`2 seconds`).
pub const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Fast TCP connect timeout for peer liveness probes and block-sync fan-out (`350 ms`).
pub const PEER_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(350);

const CLIENT_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v1-client-hello";
const SERVER_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v1-server-hello";
const C2S_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v1-aead-c2s";
const S2C_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v1-aead-s2c";

struct AeadKeyLen;
impl KeyType for AeadKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Authenticated, encrypted bidirectional peer channel with directional `ChaCha20-Poly1305` keys.
pub struct EncryptedPeerStream {
    /// Verified remote participant ID (`1..=n`).
    pub peer_id: u16,
    stream: TcpStream,
    tx_key: LessSafeKey,
    rx_key: LessSafeKey,
    tx_counter: u64,
    rx_counter: u64,
}

impl EncryptedPeerStream {
    /// Connects to `addr`, authenticates against `expected_peer_id` + `expected_peer_pk`, and
    /// establishes forward-secret `ChaCha20-Poly1305` session keys using [`PEER_CONNECT_TIMEOUT`].
    pub fn connect(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
    ) -> MpcResult<Self> {
        Self::connect_with_timeout(
            addr,
            cluster_id,
            my_id,
            my_secret,
            expected_peer_id,
            expected_peer_pk,
            PEER_CONNECT_TIMEOUT,
        )
    }

    /// Connects to `addr` with an explicit TCP `connect_timeout`, authenticates against
    /// `expected_peer_id` + `expected_peer_pk`, and establishes forward-secret `ChaCha20-Poly1305`
    /// session keys.
    pub fn connect_with_timeout(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
        connect_timeout: Duration,
    ) -> MpcResult<Self> {
        let sock_addrs: Vec<_> = addr
            .to_socket_addrs()
            .map_err(|e| {
                MpcError::Protocol(format!("peer {expected_peer_id} resolve {addr}: {e}"))
            })?
            .collect();
        if sock_addrs.is_empty() {
            return Err(MpcError::Protocol(format!(
                "peer {expected_peer_id} resolve {addr}: no socket addresses"
            )));
        }
        let mut last_err = None;
        let mut stream_opt = None;
        for sa in sock_addrs {
            match TcpStream::connect_timeout(&sa, connect_timeout) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = stream_opt.ok_or_else(|| {
            MpcError::Protocol(format!(
                "peer {expected_peer_id} connect {addr}: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "connect failed".into())
            ))
        })?;
        configure_stream(&stream)?;

        let cluster_hash = sha256(cluster_id.as_bytes());
        let eph = MeshEphemeralKeyPair::generate();
        let mut client_nonce = [0u8; 32];
        getrandom::fill(&mut client_nonce).map_err(|e| MpcError::Rng(e.to_string()))?;
        let ts_ms = now_unix_ms();

        // Client hello: MAGIC(6) || cluster_hash(32) || my_id(2) || eph_pub(32) || nonce(32) || ts_ms(8) || sig(64) = 176 bytes.
        let mut body = Vec::with_capacity(112);
        body.extend_from_slice(MPC_P2P_MAGIC);
        body.extend_from_slice(cluster_hash.as_bytes());
        body.extend_from_slice(&my_id.to_be_bytes());
        body.extend_from_slice(eph.public_bytes());
        body.extend_from_slice(&client_nonce);
        body.extend_from_slice(&ts_ms.to_be_bytes());
        let mut sign_input = Vec::with_capacity(CLIENT_HELLO_DST.len() + body.len());
        sign_input.extend_from_slice(CLIENT_HELLO_DST);
        sign_input.extend_from_slice(&body);
        let sig = my_secret.sign(&sign_input);

        let mut client_hello = Vec::with_capacity(176);
        client_hello.extend_from_slice(&body);
        client_hello.extend_from_slice(&sig);
        stream
            .write_all(&client_hello)
            .map_err(|e| MpcError::Protocol(format!("write client hello: {e}")))?;
        stream
            .flush()
            .map_err(|e| MpcError::Protocol(format!("flush client hello: {e}")))?;

        // Server hello: MAGIC(6) || server_id(2) || eph_pub(32) || nonce(32) || ts_ms(8) || sig(64) = 144 bytes.
        let mut server_hello = [0u8; 144];
        stream.read_exact(&mut server_hello).map_err(|e| {
            MpcError::Protocol(format!("read server hello from {expected_peer_id}: {e}"))
        })?;
        if &server_hello[..6] != MPC_P2P_MAGIC {
            return Err(MpcError::Protocol("invalid server hello magic".into()));
        }
        let server_id = u16::from_be_bytes([server_hello[6], server_hello[7]]);
        if server_id != expected_peer_id {
            return Err(MpcError::Verification(format!(
                "peer identity mismatch: expected {expected_peer_id}, got {server_id}"
            )));
        }
        let mut server_eph = [0u8; MESH_X25519_LEN];
        server_eph.copy_from_slice(&server_hello[8..40]);
        let server_ts = u64::from_be_bytes(server_hello[72..80].try_into().expect("8 bytes"));
        check_skew(server_ts)?;
        let mut server_sig = [0u8; MESH_SIGNATURE_LEN];
        server_sig.copy_from_slice(&server_hello[80..144]);

        let client_hello_hash = sha256(&client_hello);
        let mut verify_input = Vec::with_capacity(SERVER_HELLO_DST.len() + 32 + 80);
        verify_input.extend_from_slice(SERVER_HELLO_DST);
        verify_input.extend_from_slice(client_hello_hash.as_bytes());
        verify_input.extend_from_slice(&server_hello[..80]);
        expected_peer_pk
            .verify(&verify_input, &server_sig)
            .map_err(|e| MpcError::Verification(format!("server hello Ed25519 verify: {e}")))?;

        let mut shared = eph
            .diffie_hellman(&server_eph)
            .map_err(|e| MpcError::Verification(format!("X25519 DH failed: {e}")))?;
        let (c2s, s2c) = derive_session_keys(&shared, &client_hello, &server_hello)?;
        shared.zeroize();

        Ok(Self {
            peer_id: server_id,
            stream,
            tx_key: c2s,
            rx_key: s2c,
            tx_counter: 0,
            rx_counter: 0,
        })
    }

    /// Accepts an inbound peer TCP connection, authenticates the remote peer against the pinned
    /// `allowlist`, and completes the forward-secret X25519 handshake.
    pub fn accept(
        mut stream: TcpStream,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        allowlist: &BTreeMap<u16, MeshIdentityPublic>,
    ) -> MpcResult<Self> {
        configure_stream(&stream)?;

        let mut client_hello = [0u8; 176];
        stream
            .read_exact(&mut client_hello)
            .map_err(|e| MpcError::Protocol(format!("read client hello: {e}")))?;
        if &client_hello[..6] != MPC_P2P_MAGIC {
            return Err(MpcError::Protocol("invalid client hello magic".into()));
        }
        let expected_cluster_hash = sha256(cluster_id.as_bytes());
        if &client_hello[6..38] != expected_cluster_hash.as_bytes() {
            return Err(MpcError::Verification(
                "peer cluster_id mismatch during handshake".into(),
            ));
        }
        let client_id = u16::from_be_bytes([client_hello[38], client_hello[39]]);
        let client_pk = allowlist.get(&client_id).ok_or_else(|| {
            MpcError::Verification(format!("unauthorized peer participant_id {client_id}"))
        })?;
        let mut client_eph = [0u8; MESH_X25519_LEN];
        client_eph.copy_from_slice(&client_hello[40..72]);
        let client_ts = u64::from_be_bytes(client_hello[104..112].try_into().expect("8 bytes"));
        check_skew(client_ts)?;
        let mut client_sig = [0u8; MESH_SIGNATURE_LEN];
        client_sig.copy_from_slice(&client_hello[112..176]);

        let mut verify_input = Vec::with_capacity(CLIENT_HELLO_DST.len() + 112);
        verify_input.extend_from_slice(CLIENT_HELLO_DST);
        verify_input.extend_from_slice(&client_hello[..112]);
        client_pk
            .verify(&verify_input, &client_sig)
            .map_err(|e| MpcError::Verification(format!("client hello Ed25519 verify: {e}")))?;

        let eph = MeshEphemeralKeyPair::generate();
        let mut server_nonce = [0u8; 32];
        getrandom::fill(&mut server_nonce).map_err(|e| MpcError::Rng(e.to_string()))?;
        let ts_ms = now_unix_ms();

        let mut body = Vec::with_capacity(80);
        body.extend_from_slice(MPC_P2P_MAGIC);
        body.extend_from_slice(&my_id.to_be_bytes());
        body.extend_from_slice(eph.public_bytes());
        body.extend_from_slice(&server_nonce);
        body.extend_from_slice(&ts_ms.to_be_bytes());

        let client_hello_hash = sha256(&client_hello);
        let mut sign_input = Vec::with_capacity(SERVER_HELLO_DST.len() + 32 + 80);
        sign_input.extend_from_slice(SERVER_HELLO_DST);
        sign_input.extend_from_slice(client_hello_hash.as_bytes());
        sign_input.extend_from_slice(&body);
        let sig = my_secret.sign(&sign_input);

        let mut server_hello = Vec::with_capacity(144);
        server_hello.extend_from_slice(&body);
        server_hello.extend_from_slice(&sig);
        stream
            .write_all(&server_hello)
            .map_err(|e| MpcError::Protocol(format!("write server hello: {e}")))?;
        stream
            .flush()
            .map_err(|e| MpcError::Protocol(format!("flush server hello: {e}")))?;

        let mut shared = eph
            .diffie_hellman(&client_eph)
            .map_err(|e| MpcError::Verification(format!("X25519 DH failed: {e}")))?;
        let (c2s, s2c) = derive_session_keys(&shared, &client_hello, &server_hello)?;
        shared.zeroize();

        Ok(Self {
            peer_id: client_id,
            stream,
            tx_key: s2c,
            rx_key: c2s,
            tx_counter: 0,
            rx_counter: 0,
        })
    }

    /// Encrypts, authenticates, and writes one JSON-serialized message.
    pub fn write_json<T: Serialize>(&mut self, msg: &T) -> MpcResult<()> {
        let mut plain = serde_json::to_vec(msg)
            .map_err(|e| MpcError::Encoding(format!("serialize peer frame: {e}")))?;
        let res = self.write_frame(&plain);
        plain.zeroize();
        res
    }

    /// Reads, decrypts, and deserializes one JSON message.
    pub fn read_json<T: for<'de> Deserialize<'de>>(&mut self) -> MpcResult<T> {
        let mut plain = self.read_frame()?;
        let res = serde_json::from_slice(&plain)
            .map_err(|e| MpcError::Encoding(format!("deserialize peer frame: {e}")));
        plain.zeroize();
        res
    }

    /// Encrypts and sends a length-prefixed AEAD frame.
    pub fn write_frame(&mut self, plaintext: &[u8]) -> MpcResult<()> {
        if self.tx_counter == u64::MAX {
            return Err(MpcError::Protocol("peer tx nonce counter exhausted".into()));
        }
        if plaintext.len() > MAX_PEER_FRAME_BYTES - CHACHA20_POLY1305.tag_len() {
            return Err(MpcError::Protocol(format!(
                "peer tx payload exceeds limit ({} bytes)",
                plaintext.len()
            )));
        }
        let seq = self.tx_counter;
        self.tx_counter += 1;
        let mut buf = Vec::with_capacity(plaintext.len() + CHACHA20_POLY1305.tag_len());
        buf.extend_from_slice(plaintext);
        self.tx_key
            .seal_in_place_append_tag(make_nonce(seq), Aad::from(seq.to_le_bytes()), &mut buf)
            .map_err(|_| MpcError::Protocol("peer AEAD seal failed".into()))?;
        let len_u32 = u32::try_from(buf.len())
            .map_err(|_| MpcError::Protocol("frame length overflow".into()))?;
        self.stream
            .write_all(&len_u32.to_le_bytes())
            .map_err(|e| MpcError::Protocol(format!("peer write len: {e}")))?;
        self.stream
            .write_all(&buf)
            .map_err(|e| MpcError::Protocol(format!("peer write body: {e}")))?;
        self.stream
            .flush()
            .map_err(|e| MpcError::Protocol(format!("peer flush: {e}")))?;
        Ok(())
    }

    /// Reads, decrypts, and authenticates the next AEAD frame.
    pub fn read_frame(&mut self) -> MpcResult<Vec<u8>> {
        if self.rx_counter == u64::MAX {
            return Err(MpcError::Protocol("peer rx nonce counter exhausted".into()));
        }
        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|e| MpcError::Protocol(format!("peer read len: {e}")))?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < CHACHA20_POLY1305.tag_len() || ct_len > MAX_PEER_FRAME_BYTES {
            return Err(MpcError::Protocol(format!(
                "peer rx frame length out of bounds: {ct_len}"
            )));
        }
        let mut buf = vec![0u8; ct_len];
        self.stream
            .read_exact(&mut buf)
            .map_err(|e| MpcError::Protocol(format!("peer read body: {e}")))?;
        let seq = self.rx_counter;
        self.rx_counter += 1;
        let plain_len = self
            .rx_key
            .open_in_place(make_nonce(seq), Aad::from(seq.to_le_bytes()), &mut buf)
            .map_err(|_| {
                MpcError::Verification(format!("peer AEAD authentication failed on frame {seq}"))
            })?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

fn configure_stream(stream: &TcpStream) -> MpcResult<()> {
    stream
        .set_nonblocking(false)
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    stream
        .set_read_timeout(Some(PEER_IO_TIMEOUT))
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    stream
        .set_write_timeout(Some(PEER_IO_TIMEOUT))
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    let _ = stream.set_nodelay(true);
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn check_skew(peer_ts_ms: u64) -> MpcResult<()> {
    let now = now_unix_ms();
    if now.abs_diff(peer_ts_ms) > MAX_HANDSHAKE_SKEW_MS {
        return Err(MpcError::Verification(format!(
            "peer handshake timestamp skew {} ms exceeds {MAX_HANDSHAKE_SKEW_MS} ms",
            now.abs_diff(peer_ts_ms)
        )));
    }
    Ok(())
}

fn make_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

fn derive_session_keys(
    shared_secret: &[u8; 32],
    client_hello: &[u8],
    server_hello: &[u8],
) -> MpcResult<(LessSafeKey, LessSafeKey)> {
    let mut transcript = Vec::with_capacity(client_hello.len() + server_hello.len());
    transcript.extend_from_slice(client_hello);
    transcript.extend_from_slice(server_hello);
    let transcript_hash = sha256(&transcript);

    let salt = Salt::new(HKDF_SHA256, transcript_hash.as_bytes());
    let prk = salt.extract(shared_secret);

    let mut c2s_raw = [0u8; 32];
    prk.expand(&[C2S_KEY_INFO], AeadKeyLen)
        .map_err(|_| MpcError::Protocol("HKDF expand c2s failed".into()))?
        .fill(&mut c2s_raw)
        .map_err(|_| MpcError::Protocol("HKDF fill c2s failed".into()))?;
    let c2s_unbound = UnboundKey::new(&CHACHA20_POLY1305, &c2s_raw)
        .map_err(|_| MpcError::Protocol("c2s AEAD key init failed".into()))?;
    c2s_raw.zeroize();

    let mut s2c_raw = [0u8; 32];
    prk.expand(&[S2C_KEY_INFO], AeadKeyLen)
        .map_err(|_| MpcError::Protocol("HKDF expand s2c failed".into()))?
        .fill(&mut s2c_raw)
        .map_err(|_| MpcError::Protocol("HKDF fill s2c failed".into()))?;
    let s2c_unbound = UnboundKey::new(&CHACHA20_POLY1305, &s2c_raw)
        .map_err(|_| MpcError::Protocol("s2c AEAD key init failed".into()))?;
    s2c_raw.zeroize();

    Ok((LessSafeKey::new(c2s_unbound), LessSafeKey::new(s2c_unbound)))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn authenticated_peer_channel_encrypts_and_rejects_unknown_peer() {
        let sk1 = MeshIdentitySecret::generate().unwrap();
        let pk1 = sk1.public_key();
        let sk2 = MeshIdentitySecret::generate().unwrap();
        let pk2 = sk2.public_key();
        let sk_rogue = MeshIdentitySecret::generate().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let mut allowlist = BTreeMap::new();
        allowlist.insert(1, pk1);
        let sk2_srv = sk2.clone();
        let srv = thread::spawn(move || {
            // 1. Honest peer 1 succeeds.
            let (s1, _) = listener.accept().unwrap();
            let mut ch =
                EncryptedPeerStream::accept(s1, "cluster-a", 2, &sk2_srv, &allowlist).unwrap();
            assert_eq!(ch.peer_id, 1);
            let req: String = ch.read_json().unwrap();
            assert_eq!(req, "hello encrypted mpc");
            ch.write_json(&"ack".to_owned()).unwrap();

            // 2. Rogue peer pretending to be 1 fails Ed25519 verification.
            let (s2, _) = listener.accept().unwrap();
            assert!(EncryptedPeerStream::accept(s2, "cluster-a", 2, &sk2_srv, &allowlist).is_err());
        });

        let mut ch = EncryptedPeerStream::connect(&addr, "cluster-a", 1, &sk1, 2, &pk2).unwrap();
        ch.write_json(&"hello encrypted mpc".to_owned()).unwrap();
        let reply: String = ch.read_json().unwrap();
        assert_eq!(reply, "ack");

        // Rogue client rejected.
        assert!(EncryptedPeerStream::connect(&addr, "cluster-a", 1, &sk_rogue, 2, &pk2).is_err());
        srv.join().unwrap();
    }
}

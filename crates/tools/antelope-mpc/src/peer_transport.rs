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
    MeshIdentitySecret, X25519_MLKEM768_CLIENT_SHARE_LEN, X25519_MLKEM768_SERVER_SHARE_LEN,
    X25519MlKem768KeyPair, sha256, x25519_mlkem768_encapsulate,
};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{MpcError, MpcResult};

/// 6-byte wire magic & version (`Antelope MPC v01` — classical X25519).
pub const MPC_P2P_MAGIC: &[u8; 6] = b"AMPC01";
/// 6-byte wire magic & version (`Antelope MPC v02` — hybrid `X25519MLKEM768` post-quantum).
pub const MPC_P2P_MAGIC_PQ: &[u8; 6] = b"AMPC02";
/// Maximum encrypted frame payload (`8 MiB` — comfortably fits 64x16 OT matrices).
pub const MAX_PEER_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Anti-replay handshake clock skew window (`30 seconds`).
pub const MAX_HANDSHAKE_SKEW_MS: u64 = 30_000;
/// Default peer socket I/O timeout for standard RPC rounds (`60 seconds`).
pub const PEER_IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Default peer socket I/O timeout for heavy interactive ceremonies (`dkg`, `triples`, `refresh`,
/// `reshare`) across high-latency WAN links (`300 seconds`).
pub const CEREMONY_IO_TIMEOUT: Duration = Duration::from_secs(300);
/// Bounded TCP connect timeout for standard peer RPC rounds (`15 seconds`, resilient across
/// intercontinental WAN links).
pub const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Fast TCP connect timeout for peer liveness probes and block-sync fan-out (`350 ms`).
pub const PEER_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(350);
/// Maximum TCP connect attempts per peer RPC on transient WAN errors (`TimedOut`,
/// `ConnectionReset`, `WouldBlock`).
pub const PEER_CONNECT_MAX_ATTEMPTS: usize = 3;
/// Backoff delays between transient TCP connect retries (`500 ms`, then `1500 ms`).
const PEER_CONNECT_RETRY_BACKOFFS: [Duration; 2] =
    [Duration::from_millis(500), Duration::from_millis(1_500)];

const CLIENT_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v1-client-hello";
const SERVER_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v1-server-hello";
const C2S_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v1-aead-c2s";
const S2C_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v1-aead-s2c";

const PQ_CLIENT_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v2-pq-client-hello";
const PQ_SERVER_HELLO_DST: &[u8] = b"antelope-mpc-p2p-v2-pq-server-hello";
const C2S_PQ_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v2-pq-aead-c2s";
const S2C_PQ_KEY_INFO: &[u8] = b"antelope-mpc-p2p-v2-pq-aead-s2c";

// AMPC02 fixed wire sizes:
// Client hello: MAGIC(6) || cluster_hash(32) || my_id(2) || client_share(1216) || nonce(32) || ts_ms(8) || sig(64) = 1360 bytes.
const PQ_CLIENT_BODY_LEN: usize = 6 + 32 + 2 + X25519_MLKEM768_CLIENT_SHARE_LEN + 32 + 8;
const PQ_CLIENT_HELLO_LEN: usize = PQ_CLIENT_BODY_LEN + MESH_SIGNATURE_LEN;
// Server hello: MAGIC(6) || server_id(2) || server_share(1120) || nonce(32) || ts_ms(8) || sig(64) = 1232 bytes.
const PQ_SERVER_BODY_LEN: usize = 6 + 2 + X25519_MLKEM768_SERVER_SHARE_LEN + 32 + 8;
const PQ_SERVER_HELLO_LEN: usize = PQ_SERVER_BODY_LEN + MESH_SIGNATURE_LEN;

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
    hybrid_pq: bool,
}

impl EncryptedPeerStream {
    /// Returns `true` iff this peer session negotiated **`AMPC02`** hybrid post-quantum
    /// (`X25519MLKEM768`) forward-secret key exchange.
    #[must_use]
    pub const fn is_hybrid_pq(&self) -> bool {
        self.hybrid_pq
    }

    /// Updates both read and write socket timeouts on this encrypted peer stream.
    pub fn set_io_timeout(&mut self, timeout: Duration) -> MpcResult<()> {
        let timeout = timeout.max(Duration::from_secs(1));
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| MpcError::Protocol(format!("set peer read timeout: {e}")))?;
        self.stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| MpcError::Protocol(format!("set peer write timeout: {e}")))?;
        Ok(())
    }

    /// Connects to `addr` using **`AMPC02`** hybrid post-quantum (`X25519MLKEM768` + pinned
    /// Ed25519) key exchange with [`PEER_CONNECT_TIMEOUT`] and [`PEER_IO_TIMEOUT`].
    pub fn connect_pq(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
    ) -> MpcResult<Self> {
        Self::connect_pq_with_timeouts(
            addr,
            cluster_id,
            my_id,
            my_secret,
            expected_peer_id,
            expected_peer_pk,
            PEER_CONNECT_TIMEOUT,
            PEER_IO_TIMEOUT,
        )
    }

    /// Connects to `addr` using **`AMPC02`** hybrid post-quantum (`X25519MLKEM768` + pinned
    /// Ed25519) key exchange with an explicit TCP `connect_timeout` and default [`PEER_IO_TIMEOUT`].
    pub fn connect_pq_with_timeout(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
        connect_timeout: Duration,
    ) -> MpcResult<Self> {
        Self::connect_pq_with_timeouts(
            addr,
            cluster_id,
            my_id,
            my_secret,
            expected_peer_id,
            expected_peer_pk,
            connect_timeout,
            PEER_IO_TIMEOUT,
        )
    }

    /// Connects to `addr` using **`AMPC02`** hybrid post-quantum (`X25519MLKEM768` + pinned
    /// Ed25519) key exchange with explicit TCP `connect_timeout` and socket read/write `io_timeout`.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_pq_with_timeouts(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> MpcResult<Self> {
        let mut stream =
            connect_tcp_with_timeouts(addr, expected_peer_id, connect_timeout, io_timeout)?;

        let cluster_hash = sha256(cluster_id.as_bytes());
        let eph = X25519MlKem768KeyPair::generate();
        let mut client_nonce = [0u8; 32];
        getrandom::fill(&mut client_nonce).map_err(|e| MpcError::Rng(e.to_string()))?;
        let ts_ms = now_unix_ms();

        let mut body = Vec::with_capacity(PQ_CLIENT_BODY_LEN);
        body.extend_from_slice(MPC_P2P_MAGIC_PQ);
        body.extend_from_slice(cluster_hash.as_bytes());
        body.extend_from_slice(&my_id.to_be_bytes());
        body.extend_from_slice(eph.client_share());
        body.extend_from_slice(&client_nonce);
        body.extend_from_slice(&ts_ms.to_be_bytes());
        debug_assert_eq!(body.len(), PQ_CLIENT_BODY_LEN);

        let mut sign_input = Vec::with_capacity(PQ_CLIENT_HELLO_DST.len() + body.len());
        sign_input.extend_from_slice(PQ_CLIENT_HELLO_DST);
        sign_input.extend_from_slice(&body);
        let sig = my_secret.sign(&sign_input);

        let mut client_hello = Vec::with_capacity(PQ_CLIENT_HELLO_LEN);
        client_hello.extend_from_slice(&body);
        client_hello.extend_from_slice(&sig);
        stream
            .write_all(&client_hello)
            .map_err(|e| MpcError::Protocol(format!("write AMPC02 client hello: {e}")))?;
        stream
            .flush()
            .map_err(|e| MpcError::Protocol(format!("flush AMPC02 client hello: {e}")))?;

        let mut server_hello = vec![0u8; PQ_SERVER_HELLO_LEN];
        stream.read_exact(&mut server_hello).map_err(|e| {
            MpcError::Protocol(format!(
                "read AMPC02 server hello from {expected_peer_id}: {e}"
            ))
        })?;
        if &server_hello[..6] != MPC_P2P_MAGIC_PQ {
            return Err(MpcError::Protocol(
                "invalid AMPC02 server hello magic".into(),
            ));
        }
        let server_id = u16::from_be_bytes([server_hello[6], server_hello[7]]);
        if server_id != expected_peer_id {
            return Err(MpcError::Verification(format!(
                "peer identity mismatch: expected {expected_peer_id}, got {server_id}"
            )));
        }
        let share_end = 8 + X25519_MLKEM768_SERVER_SHARE_LEN;
        let server_share = &server_hello[8..share_end];
        let ts_start = share_end + 32;
        let server_ts = u64::from_be_bytes(
            server_hello[ts_start..ts_start + 8]
                .try_into()
                .expect("8 bytes"),
        );
        check_skew(server_ts)?;
        let mut server_sig = [0u8; MESH_SIGNATURE_LEN];
        server_sig.copy_from_slice(&server_hello[PQ_SERVER_BODY_LEN..PQ_SERVER_HELLO_LEN]);

        let client_hello_hash = sha256(&client_hello);
        let mut verify_input =
            Vec::with_capacity(PQ_SERVER_HELLO_DST.len() + 32 + PQ_SERVER_BODY_LEN);
        verify_input.extend_from_slice(PQ_SERVER_HELLO_DST);
        verify_input.extend_from_slice(client_hello_hash.as_bytes());
        verify_input.extend_from_slice(&server_hello[..PQ_SERVER_BODY_LEN]);
        expected_peer_pk
            .verify(&verify_input, &server_sig)
            .map_err(|e| {
                MpcError::Verification(format!("AMPC02 server hello Ed25519 verify: {e}"))
            })?;

        let shared = eph.decapsulate(server_share).map_err(|e| {
            MpcError::Verification(format!("AMPC02 X25519MLKEM768 decapsulation failed: {e}"))
        })?;
        let (c2s, s2c) = derive_session_keys(
            shared.as_bytes(),
            &client_hello,
            &server_hello,
            C2S_PQ_KEY_INFO,
            S2C_PQ_KEY_INFO,
        )?;
        drop(shared);

        Ok(Self {
            peer_id: server_id,
            stream,
            tx_key: c2s,
            rx_key: s2c,
            tx_counter: 0,
            rx_counter: 0,
            hybrid_pq: true,
        })
    }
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

    /// Connects to `addr` with an explicit TCP `connect_timeout` and default [`PEER_IO_TIMEOUT`],
    /// authenticates against `expected_peer_id` + `expected_peer_pk`, and establishes
    /// forward-secret `ChaCha20-Poly1305` session keys.
    pub fn connect_with_timeout(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
        connect_timeout: Duration,
    ) -> MpcResult<Self> {
        Self::connect_with_timeouts(
            addr,
            cluster_id,
            my_id,
            my_secret,
            expected_peer_id,
            expected_peer_pk,
            connect_timeout,
            PEER_IO_TIMEOUT,
        )
    }

    /// Connects to `addr` with explicit TCP `connect_timeout` and socket read/write `io_timeout`,
    /// authenticates against `expected_peer_id` + `expected_peer_pk`, and establishes
    /// forward-secret `ChaCha20-Poly1305` session keys.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_timeouts(
        addr: &str,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        expected_peer_id: u16,
        expected_peer_pk: &MeshIdentityPublic,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> MpcResult<Self> {
        let mut stream =
            connect_tcp_with_timeouts(addr, expected_peer_id, connect_timeout, io_timeout)?;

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
        let (c2s, s2c) = derive_session_keys(
            &shared,
            &client_hello,
            &server_hello,
            C2S_KEY_INFO,
            S2C_KEY_INFO,
        )?;
        shared.zeroize();

        Ok(Self {
            peer_id: server_id,
            stream,
            tx_key: c2s,
            rx_key: s2c,
            tx_counter: 0,
            rx_counter: 0,
            hybrid_pq: false,
        })
    }

    /// Accepts an inbound peer TCP connection using [`PEER_IO_TIMEOUT`], authenticates the remote
    /// peer against the pinned `allowlist`, and transparently auto-negotiates either **`AMPC02`**
    /// (hybrid post-quantum `X25519MLKEM768`) or **`AMPC01`** (classical X25519) forward-secret
    /// handshakes.
    pub fn accept(
        stream: TcpStream,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        allowlist: &BTreeMap<u16, MeshIdentityPublic>,
    ) -> MpcResult<Self> {
        Self::accept_with_io_timeout(
            stream,
            cluster_id,
            my_id,
            my_secret,
            allowlist,
            PEER_IO_TIMEOUT,
        )
    }

    /// Accepts an inbound peer TCP connection with an explicit socket read/write `io_timeout`,
    /// authenticates the remote peer against the pinned `allowlist`, and transparently
    /// auto-negotiates either **`AMPC02`** or **`AMPC01`**.
    pub fn accept_with_io_timeout(
        mut stream: TcpStream,
        cluster_id: &str,
        my_id: u16,
        my_secret: &MeshIdentitySecret,
        allowlist: &BTreeMap<u16, MeshIdentityPublic>,
        io_timeout: Duration,
    ) -> MpcResult<Self> {
        configure_stream(&stream, io_timeout)?;

        let mut magic = [0u8; 6];
        stream
            .read_exact(&mut magic)
            .map_err(|e| MpcError::Protocol(format!("read client hello magic: {e}")))?;

        if &magic == MPC_P2P_MAGIC_PQ {
            let mut client_hello = vec![0u8; PQ_CLIENT_HELLO_LEN];
            client_hello[..6].copy_from_slice(&magic);
            stream
                .read_exact(&mut client_hello[6..])
                .map_err(|e| MpcError::Protocol(format!("read AMPC02 client hello: {e}")))?;

            let expected_cluster_hash = sha256(cluster_id.as_bytes());
            if &client_hello[6..38] != expected_cluster_hash.as_bytes() {
                return Err(MpcError::Verification(
                    "peer cluster_id mismatch during AMPC02 handshake".into(),
                ));
            }
            let client_id = u16::from_be_bytes([client_hello[38], client_hello[39]]);
            let client_pk = allowlist.get(&client_id).ok_or_else(|| {
                MpcError::Verification(format!("unauthorized peer participant_id {client_id}"))
            })?;
            let share_end = 40 + X25519_MLKEM768_CLIENT_SHARE_LEN;
            let client_share = &client_hello[40..share_end];
            let ts_start = share_end + 32;
            let client_ts = u64::from_be_bytes(
                client_hello[ts_start..ts_start + 8]
                    .try_into()
                    .expect("8 bytes"),
            );
            check_skew(client_ts)?;
            let mut client_sig = [0u8; MESH_SIGNATURE_LEN];
            client_sig.copy_from_slice(&client_hello[PQ_CLIENT_BODY_LEN..PQ_CLIENT_HELLO_LEN]);

            let mut verify_input =
                Vec::with_capacity(PQ_CLIENT_HELLO_DST.len() + PQ_CLIENT_BODY_LEN);
            verify_input.extend_from_slice(PQ_CLIENT_HELLO_DST);
            verify_input.extend_from_slice(&client_hello[..PQ_CLIENT_BODY_LEN]);
            client_pk.verify(&verify_input, &client_sig).map_err(|e| {
                MpcError::Verification(format!("AMPC02 client hello Ed25519 verify: {e}"))
            })?;

            let (server_share, shared) =
                x25519_mlkem768_encapsulate(client_share).map_err(|e| {
                    MpcError::Verification(format!("AMPC02 X25519MLKEM768 encapsulate failed: {e}"))
                })?;
            let mut server_nonce = [0u8; 32];
            getrandom::fill(&mut server_nonce).map_err(|e| MpcError::Rng(e.to_string()))?;
            let ts_ms = now_unix_ms();

            let mut body = Vec::with_capacity(PQ_SERVER_BODY_LEN);
            body.extend_from_slice(MPC_P2P_MAGIC_PQ);
            body.extend_from_slice(&my_id.to_be_bytes());
            body.extend_from_slice(server_share.as_slice());
            body.extend_from_slice(&server_nonce);
            body.extend_from_slice(&ts_ms.to_be_bytes());
            debug_assert_eq!(body.len(), PQ_SERVER_BODY_LEN);

            let client_hello_hash = sha256(&client_hello);
            let mut sign_input =
                Vec::with_capacity(PQ_SERVER_HELLO_DST.len() + 32 + PQ_SERVER_BODY_LEN);
            sign_input.extend_from_slice(PQ_SERVER_HELLO_DST);
            sign_input.extend_from_slice(client_hello_hash.as_bytes());
            sign_input.extend_from_slice(&body);
            let sig = my_secret.sign(&sign_input);

            let mut server_hello = Vec::with_capacity(PQ_SERVER_HELLO_LEN);
            server_hello.extend_from_slice(&body);
            server_hello.extend_from_slice(&sig);
            stream
                .write_all(&server_hello)
                .map_err(|e| MpcError::Protocol(format!("write AMPC02 server hello: {e}")))?;
            stream
                .flush()
                .map_err(|e| MpcError::Protocol(format!("flush AMPC02 server hello: {e}")))?;

            let (c2s, s2c) = derive_session_keys(
                shared.as_bytes(),
                &client_hello,
                &server_hello,
                C2S_PQ_KEY_INFO,
                S2C_PQ_KEY_INFO,
            )?;
            drop(shared);

            return Ok(Self {
                peer_id: client_id,
                stream,
                tx_key: s2c,
                rx_key: c2s,
                tx_counter: 0,
                rx_counter: 0,
                hybrid_pq: true,
            });
        }

        if &magic != MPC_P2P_MAGIC {
            return Err(MpcError::Protocol("invalid client hello magic".into()));
        }
        let mut client_hello = [0u8; 176];
        client_hello[..6].copy_from_slice(&magic);
        stream
            .read_exact(&mut client_hello[6..])
            .map_err(|e| MpcError::Protocol(format!("read client hello: {e}")))?;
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
        let (c2s, s2c) = derive_session_keys(
            &shared,
            &client_hello,
            &server_hello,
            C2S_KEY_INFO,
            S2C_KEY_INFO,
        )?;
        shared.zeroize();

        Ok(Self {
            peer_id: client_id,
            stream,
            tx_key: s2c,
            rx_key: c2s,
            tx_counter: 0,
            rx_counter: 0,
            hybrid_pq: false,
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

fn is_retryable_connect_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
    )
}

fn connect_with_retry_fn<T, F>(
    max_attempts: usize,
    backoffs: &[Duration],
    mut attempt_connect: F,
) -> Result<T, std::io::Error>
where
    F: FnMut(usize) -> Result<T, std::io::Error>,
{
    let attempts = max_attempts.max(1);
    let mut last_err = None;
    for attempt in 0..attempts {
        match attempt_connect(attempt) {
            Ok(val) => return Ok(val),
            Err(e) => {
                let retryable = is_retryable_connect_error(&e);
                last_err = Some(e);
                if !retryable || attempt + 1 >= attempts {
                    break;
                }
                let backoff = backoffs
                    .get(attempt)
                    .copied()
                    .or_else(|| backoffs.last().copied())
                    .unwrap_or(Duration::ZERO);
                if !backoff.is_zero() {
                    std::thread::sleep(backoff);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("connect failed")))
}

fn connect_tcp_with_timeouts(
    addr: &str,
    expected_peer_id: u16,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> MpcResult<TcpStream> {
    let sock_addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| MpcError::Protocol(format!("peer {expected_peer_id} resolve {addr}: {e}")))?
        .collect();
    if sock_addrs.is_empty() {
        return Err(MpcError::Protocol(format!(
            "peer {expected_peer_id} resolve {addr}: no socket addresses"
        )));
    }
    let stream = connect_with_retry_fn(
        PEER_CONNECT_MAX_ATTEMPTS,
        &PEER_CONNECT_RETRY_BACKOFFS,
        |_attempt| {
            let mut last_err = None;
            let mut retryable_err = None;
            for &sa in &sock_addrs {
                match TcpStream::connect_timeout(&sa, connect_timeout) {
                    Ok(s) => return Ok(s),
                    Err(e) => {
                        if is_retryable_connect_error(&e) {
                            retryable_err = Some(e);
                        } else {
                            last_err = Some(e);
                        }
                    }
                }
            }
            Err(retryable_err
                .or(last_err)
                .unwrap_or_else(|| std::io::Error::other("connect failed")))
        },
    )
    .map_err(|e| MpcError::Protocol(format!("peer {expected_peer_id} connect {addr}: {e}")))?;
    configure_stream(&stream, io_timeout)?;
    Ok(stream)
}

fn configure_stream(stream: &TcpStream, io_timeout: Duration) -> MpcResult<()> {
    let io_timeout = io_timeout.max(Duration::from_secs(1));
    stream
        .set_nonblocking(false)
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    stream
        .set_read_timeout(Some(io_timeout))
        .map_err(|e| MpcError::Protocol(e.to_string()))?;
    stream
        .set_write_timeout(Some(io_timeout))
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
    shared_secret: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
    c2s_info: &[u8],
    s2c_info: &[u8],
) -> MpcResult<(LessSafeKey, LessSafeKey)> {
    let mut transcript = Vec::with_capacity(client_hello.len() + server_hello.len());
    transcript.extend_from_slice(client_hello);
    transcript.extend_from_slice(server_hello);
    let transcript_hash = sha256(&transcript);

    let salt = Salt::new(HKDF_SHA256, transcript_hash.as_bytes());
    let prk = salt.extract(shared_secret);

    let mut c2s_raw = [0u8; 32];
    prk.expand(&[c2s_info], AeadKeyLen)
        .map_err(|_| MpcError::Protocol("HKDF expand c2s failed".into()))?
        .fill(&mut c2s_raw)
        .map_err(|_| MpcError::Protocol("HKDF fill c2s failed".into()))?;
    let c2s_unbound = UnboundKey::new(&CHACHA20_POLY1305, &c2s_raw)
        .map_err(|_| MpcError::Protocol("c2s AEAD key init failed".into()))?;
    c2s_raw.zeroize();

    let mut s2c_raw = [0u8; 32];
    prk.expand(&[s2c_info], AeadKeyLen)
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

    #[test]
    fn hybrid_pq_ampc02_roundtrip_auto_negotiates_alongside_ampc01_and_rejects_tamper() {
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
            // 1. AMPC02 hybrid X25519MLKEM768 connection succeeds.
            let (s1, _) = listener.accept().unwrap();
            let mut ch1 =
                EncryptedPeerStream::accept(s1, "pq-mpc-cluster", 2, &sk2_srv, &allowlist).unwrap();
            assert_eq!(ch1.peer_id, 1);
            assert!(ch1.is_hybrid_pq());
            let req: String = ch1.read_json().unwrap();
            assert_eq!(req, "ampc02-ot-share");
            ch1.write_json(&"ampc02-ack".to_owned()).unwrap();

            // 2. AMPC01 classical fallback on the exact same listener succeeds.
            let (s2, _) = listener.accept().unwrap();
            let mut ch2 =
                EncryptedPeerStream::accept(s2, "pq-mpc-cluster", 2, &sk2_srv, &allowlist).unwrap();
            assert_eq!(ch2.peer_id, 1);
            assert!(!ch2.is_hybrid_pq());
            let req2: String = ch2.read_json().unwrap();
            assert_eq!(req2, "ampc01-fallback");
            ch2.write_json(&"ampc01-ack".to_owned()).unwrap();

            // 3. AMPC02 wrong cluster rejected.
            let (s3, _) = listener.accept().unwrap();
            assert!(
                EncryptedPeerStream::accept(s3, "pq-mpc-cluster", 2, &sk2_srv, &allowlist).is_err()
            );

            // 4. AMPC02 rogue identity rejected.
            let (s4, _) = listener.accept().unwrap();
            assert!(
                EncryptedPeerStream::accept(s4, "pq-mpc-cluster", 2, &sk2_srv, &allowlist).is_err()
            );
        });

        let mut ch1 =
            EncryptedPeerStream::connect_pq(&addr, "pq-mpc-cluster", 1, &sk1, 2, &pk2).unwrap();
        assert!(ch1.is_hybrid_pq());
        ch1.write_json(&"ampc02-ot-share".to_owned()).unwrap();
        let reply1: String = ch1.read_json().unwrap();
        assert_eq!(reply1, "ampc02-ack");

        let mut ch2 =
            EncryptedPeerStream::connect(&addr, "pq-mpc-cluster", 1, &sk1, 2, &pk2).unwrap();
        assert!(!ch2.is_hybrid_pq());
        ch2.write_json(&"ampc01-fallback".to_owned()).unwrap();
        let reply2: String = ch2.read_json().unwrap();
        assert_eq!(reply2, "ampc01-ack");

        assert!(EncryptedPeerStream::connect_pq(&addr, "wrong-cluster", 1, &sk1, 2, &pk2).is_err());
        assert!(
            EncryptedPeerStream::connect_pq(&addr, "pq-mpc-cluster", 1, &sk_rogue, 2, &pk2)
                .is_err()
        );
        srv.join().unwrap();
    }

    #[test]
    fn wan_io_timeouts_are_configurable_and_applied_to_sockets() {
        assert_eq!(PEER_IO_TIMEOUT, Duration::from_secs(60));
        assert_eq!(CEREMONY_IO_TIMEOUT, Duration::from_secs(300));

        let sk1 = MeshIdentitySecret::generate().unwrap();
        let pk1 = sk1.public_key();
        let sk2 = MeshIdentitySecret::generate().unwrap();
        let pk2 = sk2.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let mut allowlist = BTreeMap::new();
        allowlist.insert(1, pk1);
        let sk2_srv = sk2.clone();
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut ch = EncryptedPeerStream::accept_with_io_timeout(
                s,
                "wan-cluster",
                2,
                &sk2_srv,
                &allowlist,
                Duration::from_secs(90),
            )
            .unwrap();
            assert_eq!(
                ch.stream.read_timeout().unwrap(),
                Some(Duration::from_secs(90))
            );
            ch.set_io_timeout(Duration::from_secs(300)).unwrap();
            assert_eq!(
                ch.stream.read_timeout().unwrap(),
                Some(Duration::from_secs(300))
            );
            assert_eq!(
                ch.stream.write_timeout().unwrap(),
                Some(Duration::from_secs(300))
            );
            let msg: String = ch.read_json().unwrap();
            assert_eq!(msg, "ceremony-ping");
            ch.write_json(&"ceremony-pong".to_owned()).unwrap();
        });

        let mut ch = EncryptedPeerStream::connect_pq_with_timeouts(
            &addr,
            "wan-cluster",
            1,
            &sk1,
            2,
            &pk2,
            PEER_CONNECT_TIMEOUT,
            CEREMONY_IO_TIMEOUT,
        )
        .unwrap();
        assert_eq!(ch.stream.read_timeout().unwrap(), Some(CEREMONY_IO_TIMEOUT));
        ch.write_json(&"ceremony-ping".to_owned()).unwrap();
        let reply: String = ch.read_json().unwrap();
        assert_eq!(reply, "ceremony-pong");
        srv.join().unwrap();
    }

    #[test]
    fn wan_connect_timeout_and_bounded_retry_on_transient_errors() {
        assert_eq!(PEER_CONNECT_TIMEOUT, Duration::from_secs(15));
        assert_eq!(PEER_CONNECT_MAX_ATTEMPTS, 3);
        assert_eq!(
            PEER_CONNECT_RETRY_BACKOFFS,
            [Duration::from_millis(500), Duration::from_millis(1_500)]
        );

        // 1. Two transient WAN errors (TimedOut, ConnectionReset) followed by success on attempt 3.
        let mut seen_attempts = Vec::new();
        let ok_val = connect_with_retry_fn(
            PEER_CONNECT_MAX_ATTEMPTS,
            &[Duration::from_millis(5), Duration::from_millis(10)],
            |attempt| {
                seen_attempts.push(attempt);
                match attempt {
                    0 => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "dropped SYN",
                    )),
                    1 => Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "transient RST",
                    )),
                    _ => Ok("connected"),
                }
            },
        )
        .unwrap();
        assert_eq!(ok_val, "connected");
        assert_eq!(seen_attempts, vec![0, 1, 2]);

        // 2. WouldBlock retries up to PEER_CONNECT_MAX_ATTEMPTS and then returns the error.
        let mut exhausted = 0usize;
        let err = connect_with_retry_fn(
            PEER_CONNECT_MAX_ATTEMPTS,
            &[Duration::from_millis(1), Duration::from_millis(1)],
            |_| {
                exhausted += 1;
                Err::<(), _>(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "still pending",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(exhausted, 3);

        // 3. Non-retryable ConnectionRefused fails immediately on attempt 1 with zero retries.
        let mut refused_calls = 0usize;
        let refused = connect_with_retry_fn(
            PEER_CONNECT_MAX_ATTEMPTS,
            &[Duration::from_millis(500), Duration::from_millis(1_500)],
            |_| {
                refused_calls += 1;
                Err::<(), _>(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(refused_calls, 1);
    }
}

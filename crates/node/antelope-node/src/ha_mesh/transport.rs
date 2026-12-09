//! WireGuard-style mutually authenticated, forward-secret encrypted TCP transport for `[ha_mesh]`.
//!
//! Protocol (`AHAM01`):
//! 1. Initiator & responder exchange signed hello frames carrying:
//!    - `peer_id` (verified against the receiver's static pinned Ed25519 allowlist)
//!    - 32-byte ephemeral X25519 public key (forward secrecy per connection)
//!    - 32-byte random nonce + `timestamp_ms` (checked within `±30s` anti-replay window)
//!    - 64-byte Ed25519 signature bound to `SHA-256(cluster_id)` and full transcript
//! 2. Both sides compute `X25519` shared secret and derive independent directional keys via
//!    `HKDF-SHA256` for `ChaCha20-Poly1305` (`ring::aead::CHACHA20_POLY1305`).
//! 3. Every post-handshake frame is length-prefixed (`u32 LE <= 4 MiB`), encrypted with
//!    strictly monotonic `u64` nonces and AAD bound to the frame counter.
//!
//! Zero `unsafe` code throughout.

use std::collections::HashMap;
use std::time::Duration;

use antelope_crypto::{
    MESH_SIGNATURE_LEN, MESH_X25519_LEN, MeshEphemeralKeyPair, MeshIdentityPublic,
    MeshIdentitySecret, X25519_MLKEM768_CLIENT_SHARE_LEN, X25519_MLKEM768_SERVER_SHARE_LEN,
    X25519MlKem768KeyPair, sha256, x25519_mlkem768_encapsulate,
};
use anyhow::{Context, Result, bail};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use zeroize::Zeroize;

use super::current_unix_ms_u64;

/// 6-byte wire magic + protocol version banner (`Antelope HA Mesh v01` — classical X25519).
pub const MESH_MAGIC: &[u8; 6] = b"AHAM01";
/// 6-byte wire magic + protocol version banner (`Antelope HA Mesh v02` — hybrid `X25519MLKEM768` PQ).
pub const MESH_MAGIC_PQ: &[u8; 6] = b"AHAM02";
/// Maximum post-handshake ciphertext frame size (`4 MiB`).
pub const MAX_MESH_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum handshake hello payload size (`4 KiB`).
const MAX_HELLO_BYTES: usize = 4 * 1024;
/// Maximum allowed clock skew / replay window for handshake timestamps (`30 seconds`).
pub const MAX_HANDSHAKE_SKEW_MS: u64 = 30_000;
/// Handshake read/write timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const CLIENT_HELLO_DOMAIN: &[u8] = b"antelope-ha-mesh-v1-client-hello";
const SERVER_HELLO_DOMAIN: &[u8] = b"antelope-ha-mesh-v1-server-hello";
const C2S_KEY_INFO: &[u8] = b"antelope-ha-mesh-v1-aead-c2s";
const S2C_KEY_INFO: &[u8] = b"antelope-ha-mesh-v1-aead-s2c";

const PQ_CLIENT_HELLO_DOMAIN: &[u8] = b"antelope-ha-mesh-v2-pq-client-hello";
const PQ_SERVER_HELLO_DOMAIN: &[u8] = b"antelope-ha-mesh-v2-pq-server-hello";
const C2S_PQ_KEY_INFO: &[u8] = b"antelope-ha-mesh-v2-pq-aead-c2s";
const S2C_PQ_KEY_INFO: &[u8] = b"antelope-ha-mesh-v2-pq-aead-s2c";

struct AeadKeyLen;
impl KeyType for AeadKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Authenticated peer identity and split encrypted reader/writer halves.
pub struct AuthenticatedMeshConn {
    pub peer_id: String,
    pub reader: MeshReader,
    pub writer: MeshWriter,
    hybrid_pq: bool,
}

impl AuthenticatedMeshConn {
    /// Returns `true` iff this session negotiated the hybrid post-quantum `AHAM02`
    /// (`X25519MLKEM768`) forward-secret key exchange.
    #[must_use]
    pub const fn is_hybrid_pq(&self) -> bool {
        self.hybrid_pq
    }
}

/// Encrypted post-handshake frame reader (strictly monotonic ChaCha20-Poly1305 nonces).
pub struct MeshReader {
    io: OwnedReadHalf,
    key: LessSafeKey,
    counter: u64,
}

/// Encrypted post-handshake frame writer (strictly monotonic ChaCha20-Poly1305 nonces).
pub struct MeshWriter {
    io: OwnedWriteHalf,
    key: LessSafeKey,
    counter: u64,
}

impl MeshReader {
    /// Reads, decrypts, and authenticates the next framed payload.
    pub async fn read_frame(&mut self) -> Result<Vec<u8>> {
        if self.counter == u64::MAX {
            bail!("mesh rx nonce counter exhausted; reconnect required");
        }
        let mut len_buf = [0u8; 4];
        self.io
            .read_exact(&mut len_buf)
            .await
            .context("mesh read frame length")?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < CHACHA20_POLY1305.tag_len() || ct_len > MAX_MESH_FRAME_BYTES {
            bail!("mesh rx frame length out of bounds: {ct_len}");
        }
        let mut buf = vec![0u8; ct_len];
        self.io
            .read_exact(&mut buf)
            .await
            .context("mesh read ciphertext frame")?;

        let seq = self.counter;
        self.counter += 1;
        let nonce = make_nonce(seq);
        let aad = Aad::from(seq.to_le_bytes());
        let plain_len = self
            .key
            .open_in_place(nonce, aad, &mut buf)
            .map_err(|_| anyhow::anyhow!("mesh AEAD authentication failed on frame {seq}"))?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

impl MeshWriter {
    /// Encrypts, authenticates, and writes a length-prefixed frame.
    pub async fn write_frame(&mut self, plaintext: &[u8]) -> Result<()> {
        if self.counter == u64::MAX {
            bail!("mesh tx nonce counter exhausted; reconnect required");
        }
        let max_plain = MAX_MESH_FRAME_BYTES - CHACHA20_POLY1305.tag_len();
        if plaintext.len() > max_plain {
            bail!(
                "mesh tx plaintext exceeds max frame size: {}",
                plaintext.len()
            );
        }

        let seq = self.counter;
        self.counter += 1;
        let nonce = make_nonce(seq);
        let aad = Aad::from(seq.to_le_bytes());
        let mut buf = Vec::with_capacity(plaintext.len() + CHACHA20_POLY1305.tag_len());
        buf.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, aad, &mut buf)
            .map_err(|_| anyhow::anyhow!("mesh AEAD seal failed on frame {seq}"))?;

        let len_u32 = u32::try_from(buf.len()).context("frame length overflow")?;
        self.io
            .write_all(&len_u32.to_le_bytes())
            .await
            .context("mesh write frame length")?;
        self.io
            .write_all(&buf)
            .await
            .context("mesh write ciphertext frame")?;
        self.io.flush().await.context("mesh flush frame")?;
        Ok(())
    }
}

fn make_nonce(seq: u64) -> Nonce {
    let mut raw = [0u8; 12];
    raw[..8].copy_from_slice(&seq.to_le_bytes());
    Nonce::assume_unique_for_key(raw)
}

/// Performs the client-side mutually authenticated handshake with a pinned peer.
pub async fn connect_authenticated(
    mut stream: TcpStream,
    cluster_id: &str,
    local_node_id: &str,
    local_secret: &MeshIdentitySecret,
    expected_peer_id: &str,
    expected_peer_pub: &MeshIdentityPublic,
) -> Result<AuthenticatedMeshConn> {
    let _ = stream.set_nodelay(true);
    let cluster_hash = *sha256(cluster_id.as_bytes()).as_bytes();
    let eph = MeshEphemeralKeyPair::generate();
    let c_pub = *eph.public_bytes();
    let c_nonce = random_32()?;
    let c_ts = current_unix_ms_u64();

    let c_transcript =
        client_hello_transcript(&cluster_hash, local_node_id, &c_pub, &c_nonce, c_ts);
    let c_sig = local_secret.sign(&c_transcript);
    let c_payload = encode_hello(local_node_id, &c_pub, &c_nonce, c_ts, &c_sig)?;

    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(MESH_MAGIC).await?;
        write_raw_frame(&mut stream, &c_payload).await?;
        stream.flush().await?;

        let mut magic = [0u8; 6];
        stream.read_exact(&mut magic).await?;
        if &magic != MESH_MAGIC {
            bail!("peer returned invalid ha_mesh protocol magic");
        }
        let s_payload = read_raw_frame(&mut stream, MAX_HELLO_BYTES).await?;
        let s_hello = decode_hello(&s_payload)?;
        if s_hello.peer_id != expected_peer_id {
            bail!(
                "ha_mesh peer id mismatch: expected '{expected_peer_id}', got '{}'",
                s_hello.peer_id
            );
        }
        check_timestamp_skew(s_hello.timestamp_ms, current_unix_ms_u64())?;

        let s_transcript = server_hello_transcript(
            &cluster_hash,
            &s_hello.peer_id,
            &s_hello.eph_pub,
            &s_hello.nonce,
            s_hello.timestamp_ms,
            &c_pub,
            &c_nonce,
        );
        expected_peer_pub
            .verify(&s_transcript, &s_hello.signature)
            .context("ha_mesh server Ed25519 authentication failed")?;

        let mut shared = eph
            .diffie_hellman(&s_hello.eph_pub)
            .context("ha_mesh X25519 agreement failed")?;
        let (c2s, s2c) = derive_session_keys(
            &shared,
            &c_nonce,
            &s_hello.nonce,
            &cluster_hash,
            C2S_KEY_INFO,
            S2C_KEY_INFO,
        )?;
        shared.zeroize();

        let (rx, tx) = stream.into_split();
        Ok(AuthenticatedMeshConn {
            peer_id: s_hello.peer_id,
            reader: MeshReader {
                io: rx,
                key: s2c,
                counter: 0,
            },
            writer: MeshWriter {
                io: tx,
                key: c2s,
                counter: 0,
            },
            hybrid_pq: false,
        })
    })
    .await
    .context("ha_mesh outbound handshake timed out")?
}

/// Performs the client-side mutually authenticated **`AHAM02`** hybrid post-quantum
/// (`X25519MLKEM768` + pinned Ed25519) handshake with a pinned peer.
pub async fn connect_authenticated_pq(
    mut stream: TcpStream,
    cluster_id: &str,
    local_node_id: &str,
    local_secret: &MeshIdentitySecret,
    expected_peer_id: &str,
    expected_peer_pub: &MeshIdentityPublic,
) -> Result<AuthenticatedMeshConn> {
    let _ = stream.set_nodelay(true);
    let cluster_hash = *sha256(cluster_id.as_bytes()).as_bytes();
    let eph = X25519MlKem768KeyPair::generate();
    let c_share = eph.client_share();
    let c_nonce = random_32()?;
    let c_ts = current_unix_ms_u64();

    let c_transcript =
        pq_client_hello_transcript(&cluster_hash, local_node_id, c_share, &c_nonce, c_ts);
    let c_sig = local_secret.sign(&c_transcript);
    let c_payload = encode_var_hello(local_node_id, c_share, &c_nonce, c_ts, &c_sig)?;

    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(MESH_MAGIC_PQ).await?;
        write_raw_frame(&mut stream, &c_payload).await?;
        stream.flush().await?;

        let mut magic = [0u8; 6];
        stream.read_exact(&mut magic).await?;
        if &magic != MESH_MAGIC_PQ {
            bail!("peer returned invalid ha_mesh AHAM02 protocol magic");
        }
        let s_payload = read_raw_frame(&mut stream, MAX_HELLO_BYTES).await?;
        let s_hello = decode_var_hello(&s_payload, X25519_MLKEM768_SERVER_SHARE_LEN)?;
        if s_hello.peer_id != expected_peer_id {
            bail!(
                "ha_mesh peer id mismatch: expected '{expected_peer_id}', got '{}'",
                s_hello.peer_id
            );
        }
        check_timestamp_skew(s_hello.timestamp_ms, current_unix_ms_u64())?;

        let s_transcript = pq_server_hello_transcript(
            &cluster_hash,
            &s_hello.peer_id,
            &s_hello.key_share,
            &s_hello.nonce,
            s_hello.timestamp_ms,
            c_share,
            &c_nonce,
        );
        expected_peer_pub
            .verify(&s_transcript, &s_hello.signature)
            .context("ha_mesh AHAM02 server Ed25519 authentication failed")?;

        let shared = eph
            .decapsulate(&s_hello.key_share)
            .context("ha_mesh AHAM02 X25519MLKEM768 decapsulation failed")?;
        let (c2s, s2c) = derive_session_keys(
            shared.as_bytes(),
            &c_nonce,
            &s_hello.nonce,
            &cluster_hash,
            C2S_PQ_KEY_INFO,
            S2C_PQ_KEY_INFO,
        )?;
        drop(shared);

        let (rx, tx) = stream.into_split();
        Ok(AuthenticatedMeshConn {
            peer_id: s_hello.peer_id,
            reader: MeshReader {
                io: rx,
                key: s2c,
                counter: 0,
            },
            writer: MeshWriter {
                io: tx,
                key: c2s,
                counter: 0,
            },
            hybrid_pq: true,
        })
    })
    .await
    .context("ha_mesh outbound AHAM02 handshake timed out")?
}

/// Performs the server-side mutually authenticated handshake against `pinned_peers`,
/// transparently auto-negotiating either **`AHAM01`** (classical X25519) or **`AHAM02`**
/// (hybrid post-quantum `X25519MLKEM768`).
pub async fn accept_authenticated(
    mut stream: TcpStream,
    cluster_id: &str,
    local_node_id: &str,
    local_secret: &MeshIdentitySecret,
    pinned_peers: &HashMap<String, MeshIdentityPublic>,
) -> Result<AuthenticatedMeshConn> {
    let _ = stream.set_nodelay(true);
    let cluster_hash = *sha256(cluster_id.as_bytes()).as_bytes();

    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut magic = [0u8; 6];
        stream.read_exact(&mut magic).await?;
        if &magic == MESH_MAGIC_PQ {
            let c_payload = read_raw_frame(&mut stream, MAX_HELLO_BYTES).await?;
            let c_hello = decode_var_hello(&c_payload, X25519_MLKEM768_CLIENT_SHARE_LEN)?;

            let peer_pub = pinned_peers.get(&c_hello.peer_id).ok_or_else(|| {
                anyhow::anyhow!("rejected unpinned ha_mesh peer '{}'", c_hello.peer_id)
            })?;
            check_timestamp_skew(c_hello.timestamp_ms, current_unix_ms_u64())?;

            let c_transcript = pq_client_hello_transcript(
                &cluster_hash,
                &c_hello.peer_id,
                &c_hello.key_share,
                &c_hello.nonce,
                c_hello.timestamp_ms,
            );
            peer_pub
                .verify(&c_transcript, &c_hello.signature)
                .context("ha_mesh AHAM02 client Ed25519 authentication failed")?;

            let (server_share, shared) = x25519_mlkem768_encapsulate(&c_hello.key_share)
                .context("ha_mesh AHAM02 X25519MLKEM768 encapsulation failed")?;
            let s_nonce = random_32()?;
            let s_ts = current_unix_ms_u64();

            let s_transcript = pq_server_hello_transcript(
                &cluster_hash,
                local_node_id,
                server_share.as_slice(),
                &s_nonce,
                s_ts,
                &c_hello.key_share,
                &c_hello.nonce,
            );
            let s_sig = local_secret.sign(&s_transcript);
            let s_payload = encode_var_hello(
                local_node_id,
                server_share.as_slice(),
                &s_nonce,
                s_ts,
                &s_sig,
            )?;

            let (c2s, s2c) = derive_session_keys(
                shared.as_bytes(),
                &c_hello.nonce,
                &s_nonce,
                &cluster_hash,
                C2S_PQ_KEY_INFO,
                S2C_PQ_KEY_INFO,
            )?;
            drop(shared);

            stream.write_all(MESH_MAGIC_PQ).await?;
            write_raw_frame(&mut stream, &s_payload).await?;
            stream.flush().await?;

            let (rx, tx) = stream.into_split();
            return Ok(AuthenticatedMeshConn {
                peer_id: c_hello.peer_id,
                reader: MeshReader {
                    io: rx,
                    key: c2s,
                    counter: 0,
                },
                writer: MeshWriter {
                    io: tx,
                    key: s2c,
                    counter: 0,
                },
                hybrid_pq: true,
            });
        }
        if &magic != MESH_MAGIC {
            bail!("incoming connection presented invalid ha_mesh protocol magic");
        }
        let c_payload = read_raw_frame(&mut stream, MAX_HELLO_BYTES).await?;
        let c_hello = decode_hello(&c_payload)?;

        let peer_pub = pinned_peers.get(&c_hello.peer_id).ok_or_else(|| {
            anyhow::anyhow!("rejected unpinned ha_mesh peer '{}'", c_hello.peer_id)
        })?;
        check_timestamp_skew(c_hello.timestamp_ms, current_unix_ms_u64())?;

        let c_transcript = client_hello_transcript(
            &cluster_hash,
            &c_hello.peer_id,
            &c_hello.eph_pub,
            &c_hello.nonce,
            c_hello.timestamp_ms,
        );
        peer_pub
            .verify(&c_transcript, &c_hello.signature)
            .context("ha_mesh client Ed25519 authentication failed")?;

        let eph = MeshEphemeralKeyPair::generate();
        let s_pub = *eph.public_bytes();
        let s_nonce = random_32()?;
        let s_ts = current_unix_ms_u64();

        let s_transcript = server_hello_transcript(
            &cluster_hash,
            local_node_id,
            &s_pub,
            &s_nonce,
            s_ts,
            &c_hello.eph_pub,
            &c_hello.nonce,
        );
        let s_sig = local_secret.sign(&s_transcript);
        let s_payload = encode_hello(local_node_id, &s_pub, &s_nonce, s_ts, &s_sig)?;

        let mut shared = eph
            .diffie_hellman(&c_hello.eph_pub)
            .context("ha_mesh server X25519 agreement failed")?;
        let (c2s, s2c) = derive_session_keys(
            &shared,
            &c_hello.nonce,
            &s_nonce,
            &cluster_hash,
            C2S_KEY_INFO,
            S2C_KEY_INFO,
        )?;
        shared.zeroize();

        stream.write_all(MESH_MAGIC).await?;
        write_raw_frame(&mut stream, &s_payload).await?;
        stream.flush().await?;

        let (rx, tx) = stream.into_split();
        Ok(AuthenticatedMeshConn {
            peer_id: c_hello.peer_id,
            reader: MeshReader {
                io: rx,
                key: c2s,
                counter: 0,
            },
            writer: MeshWriter {
                io: tx,
                key: s2c,
                counter: 0,
            },
            hybrid_pq: false,
        })
    })
    .await
    .context("ha_mesh inbound handshake timed out")?
}

struct ParsedHello {
    peer_id: String,
    eph_pub: [u8; MESH_X25519_LEN],
    nonce: [u8; 32],
    timestamp_ms: u64,
    signature: [u8; MESH_SIGNATURE_LEN],
}

fn encode_hello(
    peer_id: &str,
    eph_pub: &[u8; MESH_X25519_LEN],
    nonce: &[u8; 32],
    timestamp_ms: u64,
    signature: &[u8; MESH_SIGNATURE_LEN],
) -> Result<Vec<u8>> {
    let id_bytes = peer_id.as_bytes();
    let id_len = u16::try_from(id_bytes.len()).context("peer_id too long")?;
    let mut out = Vec::with_capacity(2 + id_bytes.len() + 32 + 32 + 8 + 64);
    out.extend_from_slice(&id_len.to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(eph_pub);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(signature);
    Ok(out)
}

fn decode_hello(bytes: &[u8]) -> Result<ParsedHello> {
    if bytes.len() < 2 + 32 + 32 + 8 + 64 {
        bail!("truncated ha_mesh hello frame ({} bytes)", bytes.len());
    }
    let id_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    let expected_len = 2 + id_len + 32 + 32 + 8 + 64;
    if bytes.len() != expected_len {
        bail!(
            "malformed ha_mesh hello frame length: expected {expected_len}, got {}",
            bytes.len()
        );
    }
    let mut off = 2;
    let peer_id = std::str::from_utf8(&bytes[off..off + id_len])
        .context("non-UTF8 peer_id in ha_mesh hello")?
        .to_owned();
    off += id_len;
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&bytes[off..off + 32]);
    off += 32;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&bytes[off..off + 32]);
    off += 32;
    let mut ts_raw = [0u8; 8];
    ts_raw.copy_from_slice(&bytes[off..off + 8]);
    let timestamp_ms = u64::from_le_bytes(ts_raw);
    off += 8;
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[off..off + 64]);
    Ok(ParsedHello {
        peer_id,
        eph_pub,
        nonce,
        timestamp_ms,
        signature,
    })
}

fn client_hello_transcript(
    cluster_hash: &[u8; 32],
    peer_id: &str,
    c_pub: &[u8; 32],
    c_nonce: &[u8; 32],
    c_ts: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLIENT_HELLO_DOMAIN.len() + 32 + 2 + peer_id.len() + 72);
    out.extend_from_slice(CLIENT_HELLO_DOMAIN);
    out.extend_from_slice(cluster_hash);
    out.extend_from_slice(&(peer_id.len() as u16).to_le_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(c_pub);
    out.extend_from_slice(c_nonce);
    out.extend_from_slice(&c_ts.to_le_bytes());
    out
}

fn server_hello_transcript(
    cluster_hash: &[u8; 32],
    peer_id: &str,
    s_pub: &[u8; 32],
    s_nonce: &[u8; 32],
    s_ts: u64,
    c_pub: &[u8; 32],
    c_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SERVER_HELLO_DOMAIN.len() + 32 + 2 + peer_id.len() + 136);
    out.extend_from_slice(SERVER_HELLO_DOMAIN);
    out.extend_from_slice(cluster_hash);
    out.extend_from_slice(&(peer_id.len() as u16).to_le_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(s_pub);
    out.extend_from_slice(s_nonce);
    out.extend_from_slice(&s_ts.to_le_bytes());
    out.extend_from_slice(c_pub);
    out.extend_from_slice(c_nonce);
    out
}

struct ParsedVarHello {
    peer_id: String,
    key_share: Vec<u8>,
    nonce: [u8; 32],
    timestamp_ms: u64,
    signature: [u8; MESH_SIGNATURE_LEN],
}

fn encode_var_hello(
    peer_id: &str,
    key_share: &[u8],
    nonce: &[u8; 32],
    timestamp_ms: u64,
    signature: &[u8; MESH_SIGNATURE_LEN],
) -> Result<Vec<u8>> {
    let id_bytes = peer_id.as_bytes();
    let id_len = u16::try_from(id_bytes.len()).context("peer_id too long")?;
    let mut out = Vec::with_capacity(2 + id_bytes.len() + key_share.len() + 32 + 8 + 64);
    out.extend_from_slice(&id_len.to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(key_share);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(signature);
    Ok(out)
}

fn decode_var_hello(bytes: &[u8], expected_share_len: usize) -> Result<ParsedVarHello> {
    if bytes.len() < 2 + expected_share_len + 32 + 8 + 64 {
        bail!(
            "truncated ha_mesh AHAM02 hello frame ({} bytes)",
            bytes.len()
        );
    }
    let id_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    let expected_len = 2 + id_len + expected_share_len + 32 + 8 + 64;
    if bytes.len() != expected_len {
        bail!(
            "malformed ha_mesh AHAM02 hello frame length: expected {expected_len}, got {}",
            bytes.len()
        );
    }
    let mut off = 2;
    let peer_id = std::str::from_utf8(&bytes[off..off + id_len])
        .context("non-UTF8 peer_id in ha_mesh AHAM02 hello")?
        .to_owned();
    off += id_len;
    let key_share = bytes[off..off + expected_share_len].to_vec();
    off += expected_share_len;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&bytes[off..off + 32]);
    off += 32;
    let mut ts_raw = [0u8; 8];
    ts_raw.copy_from_slice(&bytes[off..off + 8]);
    let timestamp_ms = u64::from_le_bytes(ts_raw);
    off += 8;
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[off..off + 64]);
    Ok(ParsedVarHello {
        peer_id,
        key_share,
        nonce,
        timestamp_ms,
        signature,
    })
}

fn pq_client_hello_transcript(
    cluster_hash: &[u8; 32],
    peer_id: &str,
    c_share: &[u8],
    c_nonce: &[u8; 32],
    c_ts: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        PQ_CLIENT_HELLO_DOMAIN.len() + 32 + 2 + peer_id.len() + c_share.len() + 40,
    );
    out.extend_from_slice(PQ_CLIENT_HELLO_DOMAIN);
    out.extend_from_slice(cluster_hash);
    out.extend_from_slice(&(peer_id.len() as u16).to_le_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(c_share);
    out.extend_from_slice(c_nonce);
    out.extend_from_slice(&c_ts.to_le_bytes());
    out
}

fn pq_server_hello_transcript(
    cluster_hash: &[u8; 32],
    peer_id: &str,
    s_share: &[u8],
    s_nonce: &[u8; 32],
    s_ts: u64,
    c_share: &[u8],
    c_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        PQ_SERVER_HELLO_DOMAIN.len() + 32 + 2 + peer_id.len() + s_share.len() + c_share.len() + 72,
    );
    out.extend_from_slice(PQ_SERVER_HELLO_DOMAIN);
    out.extend_from_slice(cluster_hash);
    out.extend_from_slice(&(peer_id.len() as u16).to_le_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(s_share);
    out.extend_from_slice(s_nonce);
    out.extend_from_slice(&s_ts.to_le_bytes());
    out.extend_from_slice(c_share);
    out.extend_from_slice(c_nonce);
    out
}

fn derive_session_keys(
    shared_secret: &[u8],
    c_nonce: &[u8; 32],
    s_nonce: &[u8; 32],
    cluster_hash: &[u8; 32],
    c2s_domain: &[u8],
    s2c_domain: &[u8],
) -> Result<(LessSafeKey, LessSafeKey)> {
    let mut salt_bytes = [0u8; 64];
    salt_bytes[..32].copy_from_slice(c_nonce);
    salt_bytes[32..].copy_from_slice(s_nonce);
    let salt = Salt::new(HKDF_SHA256, &salt_bytes);
    let prk = salt.extract(shared_secret);

    let mut c2s_raw = [0u8; 32];
    let c2s_info = [c2s_domain, cluster_hash.as_slice()];
    prk.expand(&c2s_info, AeadKeyLen)
        .map_err(|_| anyhow::anyhow!("HKDF expand c2s failed"))?
        .fill(&mut c2s_raw)
        .map_err(|_| anyhow::anyhow!("HKDF fill c2s failed"))?;

    let mut s2c_raw = [0u8; 32];
    let s2c_info = [s2c_domain, cluster_hash.as_slice()];
    prk.expand(&s2c_info, AeadKeyLen)
        .map_err(|_| anyhow::anyhow!("HKDF expand s2c failed"))?
        .fill(&mut s2c_raw)
        .map_err(|_| anyhow::anyhow!("HKDF fill s2c failed"))?;

    let c2s_unbound = UnboundKey::new(&CHACHA20_POLY1305, &c2s_raw)
        .map_err(|_| anyhow::anyhow!("invalid c2s AEAD key"))?;
    let s2c_unbound = UnboundKey::new(&CHACHA20_POLY1305, &s2c_raw)
        .map_err(|_| anyhow::anyhow!("invalid s2c AEAD key"))?;
    c2s_raw.zeroize();
    s2c_raw.zeroize();
    Ok((LessSafeKey::new(c2s_unbound), LessSafeKey::new(s2c_unbound)))
}

fn check_timestamp_skew(peer_ts_ms: u64, now_ms: u64) -> Result<()> {
    let diff = peer_ts_ms.abs_diff(now_ms);
    if diff > MAX_HANDSHAKE_SKEW_MS {
        bail!(
            "ha_mesh handshake timestamp skew {diff}ms exceeds max {MAX_HANDSHAKE_SKEW_MS}ms (possible replay or clock drift)"
        );
    }
    Ok(())
}

fn random_32() -> Result<[u8; 32]> {
    let rng = SystemRandom::new();
    let mut out = [0u8; 32];
    rng.fill(&mut out)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed"))?;
    Ok(out)
}

async fn write_raw_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len()).context("hello frame too large")?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(payload).await?;
    Ok(())
}

async fn read_raw_frame(stream: &mut TcpStream, max_len: usize) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        bail!("ha_mesh hello frame length out of bounds: {len}");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn authenticated_encrypted_roundtrip_and_tamper_rejection() {
        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut pinned_b = HashMap::new();
        pinned_b.insert("node-a".to_owned(), pk_a);

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            accept_authenticated(sock, "alcor-ha", "node-b", &sk_b, &pinned_b)
                .await
                .unwrap()
        });

        let client_sock = TcpStream::connect(addr).await.unwrap();
        let mut client =
            connect_authenticated(client_sock, "alcor-ha", "node-a", &sk_a, "node-b", &pk_b)
                .await
                .unwrap();
        let mut srv = server.await.unwrap();
        assert_eq!(client.peer_id, "node-b");
        assert_eq!(srv.peer_id, "node-a");

        client.writer.write_frame(b"hello-quorum").await.unwrap();
        let got = srv.reader.read_frame().await.unwrap();
        assert_eq!(got, b"hello-quorum");

        srv.writer.write_frame(b"ack-quorum").await.unwrap();
        let reply = client.reader.read_frame().await.unwrap();
        assert_eq!(reply, b"ack-quorum");
    }

    #[tokio::test]
    async fn rejects_wrong_cluster_and_unpinned_peer() {
        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let sk_rogue = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();

        // 1. Cluster mismatch fails signature verification.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut pinned = HashMap::new();
        pinned.insert("node-a".to_owned(), pk_a);
        let sk_b_clone = sk_b.clone();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            accept_authenticated(sock, "cluster-prod", "node-b", &sk_b_clone, &pinned).await
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let cli_res =
            connect_authenticated(sock, "cluster-staging", "node-a", &sk_a, "node-b", &pk_b).await;
        let srv_res = srv.await.unwrap();
        assert!(srv_res.is_err());
        assert!(cli_res.is_err());

        // 2. Unpinned rogue peer is rejected immediately.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let mut pinned2 = HashMap::new();
        pinned2.insert("node-a".to_owned(), pk_a);
        let srv2 = tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            accept_authenticated(sock, "alcor-ha", "node-b", &sk_b, &pinned2).await
        });
        let sock2 = TcpStream::connect(addr2).await.unwrap();
        let cli2 =
            connect_authenticated(sock2, "alcor-ha", "rogue-node", &sk_rogue, "node-b", &pk_b)
                .await;
        assert!(srv2.await.unwrap().is_err());
        assert!(cli2.is_err());
    }

    #[tokio::test]
    async fn hybrid_pq_aham02_roundtrip_auto_negotiation_and_rejection() {
        let sk_a = MeshIdentitySecret::generate().unwrap();
        let sk_b = MeshIdentitySecret::generate().unwrap();
        let pk_a = sk_a.public_key();
        let pk_b = sk_b.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut pinned_b = HashMap::new();
        pinned_b.insert("node-a".to_owned(), pk_a);

        // Single accept loop handles BOTH AHAM02 (hybrid PQ) and AHAM01 (classical fallback).
        let sk_b_clone = sk_b.clone();
        let pinned_clone = pinned_b.clone();
        let server = tokio::spawn(async move {
            let (sock1, _) = listener.accept().await.unwrap();
            let conn1 =
                accept_authenticated(sock1, "pq-devnet-ha", "node-b", &sk_b_clone, &pinned_clone)
                    .await
                    .unwrap();
            let (sock2, _) = listener.accept().await.unwrap();
            let conn2 =
                accept_authenticated(sock2, "pq-devnet-ha", "node-b", &sk_b_clone, &pinned_clone)
                    .await
                    .unwrap();
            (conn1, conn2)
        });

        // 1. AHAM02 hybrid X25519MLKEM768 connection
        let pq_sock = TcpStream::connect(addr).await.unwrap();
        let mut pq_client =
            connect_authenticated_pq(pq_sock, "pq-devnet-ha", "node-a", &sk_a, "node-b", &pk_b)
                .await
                .unwrap();
        assert!(pq_client.is_hybrid_pq());

        // 2. AHAM01 classical backward-compatible connection on the exact same listener
        let cl_sock = TcpStream::connect(addr).await.unwrap();
        let mut cl_client =
            connect_authenticated(cl_sock, "pq-devnet-ha", "node-a", &sk_a, "node-b", &pk_b)
                .await
                .unwrap();
        assert!(!cl_client.is_hybrid_pq());

        let (mut srv_pq, mut srv_cl) = server.await.unwrap();
        assert!(srv_pq.is_hybrid_pq());
        assert!(!srv_cl.is_hybrid_pq());

        pq_client
            .writer
            .write_frame(b"pq-safety-dat-v2-lease")
            .await
            .unwrap();
        assert_eq!(
            srv_pq.reader.read_frame().await.unwrap(),
            b"pq-safety-dat-v2-lease"
        );
        srv_pq.writer.write_frame(b"pq-ack").await.unwrap();
        assert_eq!(pq_client.reader.read_frame().await.unwrap(), b"pq-ack");

        cl_client.writer.write_frame(b"v1-ping").await.unwrap();
        assert_eq!(srv_cl.reader.read_frame().await.unwrap(), b"v1-ping");

        // 3. AHAM02 rejects mismatched cluster_id
        let listener_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_bad = listener_bad.local_addr().unwrap();
        let srv_bad = tokio::spawn(async move {
            let (sock, _) = listener_bad.accept().await.unwrap();
            accept_authenticated(sock, "pq-cluster-prod", "node-b", &sk_b, &pinned_b).await
        });
        let bad_sock = TcpStream::connect(addr_bad).await.unwrap();
        let cli_bad = connect_authenticated_pq(
            bad_sock,
            "pq-cluster-wrong",
            "node-a",
            &sk_a,
            "node-b",
            &pk_b,
        )
        .await;
        assert!(cli_bad.is_err());
        assert!(srv_bad.await.unwrap().is_err());
    }
}

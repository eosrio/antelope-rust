# RFC: Native P2P Topology Gossip, Encrypted BP Auto-Peering (`+bpauth2`) & Deterministic Schedule Optimization (`antelope-rust`)

**Status:** Draft RFC for Community & BP Review (Tier 1 + Tier 2 + Opt-In Encrypted BP Auto-Peering, `antelope-rust`-native)  
**Date:** 2026-12-10  
**Scope:** Signed, zero-new-PKI P2P topology telemetry gossip (`+topo1`), 100% Spring-compatible capability negotiation, opt-in mutual BP-authenticated peering (`+bpauth2`) using offline-signed delegated `SentryPeeringCert`s (zero hot block-signing or BLS finalizer keys on internet-facing sentries), AEAD-encrypted BP-only endpoint envelopes (supporting IPv4, IPv6, and DNS hostnames with post-resolution SSRF protection), production Edge-to-Private-BP peering pipeline with `bp_mesh_tx_policy = "validated_only"`, zero-restart live peer rotation, anti-gaming deterministic integer topology map, operational monitoring + smart auto-peering (Tier 1), and deterministic latency-optimal producer schedule ordering (Tier 2).  
**Consensus & Compatibility Guarantee:** Strictly **zero consensus changes** in Tier 1, Tier 2, and `+bpauth2`. Preserves 100% wire compatibility with `AntelopeIO/spring` `net_plugin` (`NET_VERSION_BASE + 11 = 0x04c0`): extension frames (variants `15` and `16`) are **never emitted** to Spring peers.

---

## Executive Summary

Antelope Savanna networks achieve sub-second finality (`200 ms` blocks on Alcor, `500 ms` on Vaulta and Telos), yet the Antelope P2P layer (`net_plugin`) remains **topology-blind** and **manually wired**:

1. Operators maintain static, manually curated peer lists via out-of-band spreadsheets and chat channels without real-time visibility into cross-network RTT, asymmetric links, or regional eclipse risk; rotating a sentry IP under DDoS or onboarding a new BP requires coordinated config edits and **node restarts** across 20+ producers.
2. On-chain transaction receipts record only the *producing* node's billed CPU time (`cpu_usage_us`), masking hardware or execution skew across validating peers — as exposed during the **Alcor Phase 10 burst**, where a fast producer billed **`1.34 ms`** on-chain while slower validators required **`~200 ms`** to apply the exact same block (nearly saturating the entire 200 ms slot budget).
3. Slow or silently failing Savanna finalizers degrade strong QC formation before an outright stall (`halt_weight = W - T + 1 = 7` on a 21-finalizer committee), yet no shared P2P diagnostic surface exposes per-finalizer vote latency and participation network-wide.
4. Active producer schedules are ordered alphabetically (or arbitrarily by governance) rather than by physical inter-BP latency, causing unnecessary transoceanic handoff hops (`200–300 ms`) on every round boundary.

This RFC specifies a lightweight, **`antelope-rust`-native** (no Spring sidecar) **P2P Topology Gossip & Encrypted BP Auto-Peering** suite delivering two equal-priority, chain-configurable consumers from a single deterministic integer topology map — plus optional zero-restart encrypted BP mesh management:

- **100% Spring Wire-Compatible:** Capability negotiation uses opt-in `+topo1` and `+bpauth2` tokens inside `HandshakeMessage::agent` and gates `NetMessage` variant `15` (`TopologyReport`) and variant `16` (`BpPeering`) strictly on negotiated peers. Spring nodes never receive unknown wire frames or altered handshake layouts.
- **Zero New PKI, Delegated Sentry Certs & Strict Privacy Boundary:** Active (and optionally top-N standby) producers authenticate compact `SignedTopologyReport` payloads (`NetMessage 15`) every `60–300 s` via offline-signed **`SentryPeeringCert`** credentials (recommended production default — keeping hot block-signing and Savanna BLS finalizer private keys completely off internet-facing sentries) or directly via existing on-chain **block-signing** (`ProducerAuthoritySchedule`) / **Savanna finalizer** (`FinalizerPolicy`) keys in single-box dev/testnet setups. Public topology edges are keyed strictly by `producer_name` (`Name`) or salted `node_id_hash` — **private peering IPs and hostnames are never placed in topology gossip**.
- **Opt-In Mutual BP Auth (`+bpauth2`), Production Edge-to-BP Pipeline, Encrypted Envelopes (`NetMessage 16`) & Zero-Restart Live Rotation:** BPs opting into `[p2p].bp_auth_mode = "prefer" | "required"` run a clean production pipeline (`Public Internet -> Public Edge/API/P2P Nodes -> Dedicated Private BP Peering Nodes -> Other BPs & Producer`) with `[p2p].bp_mesh_tx_policy = "validated_only"` by default (forwarding locally executed, subjective-billing-validated pending txs across `+bpauth2` links while isolating blocks and Savanna votes in the high-priority `80 MiB` `PeerQueue` drained ahead of the `16 MiB` tx queue; `"blocks_and_votes_only"` is available opt-in). Sentries mutually authenticate via a 1-RTT `SentryPeeringCert` 2-step chain (`on-chain BP key -> SentryPeeringCert -> live sentry challenge sig`, reflection/replay-proof, `2 s` pre-auth timeout, per-IP rate limit), exchange multi-sentry `BpEndpointAnnouncement` records (IPv4, IPv6, or validated DNS `hostname:port` with strict post-resolution SSRF and DNS-rebinding guards) **AEAD-encrypted** (`ChaCha20-Poly1305` + `X25519`/`HKDF-SHA256` using existing workspace crates — zero new dependencies) strictly across `+bpauth2`-verified BP links, and perform **make-before-break live `PeerRegistry` rotation** with zero restarts and zero missed blocks/votes.
- **Passive, Zero-Flood Telemetry (~24 B/edge, ~617 B/report):** Reuses existing `TimeMessage` keepalives, `BlockExecutionProfile`, and `vote_processor` timestamps to report transport RTT/jitter/loss, end-to-end block propagation lag, local block apply `p50`/`p99` + CPU billing skew, and Savanna vote latency/participation at **`< 250 B/s`** per link.
- **Anti-Gaming & Bit-Exact Integer Determinism:** Symmetric `A <-> B` corroboration, triangle-inequality consistency checks, and rolling multi-epoch integer medians defeat self-reported `1 ms` spoofing and colluding outliers. Every converged node computes the exact same `topology_digest` with zero floating-point arithmetic.
- **Dual Consumers (Equal Priority):**
  - **Consumer 1 (Tier 1 — Operations & Smart Auto-Peering):** Read-only `GET /v1/monitor/topology`, Prometheus `/metrics`, live Monitor WebUI Canvas graph, automated anomaly detection (CPU skew, lagging finalizers, asymmetric links, eclipse risk), and deterministic `k` fast-path + `m` cross-region diversity auto-peering (automatically picking the lowest-latency regional sentry for multi-sentry BPs while always preserving operator-pinned peers and deny-lists).
  - **Consumer 2 (Tier 2 — Deterministic Schedule Ordering):** Integer multi-start Nearest-Neighbor + deterministic 2-opt/Or-opt tour optimizer with stability hysteresis, producing verifiable off-chain `antelope-node topology recommend-schedule` diffs ready for BP msig review (with a clean future path to Tier 3 on-chain commitment).

---

## 1. Motivation & Grounding in Current `antelope-rust` Codebase

### 1.1 Existing Primitives We Build Directly On

Rather than introducing an external daemon or sidecar, `antelope-rust` already owns every measurement tap, cryptographic verifier, and read-only telemetry surface inside `crates/node/antelope-node`, `crates/foundations/antelope-primitives`, and `crates/core/antelope-finality`:

| Subsystem | Existing Source Location | Concrete Primitives Available Today |
| :--- | :--- | :--- |
| **P2P Framing & `NetMessage`** | `crates/node/antelope-node/src/p2p.rs` | `[u32 LE len][fc::raw net_message]`, `SB-06` `DEFAULT_MAX_FRAME_BYTES = 8 MiB`, `NET_VERSION_BASE = 0x04b5`, `PROTO_VERSION_MAX = 11` (`0x04c0`, Spring 1.2.2 parity), `NetMessage` variants `0..=14` (`14` = `PqVote`), `GoAwayReason::Authentication` (`11`), `TimeMessage { org, rec, xmt, dst }`, `OutboundReconnectBackoff`. |
| **Peer Registry, Queues & Isolation** | `crates/node/antelope-node/src/p2p_server.rs` & `node_runtime.rs` | `PeerRegistry` (shared across inbound `P2pServer` and outbound `OutboundPeerGuard`), `InboundPeerControl::disconnect`, `PeerQueue::drained()`, `PeerGossipPolicy` (`suppress_tx_gossip`, `IpCidr` `tx_isolated_peers`), `DEFAULT_KEEPALIVE_INTERVAL = 10s`, passive `TimeMessage` ping/reply loop, `GossipHub`, `LocalKeyStore`. |
| **AEAD, KDF, KEM & Hybrid PQ TLS** | `crates/foundations/antelope-crypto/src/kem.rs` & `crates/node/antelope-node/src/pq_tls.rs` | Zero new external crates: `x25519-dalek` (`3.0.0`, `static_secrets`, `getrandom`, `zeroize`), `ml-kem` (`0.3.4` / `X25519MlKem768KeyPair`), `ring` (`0.17` — `ring::aead::CHACHA20_POLY1305`, `AES_256_GCM`, `ring::hkdf::HKDF_SHA256`), `zeroize`, and existing opt-in `[p2p].pq_tls` (`X25519MLKEM768` TLS 1.3 via `rustls` / `tokio-rustls`). |
| **Producer & Key Schedules** | `crates/foundations/antelope-primitives/src/block.rs` & `name.rs` | `Name(pub u64)` (`as_u64()`), `ProducerAuthoritySchedule`, `ProducerAuthority`, `BlockSigningAuthority::V0` (`threshold`, `Vec<KeyWeight>`), `WirePublicKey` (`K1`/`R1`/`WA`/`EM`/`ED`/`ML-DSA`), `WireSignature`. |
| **Savanna Finalizer Policy** | `crates/core/antelope-finality/src/quorum.rs` | `FinalizerPolicy`, `FinalizerAuthority { description, weight, public_key }`, `QuorumThresholds` (`W = 21`, `T = 15`, `halt_weight = 7`, `equivocation_weight = 9`), `VoteMessage`. |
| **Execution Profiling** | `crates/core/antelope-chain` & `crates/node/antelope-node/src/monitor.rs` | `BlockExecutionProfile` (`total_us`, `header_qc_us`, `trx_exec_us`, `wasm_exec_us`, `state_commit_us`, `lib_flush_us`), `ScheduleHealthView`, `PeerTelemetryView`, strictly read-only `MonitorServer` (`GET`/`HEAD` only) with `/api/snapshot`, `/api/stream`, `/metrics`, and embedded `monitor_ui.html`. |
| **Chain & Node Config** | `crates/foundations/antelope-primitives/src/spec.rs` & `crates/node/antelope-node/src/config.rs` | Data-driven `ChainSpec` (`specs/*.toml`, `TimingSpec`), strict `#[serde(default, deny_unknown_fields)]` TOML config sections (`P2pConfigSection`, `ProducerConfigSection`). |

### 1.2 Real-World Operational Blind Spots Addressed

1. **Hardware & CPU Billing Skew (Alcor Phase 10 Burst Pattern):** During the live Alcor Phase 10 burst workload, a high-frequency producer executed and billed a transaction burst at **`1.34 ms`** on-chain, while slower validating nodes took **`~200 ms`** to apply the exact same block — consuming nearly `100%` of Alcor's `200 ms` slot interval (versus steady-state Track P2 `antelope-rust` apply p50 of `0.67 ms` documented in [`spring-vs-rust-performance.md`](./spring-vs-rust-performance.md)). Because on-chain receipts record only the producer's local execution time, the network had no early warning until validators fell behind. Gossiping `apply_p50_us` / `apply_p99_us` alongside `cpu_skew_ratio_bps` makes validator hardware skew visible in real time.
2. **Pre-Stall Savanna Finalizer Visibility:** In Savanna (`W = 21`, `T = 15`), finality halts when `7` finalizers (`halt_weight = W - T + 1`) fail to deliver timely strong votes. Today each node sees only its local arrival stream; sharing `vote_latency_p50_ms` and `vote_participation_bps` surfaces degraded finalizers or regional vote-relay bottlenecks *before* quorum collapses.
3. **Inter-BP Handoff Latency & Partition Risk:** On a `200 ms` (Alcor) or `500 ms` (Vaulta/Telos) chain, consecutive producers placed across `220–280 ms` transoceanic links consume over half a slot just propagating the boundary block and its parent QC, raising missed-slot and micro-fork rates. Simultaneously, naive latency-only peering risks clustering a node entirely inside one metro/cloud region (eclipse/partition vulnerability).
4. **Manual BP Peering Coordination & Restart Downtime:** Today, adding a regional sentry, replacing a DDoS-targeted BP IP, or rotating top-21 standby BPs forces operators to trade endpoints in private chat rooms, hand-edit static `peers` lists across 20+ nodes, and restart `antelope-node` — risking missed slots or vote gaps. Opt-in `+bpauth2` mutual key authentication, AEAD-encrypted BP-only endpoint envelopes, and live make-before-break `PeerRegistry` mutation eliminate both manual peering coordination and node restarts without leaking a single private IP to public followers.

---

## 2. Architecture Overview & Non-Goals

```mermaid
flowchart TD
    subgraph PassiveTaps["Passive Local Measurement Taps (Zero Extra Ping Flood)"]
        T1["TimeMessage Keepalives (10s)\nRTT p50/p95, Jitter, Loss"]
        T2["Block Arrival vs BlockSlot\nPropagation Lag p50/p95"]
        T3["BlockExecutionProfile\nApply p50/p99 + CPU Skew"]
        T4["VoteProcessor\nVote Latency & Participation"]
    end

    subgraph GossipPlane["Signed Topology Gossip (Capability-Gated NetMessage 15)"]
        R1["SignedTopologyReport Builder\n60-300s Epoch | 24 B/Edge | No IPs"]
        R2["ChainState Verifier\nActive Producer / Finalizer Keys Only"]
        R3["Bounded Low-Priority Relay\nTTL <= 6 | LRU Dedup | 4 KiB Cap"]
    end

    subgraph BpPeeringPlane["Opt-In Encrypted BP Peering (+bpauth2, NetMessage 16)"]
        B1["Delegated SentryPeeringCert Auth\nZero Hot Signing Keys on Sentries\n1-RTT 2-Step Chain | 2s Pre-Auth Timeout"]
        B2["AEAD Endpoint Envelopes\nChaCha20-Poly1305 + X25519 Epoch DEK\nIPv4/IPv6/DNS | Strictly BP-to-BP"]
        B3["Zero-Restart Live Peer Reconciler\nPost-DNS SSRF Guard | Dial-Before-Drain\nvalidated_only Tx Policy (80 MiB Consensus First)"]
    end

    subgraph DetEngine["Anti-Gaming & Deterministic Integer Engine"]
        A1["Symmetric A<->B Corroboration\n+ Triangle-Inequality Filter"]
        A2["5-Epoch Rolling Integer Median\nBTreeMap + Name u64 Tie-Break"]
        A3["Canonical TopologyMap\n+ Bit-Exact topology_digest"]
    end

    subgraph Consumers["Dual Consumers (Equal Priority, Chain-Configurable)"]
        C1["Consumer 1 (Tier 1): Ops & Smart Peering\n/v1/monitor/topology | /metrics | WebUI\nLowest-Latency Sentry + m Diverse Peers"]
        C2["Consumer 2 (Tier 2): Schedule Ordering\nInteger Multi-Start NN + 2-Opt/Or-Opt\nHysteresis | recommend-schedule CLI"]
        C3["Future (Tier 3): Optional On-Chain\nSystem Contract / Protocol Feature"]
    end

    T1 & T2 & T3 & T4 --> R1
    R1 --> R3
    R3 <-->|"Only peers advertising +topo1\n(NEVER sent to Spring peers)"| R2
    R2 --> A1 --> A2 --> A3
    A3 --> C1
    A3 --> C2
    C2 -.->|"Future Governance"| C3

    B1 -->|"Verified BP Identity\n(Auto-Binds Telemetry)"| T1
    B1 <-->|"Only +bpauth2-verified BPs\n(NEVER sent to followers or Spring)"| B2
    B2 --> B3
    C1 -->|"Target Neighbors & Multi-Sentry Ranks"| B3
```

### Explicit Non-Goals (Tier 1, Tier 2 & `+bpauth2`)

- **No Spring sidecar or Spring fork required:** Mixed Spring + `antelope-rust` meshes operate seamlessly; `antelope-rust` nodes form a self-healing topology and BP-peering overlay over existing P2P links.
- **No consensus rule changes:** Neither block validity, QC verification, nor automatic on-chain schedule rotation is altered in Tier 1, Tier 2, or `+bpauth2`.
- **No private infrastructure leakage to public peers:** Public `SignedTopologyReport` frames (`NetMessage 15`) **never** carry IPv4/IPv6 addresses, listening ports, internal hostnames, or `p2p_address` strings. Private multi-sentry BP endpoints exist **only** inside AEAD-encrypted `NetMessage 16` envelopes (`+bpauth2`) wrapped for authorized on-chain BPs and transmitted strictly across mutually verified BP links — public followers and Spring nodes never even receive ciphertext.
- **No consensus-queue contention:** Topology gossip and BP endpoint envelope relays run strictly off the consensus critical path and never share byte budgets with `signed_block` or `vote_message` queues.

---

## 3. 100% Spring-Compatible Capability Negotiation & Wire Framing

### 3.1 Why Naive P2P Extensions Break Spring `net_plugin`

Inspection of `crates/node/antelope-node/src/p2p.rs` and upstream `AntelopeIO/spring` (`protocol.hpp`, `net_plugin.cpp`) establishes three hard wire invariants:

1. **`HandshakeMessage` (`variant 0`) is fixed-schema `fc::raw`:** Appending fields to `HandshakeMessage` causes Spring's `fc::raw::unpack` to leave trailing bytes or fail deserialization and immediately close the socket.
2. **`network_version` must stay within `NET_VERSION_BASE..=NET_VERSION_BASE + NET_VERSION_RANGE` (`0x04b5..=0x051f`):** Encoding capability bitflags in the upper bits of `network_version` causes Spring's `to_protocol_version` to downgrade the connection to `PROTO_VERSION_BASE (0)`, disabling Savanna votes (`PROTO_VERSION_SAVANNA = 9`) and `block_range` notices (`PROTO_VERSION_BLOCK_RANGE = 8`).
3. **`net_message` is a closed `fc::static_variant` (`0..=13` in Spring):** Sending any variant tag `>= 14` (such as `antelope-rust`'s `14 = PqVote`, `15 = TopologyReport`, or `16 = BpPeering`) to a Spring peer triggers an `fc::exception` in `unpack` and drops the peer connection.

### 3.2 Zero-Breakage Capability Negotiation (`+topo1` & `+bpauth2`)

To preserve **100% Spring compatibility** with zero `HandshakeMessage` schema changes:

1. **Advertisement in `HandshakeMessage::agent`:**
   - Keep `network_version = LIGHT_CLIENT_NETWORK_VERSION` (`0x04c0`, Spring 1.2.2 v11) and `HandshakeMessage` binary layout **100% unchanged**.
   - `antelope-rust` nodes append a structured, comma-separated capability suffix to their UTF-8 `agent` string based on enabled opt-in features:
     ```text
     antelope-rust-node/0.5 (+topo1)
     antelope-rust-node/0.5 (+topo1,bpauth2)
     ```
     (`+topo1` is advertised when `[topology].enabled = true`; `+bpauth2` is advertised when `[p2p].bp_auth_mode != "off"`.)
   - Spring treats `agent` purely as a logged/displayed `std::string` (`max 256 B`) with zero protocol parsing.
2. **Symmetric Per-Peer Capability Gate in `PeerRegistry`:**
   - Add `capabilities: PeerCapabilities` (bitflags: `TOPO_V1 = 1 << 0`, `BP_AUTH_V1 = 1 << 1`) and `bp_auth: BpAuthState` to each `PeerEntry` in `PeerRegistry` (`crates/node/antelope-node/src/p2p_server.rs`).
   - Upon completing a valid `HandshakeMessage` (matching `chain_id`, non-duplicate `node_id`), parse the peer's `agent` string for exact tokens (`+topo1`, `bpauth2`) delimited by `(` / `,` and `,` / `)` (normalizing optional leading `+` on tokens inside `(+...)`).
   - **Transmit Invariant (Fail-Closed):**
     - `NetMessage::TopologyReport` (variant `15`) is **ONLY** enqueued to peers where `local_config.topology.enabled && peer.capabilities.contains(PeerCapabilities::TOPO_V1)`.
     - `NetMessage::BpPeering` (variant `16`) `AuthChallenge` / `AuthProof` is **ONLY** sent to peers advertising `+bpauth2` when `local_config.p2p.bp_auth_mode != "off"`; `PeeringKeyAnnounce` and `EndpointEnvelope` sub-messages are **ONLY** sent to peers whose `bp_auth` has reached `BpAuthState::Verified { .. }`.
     - Neither variant `15` nor variant `16` is **EVER** sent to Spring peers, light clients (`:blk`), or pre-handshake sockets.
   - **Receive Invariant (Fail-Closed):** If a peer that did *not* advertise the corresponding token (or has not completed handshake) sends variant tag `15` or `16`, the frame is rejected before body decode (`SB-06` tag peek via `NetMessage::peek_payload_tag`) and the connection's misbehavior counter is incremented (or disconnected immediately with `GoAwayReason::Authentication` on `bp_auth_mode = "required"`).

### 3.3 Wire Framing & Queue Isolation (`SB-06` Hardened)

| Parameter | Value / Rule | Rationale |
| :--- | :--- | :--- |
| **TCP Frame Envelope** | `[u32 LE len][varuint32(15)][fc::raw WireSignedTopologyReport]` and `[u32 LE len][varuint32(16)][fc::raw WireBpPeeringMessage]` | Identical framing to Spring `net_message`; reuses `SB-06` pre-allocation length check. |
| **Hard Max Frame Size** | `MAX_TOPOLOGY_REPORT_BYTES = 4_096` (`4 KiB`) for variant `15`; `MAX_BP_PEERING_FRAME_BYTES = 16_384` (`16 KiB`) for variant `16` | Checked on the 4-byte length prefix *after* `peek_payload_tag` and *before* `FcDecode` allocation — prevents memory amplification. |
| **Outbound Queue Isolation** | Three strict priority tiers per peer: **(1) High-priority consensus `PeerQueue` (`80 MiB`)** for `signed_block`, Savanna `vote_message`, and sync notices; **(2) Transaction/sync `PeerQueue` (`16 MiB`)** for `bp_mesh_tx_policy = "validated_only"` pending transactions; **(3) Droppable low-priority extension `PeerQueue` (`64` frames / `256 KiB`)** for `NetMessage 15` and `NetMessage 16` envelopes | Consensus frames (`signed_block`, Savanna `vote_message`, notices) are **always** drained strictly ahead of both the `16 MiB` tx queue and the `256 KiB` extension queue. Neither valid tx bursts nor topology/envelope relays can **ever** delay, drop, or disconnect a peer over consensus traffic. (`AuthChallenge`/`AuthProof` use the uncharged control path during handshake, capped at `2` frames per connection.) |
| **Inbound Rate Limit & Pre-Auth Timeout** | Variant `15`: `1 report / 2 s`, burst `24`. Variant `16`: `bp_auth_timeout_ms = 2_000` ms pre-auth ceiling, per-IP accept bucket (`2/s`, burst `6`, max `4` pre-auth sockets/IP), and post-auth envelope bucket (`1 / 5 s`, burst `64`) | Stops both unauthenticated listener scanner floods and post-auth relay floods before cryptographic CPU is spent. |
| **Pre-Verify Fast Reject** | Check frame ceiling, `ttl <= 8`, `chain_id == local`, freshness window, dedup LRU, exact nonce match (for `AuthProof`), and `signer in active_schedule / top-N` **before** cryptographic verify | Eliminates signature-verification DoS from unscheduled, stale, or replayed packets in `O(1)` time. |

---

## 4. Wire Data Model, Cryptographic Authentication & Byte Budget

### 4.1 Privacy-First Peer Identity (Zero IP Leakage)

Private BP peering meshes rely on unlisted sentry IPs, WireGuard tunnels, and BGP-shielded endpoints to mitigate DDoS attacks. Accordingly:

- **Invariant:** No `SocketAddr`, IPv4/IPv6 address, DNS name, TCP port, or `HandshakeMessage::p2p_address` ever enters `TopologyReportBody`.
- **Edge Keys (`PeerIdentity`):**
  - **Variant `0` (`Producer(Name)` — `8 B`):** Canonical 64-bit Antelope account `Name` of a peer positively attributed to an active/standby block producer or finalizer.
  - **Variant `1` (`SaltedNodeHash([u8; 8])` — `8 B`, opt-in for non-producer relays):** `SHA-256("antelope-topo-node-v1" || chain_id || epoch_salt || node_id)[0..8]`, allowing relay-mesh diagnostics without exposing stable long-term host fingerprints or IPs.
  - Default mode (`include_non_producer_edges = false`) emits **only** `Producer(Name)` edges, keeping every edge a flat, fixed-size `24`-byte record.

### 4.2 Concrete Rust & `fc::raw` Wire Structs

All multi-byte integers are little-endian `fc::raw` encodings; all timestamps and latencies are integer milliseconds or microseconds. Zero floating-point types exist on the wire.

```rust
/// NetMessage variant tag 15 (strictly gated on negotiated `+topo1` capability).
pub const NET_MSG_TOPOLOGY_REPORT_TAG: u32 = 15;

/// Hard SB-06 wire size ceiling for a single SignedTopologyReport frame (4 KiB).
pub const MAX_TOPOLOGY_REPORT_BYTES: usize = 4_096;

/// Maximum peer edges permitted in a single report (covers 21 active + up to 43 standby BPs).
pub const MAX_TOPOLOGY_EDGES: usize = 64;

/// Maximum gossip hop count (TTL decremented by 1 on each valid relay).
pub const MAX_TOPOLOGY_TTL: u8 = 8;

/// Compact per-peer edge telemetry (exact fixed size: 24 bytes on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerEdgeMetric {
    /// Target producer account name (canonical 64-bit Antelope Name; NEVER an IP).
    pub peer_producer: Name,          // 8 B
    /// Passive TimeMessage RTT median in milliseconds (u16::MAX = unavailable).
    pub rtt_p50_ms: u16,              // 2 B
    /// Passive TimeMessage RTT 95th percentile in milliseconds (u16::MAX = unavailable).
    pub rtt_p95_ms: u16,              // 2 B
    /// Integer EWMA RTT jitter in milliseconds (RFC 3550-style |rtt_i - rtt_{i-1}|).
    pub jitter_ms: u16,               // 2 B
    /// Unanswered keepalive / loss rate in basis points (0..=10_000; 100 = 1.00%).
    pub loss_bps: u16,                // 2 B
    /// End-to-end block propagation lag p50: clamp(first_seen_utc - block_ts, 0, 65534) ms.
    pub block_prop_p50_ms: u16,       // 2 B
    /// End-to-end block propagation lag p95 in milliseconds (u16::MAX = no blocks seen).
    pub block_prop_p95_ms: u16,       // 2 B
    /// Savanna vote arrival latency p50 relative to block first_seen_ms (u16::MAX = N/A).
    pub vote_latency_p50_ms: u16,     // 2 B
    /// Packed bitfield:
    /// - bits 15..12: flags (bit 15 = DIRECT_P2P_PEER, bit 14 = FINALIZER_VOTES_SEEN,
    ///                       bit 13 = CLOCK_OFFSET_CORRECTED, bit 12 = RESERVED)
    /// - bits 11..0:  measurement sample count clamped to 0..=4095
    pub flags_and_samples: u16,       // 2 B
} // Total: 24 bytes

/// Compact self-reported local node health & apply metrics (exact fixed size: 24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeSelfMetrics {
    /// Local block apply total_us p50 over the reporting epoch (microseconds).
    pub apply_p50_us: u32,            // 4 B
    /// Local block apply total_us p99 over the reporting epoch (microseconds).
    pub apply_p99_us: u32,            // 4 B
    /// Local block apply total_us max over the reporting epoch (microseconds).
    pub apply_max_us: u32,            // 4 B
    /// Savanna vote participation observed for this node's finalizer (0..=10_000 bps; u16::MAX = N/A).
    pub vote_participation_bps: u16,  // 2 B
    /// Local head lag behind best peer head at report time (blocks).
    pub head_lag_blocks: u16,         // 2 B
    /// Missed production slots attributed to this producer during the epoch.
    pub missed_slots_epoch: u16,      // 2 B
    /// Total currently connected P2P peers (inbound + outbound).
    pub active_peers: u16,            // 2 B
    /// Peak observed ratio (local_apply_us * 100) / max(billed_cpu_us, 1) capped at u16::MAX
    /// (e.g., Alcor Phase 10: 200_000 us / 1_340 us -> 14_925 = 149.25x skew).
    pub peak_cpu_skew_x100: u16,      // 2 B
    /// Reserved flags / client capabilities bitmask (0 in v1).
    pub reserved: u16,                // 2 B
} // Total: 24 bytes

/// Signed body of a periodic topology report (canonical fc::raw encoding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyReportBody {
    /// Protocol schema version (must be 1).
    pub version: u8,                  // 1 B
    /// Target chain ID prefix (first 8 bytes of Checksum256; full 32 B chain_id in signing digest).
    pub chain_id_prefix: [u8; 8],     // 8 B
    /// Reporting producer account Name (must exist in active or configured standby schedule).
    pub reporter: Name,               // 8 B
    /// Epoch index: unix_utc_secs / epoch_duration_secs.
    pub epoch_id: u64,                // 8 B
    /// Monotonically increasing sequence number per reporter (persisted or time-seeded).
    pub seq: u64,                     // 8 B
    /// UTC report creation time in milliseconds since Unix epoch.
    pub timestamp_ms: u64,            // 8 B
    /// Active ProducerAuthoritySchedule::version observed by reporter when building this report.
    pub schedule_version: u32,        // 4 B
    /// Local execution, CPU skew, and finality participation summary.
    pub self_metrics: NodeSelfMetrics,// 24 B
    /// Strictly ascending by `peer_producer.as_u64()` with unique entries (len <= MAX_TOPOLOGY_EDGES).
    pub edges: Vec<PeerEdgeMetric>,   // 1 B varuint + 24 B * E
}

/// Cryptographic authentication envelope rooted in existing on-chain BP keys (zero new PKI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologySignerAuth {
    /// Variant 0 (Optional single-box dev/testnet fallback):
    /// Signed directly by reporter's active BlockSigningAuthority (single key or WTMsig Vec).
    /// Supports K1, R1, ED, and future ML-DSA-87 keys already registered in ProducerAuthoritySchedule.
    ProducerBlockKey {
        signatures: Vec<WireSignature>,
    },
    /// Variant 1 (Optional finalizer-host fallback):
    /// Signed directly by a Savanna finalizer BLS12-381 key registered in active FinalizerPolicy.
    FinalizerBlsKey {
        finalizer_key: WireBlsPublicKey,
        signature: WireBlsSignature,
    },
    /// Variant 2 (RECOMMENDED PRODUCTION DEFAULT FOR SENTRIES):
    /// Offline/producer-signed `SentryPeeringCert` (Section 9.1.C) + live signature by the sentry's
    /// disposable `sentry_peering_privkey` — hot block-signing & BLS finalizer keys NEVER touch sentries.
    DelegatedSentryCert {
        cert: SentryPeeringCert,
        live_signature: WireSignature,
    },
}

/// Top-level wire payload for NetMessage variant 15.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSignedTopologyReport {
    /// Remaining gossip hop count (not covered by signature; decremented before relay).
    pub ttl: u8,
    /// Authenticated report body.
    pub body: TopologyReportBody,
    /// Existing on-chain producer or finalizer signature over domain-separated digest.
    pub auth: TopologySignerAuth,
}
```

### 4.3 Cryptographic Domain Separation & Verification Against `ChainState`

Zero new keys, zero certificates, and zero off-chain registries are required:

1. **Signing Digest (Strict Domain Separation):**
   ```text
   digest = SHA-256(
       b"antelope-topology-report-v1\0"
       || full_chain_id_32_bytes
       || fc_encode(report.body)
   )
   ```
   Because `b"antelope-topology-report-v1\0"` is prepended before `chain_id`, a topology signature can **never** be replayed as a block header signature (which hashes `header_digest || chain_id || ...`), a transaction signature, or a Savanna vote (`strong_digest` with BLS `_NUL_` DST). For `FinalizerBlsKey`, signing uses a dedicated BLS DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_ANTELOPE_TOPO_V1_`.
2. **Authoritative Schedule Lookup from `ChainState`:**
   - Read the node's current active `ProducerAuthoritySchedule` (and, if chain-configured, top-`N` standby producers from `eosio::producers` table or pending schedule).
   - For `ProducerBlockKey`: locate `ProducerAuthority` matching `body.reporter`. Verify `signatures` satisfy `BlockSigningAuthority::V0` (`threshold` met by unique matching `KeyWeight` entries, with a strict cap of `<= 8` signatures per report).
   - For `FinalizerBlsKey`: verify `finalizer_key` exists in the active `FinalizerPolicy`, matches the reporter's registered finalizer mapping (if configured), and passes BLS12-381 G1/G2 subgroup + pairing verification.
   - For `DelegatedSentryCert` *(recommended production default for peering sentries)*: verify the 2-step chain defined in Section 9.1.C — first verify `cert` against `body.reporter`'s on-chain block-signing key, Savanna finalizer key, or optional `@peering` permission (checking `cert.producer == body.reporter`, validity window `[not_before_ms, not_after_ms]`, and monotonic `cert_seq >= highest_seen_revoked_before_seq[reporter]`), then verify `live_signature` over `digest` using `cert.sentry_peering_pubkey`. Hot block-signing and finalizer keys never reside on sentry hosts.
   - **Sybil Rejection:** Any report whose `reporter` is not in the active (or configured top-N standby) schedule — or whose signature or `SentryPeeringCert` fails — is immediately rejected, counted under `antelope_topology_reports_rejected_total{reason=...}`, and **never relayed**.
3. **Canonical Edge Ordering Invariant:** `body.edges` MUST be strictly ascending by `peer_producer.as_u64()` with zero duplicates and `peer_producer != body.reporter`. Non-canonical edge arrays fail `FcDecode` validation immediately, ensuring unique signing digests and `O(E)` merge operations.

### 4.4 Wire Byte Budget & Network Bandwidth Overhead

| Scenario | Header + `ttl` + `self_metrics` | Edges (`24 B` each) | Auth Envelope | Total Frame Size | Network Traffic per Link (`60 s` cadence, 21 BPs) | Network Traffic per Link (`120 s` cadence, 21 BPs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **21-BP Active Set (`SentryPeeringCert`, recommended)** | `70 B` | `20 × 24 = 480 B` | `~217 B` (`~150 B` cert + `67 B` live sig) | **`~767 B`** | **`268 B/s`** (`2.15 kbps`) | **`134 B/s`** (`1.07 kbps`) |
| **Standard 21-BP Active Set (Direct K1/R1 sig)** | `70 B` | `20 × 24 = 480 B` | `67 B` (`1` K1 sig) | **`617 B`** | **`216 B/s`** (`1.73 kbps`) | **`108 B/s`** (`0.86 kbps`) |
| **21-BP Active Set (2-of-3 WTMsig K1)** | `70 B` | `480 B` | `132 B` (`2` K1 sigs) | **`682 B`** | **`239 B/s`** (`1.91 kbps`) | **`119 B/s`** (`0.95 kbps`) |
| **21-BP Active Set (BLS Finalizer Key)** | `70 B` | `480 B` | `291 B` (`96 B` pk + `192 B` sig + tags) | **`841 B`** | **`294 B/s`** (`2.35 kbps`) | **`147 B/s`** (`1.18 kbps`) |
| **Expanded Top-42 Active + Standby (K1)** | `70 B` | `41 × 24 = 984 B` | `67 B` | **`1,121 B`** | **`785 B/s`** (`6.28 kbps`, 42 reporters) | **`392 B/s`** (`3.14 kbps`) |
| **Hard Protocol Ceiling (`64` edges)** | `70 B` | `1,536 B` | `<= 520 B` | **`<= 2,126 B`** (`< 4 KiB` cap) | Well below `0.05%` of Savanna P2P traffic | Negligible |

Even at the most aggressive `60 s` cadence across 21 producers, topology gossip consumes **`< 2 kbps`** per P2P link — less than **0.01%** of normal block and Savanna vote traffic on a 200 ms Alcor chain.

---

## 5. Passive Measurement Pipeline (Zero Extra Ping Flood)

Every metric is harvested passively from traffic `antelope-node` already sends and receives. Zero synthetic probe traffic is injected into the network.

### 5.1 Metric 1: Transport RTT, Jitter & Loss (`TimeMessage`)

`p2p_server.rs` (`DEFAULT_KEEPALIVE_INTERVAL = 10 s`) already exchanges `TimeMessage { org, rec, xmt, dst }` pings with every handshaked peer:

- **Monotonic RTT (Immune to NTP Step Jumps):** Alongside sending a keepalive ping (`org = 0, xmt = local_utc_ns`), record `(xmt, Instant::now())` in the peer's connection state. When the matching reply (`reply.org == last_xmt`) arrives, measure:
  ```text
  rtt_us = (Instant::now() - sent_instant).as_micros()
  rtt_ms = (rtt_us + 500) / 1_000   // integer rounding; includes peer processing time
  ```
- **Integer Jitter (RFC 3550-style EWMA, `1/16` smoothing, zero floats):**
  ```text
  delta_us = abs_diff(rtt_us, prev_rtt_us)
  jitter_us = jitter_us + (delta_us - jitter_us) / 16   // exact signed integer shift
  ```
- **Loss Rate (`loss_bps`):** Over the rolling epoch window, `loss_bps = min(10_000, (unanswered_pings * 10_000) / max(sent_pings, 1))`, supplemented by unexpected mid-epoch TCP disconnects/reconnects.
- **Clock-Offset Estimation (`TimeMessage` NTP 4-timestamp formula):**
  ```text
  clock_offset_ns = ((rec - org) + (xmt - dst)) / 2
  ```
  Maintaining a median `clock_offset_ms` across all connected peers lets the node detect local NTP drift (`|median_offset_ms| > 25 ms`) and set `CLOCK_OFFSET_CORRECTED` before computing block propagation lag.

### 5.2 Metric 2: End-to-End Block Propagation Lag

When a valid `SignedBlock` arrives for the **first time** on any peer (before deduplication discards subsequent copies):

```text
block_slot_utc_ms = timing.slot_to_unix_ms(block.header.header.timestamp)
adjusted_seen_ms  = local_utc_ms + median_peer_clock_offset_ms
prop_lag_ms       = clamp_i64(adjusted_seen_ms - block_slot_utc_ms, 0, 65_534) as u16
```

Samples are bucketed by `block.header.header.producer` (`Name`) over the epoch into bounded fixed-capacity integer histograms/ring buffers (`MAX_SAMPLES = 512` per producer) to yield exact integer `block_prop_p50_ms` and `block_prop_p95_ms`. Unlike raw link RTT, end-to-end propagation lag captures multi-hop relay topology, block serialization/transmission time, and producer release delay (e.g., late block signing).

### 5.3 Metric 3: Local Block Apply Time & Hardware / CPU Billing Skew

`antelope-chain` already emits `BlockExecutionProfile` (`total_us`, `header_qc_us`, `trx_exec_us`, `wasm_exec_us`, `state_commit_us`, `lib_flush_us`) into `TelemetryHub` (`monitor.rs:158`):

- For every applied remote block in the epoch, record `profile.total_us` into a bounded integer sample buffer and report exact integer `apply_p50_us`, `apply_p99_us`, and `apply_max_us` in `NodeSelfMetrics`.
- Simultaneously compute the block's total producer-billed CPU (`billed_cpu_us = sum(receipt.cpu_usage_us)` across `block.transactions`, floored at `1_000 µs` to ignore empty-block noise):
  ```text
  block_skew_x100 = min(u16::MAX as u64, (profile.total_us * 100) / max(billed_cpu_us, 1_000)) as u16
  ```
- **Why this catches the Alcor Phase 10 burst immediately:** On a normal block, `antelope-rust` applies in `~670 µs` against `~500–1,000 µs` billed (`peak_cpu_skew_x100 ≈ 100`, i.e., `1.0×`). On the Alcor Phase 10 burst (`1,340 µs` producer billing vs `200,000 µs` validator apply), affected validators immediately report `apply_p99_us = 200_000` and `peak_cpu_skew_x100 = 14_925` (`149.25×` skew) — triggering an unmistakable network-wide CPU-skew alert even while the producer itself looks completely green!

### 5.4 Metric 4: Savanna Vote Propagation & Participation

Tapped directly inside `crates/node/antelope-node/src/vote_processor.rs` upon verifying each `VoteMessage` (and `WirePqVoteMessage`):

- **Vote Latency (`vote_latency_p50_ms`):** For each verified vote on `block_id` whose block was already seen locally at `block_first_seen_ms`:
  ```text
  vote_lag_ms = clamp_i64(vote_arrived_ms - block_first_seen_ms, 0, 65_534) as u16
  ```
  Attributed to the finalizer's mapped `producer_name` (via active `FinalizerPolicy` + on-chain finalizer-to-producer binding).
- **Vote Participation (`vote_participation_bps`):** Count unique blocks in the epoch for which the finalizer's vote arrived (either via gossip `VoteMessage` or embedded inside a subsequent block's `QuorumCertificateExtension` bitset), divided by total finalized blocks in the epoch:
  ```text
  vote_participation_bps = min(10_000, (voted_blocks * 10_000) / max(finalized_blocks, 1)) as u16
  ```
  This detects both silent finalizers (`< 90%` participation) and slow-relaying finalizers (votes only appearing via QC inclusion rather than direct gossip).

### 5.5 Attributing Direct P2P Links to `producer_name` (Without Gossiping IPs)

Because Antelope P2P sockets do not natively carry a producer account name in `HandshakeMessage`, a node maps a direct TCP connection to a `producer_name` for `rtt_p50_ms` / `jitter_ms` / `loss_bps` reporting using a strict priority hierarchy:

1. **Mutual `+bpauth2` Session Identity (Highest Cryptographic Trust):** When a connection completes the opt-in `+bpauth2` mutual challenge-response (2-step `SentryPeeringCert` chain rooted in on-chain keys, or direct key fallback in dev/testnet — Section 9.1), `PeerRegistry` cryptographically binds that socket directly to the peer's verified `producer_name` from `ChainState` with zero manual configuration.
2. **Operator Local Peer Labels:** Optional local-only mapping in `[topology.peer_labels]` (`"peer-endpoint" = "producername"`) — never transmitted over the wire (useful for Spring peers or links with `bp_auth_mode = "off"`).
3. **Optional Spring Handshake Key Match:** If the peer populates `HandshakeMessage::key` + `sig` (existing Spring `peer-key` / `peer-private-key` authentication) matching a key in active `ProducerAuthoritySchedule`, the connection is cryptographically bound to that `producer_name`.
4. **Observed Direct-Hop Attribution (Fallback for `block_prop` / `vote_latency`):** Even without a direct link label, `block_prop_p50_ms` / `block_prop_p95_ms` and `vote_latency_p50_ms` are *always* cryptographically self-attributing because every block header is signed by `header.producer` and every vote is signed by `finalizer_key`. In that case, `DIRECT_P2P_PEER = 0` and `rtt_p50_ms = u16::MAX` (unavailable) while end-to-end propagation metrics are still reported cleanly.

---

## 6. Gossip Propagation, Anti-Gaming & Outlier Resistance

### 6.1 Cadence, Freshness & Replay Protection

- **Epoch Clock:** `epoch_id = unix_utc_secs / epoch_duration_secs` (configurable `60..=300 s`, chain default `120 s`).
- **Staggered Emission:** Each eligible producer emits its report at `epoch_start + (SHA256(chain_id || reporter || epoch_id)[0..2] % (epoch_duration_secs / 6))` seconds, spreading 21 reports smoothly across the first ~10–20 seconds of each epoch.
- **Strict Freshness & Monotonicity Checks (Reject Before Relay):**
  1. `report.body.version == 1` and `report.body.chain_id_prefix == local_chain_id[0..8]`.
  2. `report.body.epoch_id >= current_epoch.saturating_sub(1)` and `report.body.epoch_id <= current_epoch.saturating_add(1)` (tolerates minor boundary skew across epochs).
  3. `abs_diff(report.body.timestamp_ms, local_utc_ms) <= 2 * epoch_duration_ms`.
  4. **Monotonic Sequence:** `report.body.seq > last_accepted_seq[reporter]` (prevents replay of old reports and replacement within the same epoch unless strictly newer; rate-limited to at most `2` sequence updates per reporter per epoch to prevent spam).
  5. **Deduplication & Hop Bound:** Keyed by `(reporter, epoch_id, seq)` in a bounded LRU (`2,048` entries). If `ttl > 1`, decrement `ttl -= 1` and relay to all `+topo1` peers except the ingress peer.

### 6.2 Anti-Gaming & Outlier Resistance (All Integer Arithmetic)

A dishonest or misconfigured producer might try to report `rtt_p50_ms = 1 ms` to every peer in order to hijack Consumer 1 peering priority or Consumer 2 schedule adjacency. Three layered integer defenses neutralize unilateral and small-clique manipulation:

#### Defense 1: Symmetric Edge Corroboration (`A <-> B`)

For any unordered pair `{A, B}` (`A < B` by `Name::as_u64()`), let `d_AB` be `A`'s reported `rtt_p50_ms` to `B`, and `d_BA` be `B`'s reported `rtt_p50_ms` to `A`:

1. **Both sides reported (`d_AB != u16::MAX && d_BA != u16::MAX`):**
   - Compute `lo = min(d_AB, d_BA)`, `hi = max(d_AB, d_BA)`, `diff = hi - lo`.
   - Asymmetry tolerance: `tol = max(15, lo / 4)` ms (25% relative or 15 ms floor).
   - If `diff <= tol`: edge is **CORROBORATED**; symmetric RTT is integer midpoint `(lo + hi) / 2`.
   - If `diff > tol`: flag edge as **`ASYMMETRIC_OUTLIER`**. To make under-reporting (`1 ms` lie) strictly unprofitable, **never take `min` or midpoint** — use the conservative upper estimator `hi` (`max(d_AB, d_BA)`) for routing/schedule optimization and increment `asymmetry_strikes` on the lower-reporting side!
2. **Only one side reported:**
   - Mark edge `UNILATERAL` (lower confidence weight); apply a conservative penalty (`+25%`, min `+15 ms`) if used for schedule optimization, or cross-check against `block_prop_p50_ms` from `B` to `A` (since physical block propagation cannot beat one-way speed of light `rtt / 2`).
   - Crucially, **unilateral self-claims alone cannot lower an edge below its 2-hop triangle lower bound**.

#### Defense 2: Triangle-Inequality Consistency Check

For every ordered triple of producers `(A, B, C)` where edges exist in the current corroborated graph, internet RTT approximately obeys the metric triangle inequality (allowing a generous `SLACK_MS = 20 ms` for non-shortest BGP paths and queuing jitter). An edge `(A, C)` reported significantly *shorter* than implied by peers is physically impossible:

```text
d_claimed(A, C) + SLACK_MS < abs_diff(d_corroborated(A, B), d_corroborated(B, C))
```

For example, claiming `A` is `1 ms` from both Frankfurt and Tokyo while Frankfurt–Tokyo is corroborated at `230 ms` immediately violates the inequality above.

- For each reporter `R`, count the fraction of triangles where `R`'s claimed edges cause a reverse-triangle impossibility (`violation_bps`).
- If `violation_bps > 3_000` (`> 30%` of triangles violated across `>= 4` triangles):
  - Tag reporter `R` with `TRIANGLE_ANOMALY`.
  - Exclude `R`'s unilateral claims from the Topology Map and rely strictly on peers' inbound measurements of `R` (`d_peer_to_R` and `block_prop_p50_ms(R)`).
  - **Result:** Neither a single liar nor a small colluding pair can forge impossible proximity to the rest of the network.

#### Defense 3: Multi-Epoch Rolling Integer Median + Trimmed Mean

- Maintain a rolling window of the last `W = 5` converged epochs (e.g., `10 min` at `120 s` cadence) per unordered edge `{A, B}` and per node `A`.
- **Canonical Edge Metric:** Exact integer **lower-median** over the up-to-`W` corroborated epoch values (sort ascending, pick `vals[(len - 1) / 2]`). Single-epoch BGP hiccups, packet bursts, or brief outages cannot shift the median.
- **Diagnostic Trimmed Mean:** For Monitor WebUI trends, drop the single highest and lowest epoch sample when `len >= 5` and take the integer mean of the middle `len - 2` samples.
- **Unobserved Edge Imputation (Never Zero):** If `{A, B}` has zero corroborated samples over the window, impute via integer shortest 2-hop path `min_K(d(A, K) + d(K, B))` (capped at `500 ms`), falling back to the network-wide edge `p90` (or `DEFAULT_UNKNOWN_RTT_MS = 250 ms`) if disconnected. Unobserved edges are **never** treated as `0 ms`.

---

## 7. Deterministic Topology Map & `topology_digest`

Both Consumer 1 (smart auto-peering) and Consumer 2 (schedule ordering) consume a single immutable `TopologyMapSnapshot` built strictly with integer arithmetic so any two nodes observing the same set of signed reports for epoch `E` compute **bit-identical** outputs.

### 7.1 Integer Determinism Invariants

1. **Zero floating-point (`f32`/`f64`)** anywhere in aggregation, outlier filtering, anomaly thresholds, peering selection, or schedule optimization.
2. **Ordered containers only:** `BTreeMap<Name, ...>` and `BTreeSet<Name>` (using `Name::as_u64()` order) — never `HashMap` iteration order.
3. **Canonical Tie-Breaking:** Whenever two peers, edges, or candidate tours have equal integer cost, the smaller `Name::as_u64()` (or lexicographically smaller `Vec<u64>` of `Name::as_u64()` values) wins deterministically.
4. **Canonical `topology_digest`:**
   ```rust
   /// Deterministic snapshot digest committed over the converged epoch state.
   /// Two nodes with identical accepted reports for `epoch_id` produce the exact same 32-byte digest.
   pub fn compute_topology_digest(
       chain_id: Checksum256,
       epoch_id: u64,
       schedule_version: u32,
       nodes: &[CanonicalNodeSummary],       // strictly sorted by producer.as_u64()
       edges: &[CanonicalCorroboratedEdge],  // strictly sorted by (a.as_u64(), b.as_u64()), a < b
   ) -> Checksum256
   ```
   Encoded as `SHA-256(b"antelope-topology-map-v1\0" || chain_id || epoch_id_le || schedule_version_le || fc_encode(nodes) || fc_encode(edges))`.

---

## 8. Dual Consumers (Equal Priority, Chain-Configurable)

Both consumers are first-class citizens driven by `TopologyMapSnapshot` and toggled independently per node (`[topology]`) and per chain (`specs/*.toml`).

### 8.1 Consumer 1 — Operational Intelligence & Smart Auto-Peering (Tier 1)

#### A. Read-Only Monitor Endpoint, Prometheus & WebUI Graph

Preserving `monitor.rs`'s strict security boundary (`GET`/`HEAD` only, isolated `--monitor-listen`, zero consensus lock contention via lock-minimal `Arc<RwLock<TopologyMapSnapshot>>` analogous to `SharedStateCommitment`):

1. **JSON API (`GET /v1/monitor/topology` on `--monitor-listen`, aliased at `/api/topology`):**
   Returns:
   - `epoch_id`, `schedule_version`, `topology_digest`, `converged_reporters` / `active_producers`,
   - `nodes[]`: per-producer `apply_p50_us`, `apply_p99_us`, `peak_cpu_skew_x100`, `vote_participation_bps`, `anomaly_flags`,
   - `edges[]`: corroborated `(a, b, rtt_p50_ms, rtt_p95_ms, jitter_ms, loss_bps, block_prop_p50_ms, vote_latency_p50_ms, status)`,
   - `anomalies[]`: active structured alerts with severity (`warn` / `critical`),
   - `peering_plan`: local node's pinned + `k` fast-path + `m` diversity peer selection,
   - `schedule_recommendation`: Tier 2 current vs. recommended ring diff, improvement metrics, and hysteresis status.
2. **Prometheus Exposition (`/metrics` on `--monitor-listen`):**
   - `antelope_topology_epoch_id` (gauge)
   - `antelope_topology_reporters_active` (gauge)
   - `antelope_topology_reports_valid_total` / `antelope_topology_reports_rejected_total{reason}` (counters)
   - `antelope_topology_edge_rtt_p50_ms{src,dst}` & `antelope_topology_edge_rtt_p95_ms{src,dst}` (gauges, opt-in full-matrix label toggle to cap Prometheus cardinality on small scrape targets; summary quantiles always enabled)
   - `antelope_topology_block_prop_p95_ms{producer}` (gauge)
   - `antelope_topology_apply_p99_us{producer}` & `antelope_topology_cpu_skew_x100{producer}` (gauges)
   - `antelope_topology_vote_participation_bps{finalizer}` & `antelope_topology_vote_latency_p50_ms{finalizer}` (gauges)
   - `antelope_topology_anomalies_active{kind}` (gauge)
   - `antelope_topology_schedule_improvement_bps` (gauge)
3. **Monitor WebUI (`monitor_ui.html`):**
   - Adds a zero-dependency HTML5 Canvas **"Topology"** tab rendering the 21-BP mesh graph with latency color bands (`< 40 ms` green, `40–120 ms` amber, `> 120 ms` red), dashed lines for `ASYMMETRIC_OUTLIER` edges, pulsing badges on nodes with `CPU_SKEW` or `FINALIZER_LAG`, and a side-by-side ring overlay comparing the current on-chain schedule against the Tier 2 recommended tour.

#### B. Deterministic Anomaly Detection Rules

| Anomaly Code | Trigger Condition (Integer) | Operational Meaning |
| :--- | :--- | :--- |
| **`CPU_BILLING_SKEW`** | `node.apply_p99_us > block_interval_us / 2` OR (`node.apply_p99_us > 5 * network_median_apply_p99_us` AND `node.peak_cpu_skew_x100 >= 500`) | Catches hardware/billing skew (e.g., Alcor Phase 10 `1.34 ms` billed vs `~200 ms` validator apply) before validators miss slots or fork. |
| **`FINALIZER_SILENT_OR_SLOW`** | `vote_participation_bps < 9_000` OR `vote_latency_p50_ms > block_interval_ms` | Surfaces degraded Savanna finalizers well before `halt_weight = 7` threatens instant finality. |
| **`ASYMMETRIC_LINK`** | `abs_diff(d_AB, d_BA) > max(15, min(d_AB, d_BA) / 4)` | Identifies broken BGP routing, overloaded relay, or spoofed latency claim. |
| **`TRIANGLE_ANOMALY`** | `reporter_violation_bps > 3_000` (`>= 4` triangles) | Flags misconfigured clocks/NAT hairpins or dishonest latency spoofing. |
| **`ECLIPSE_PARTITION_RISK`** | Local active peer set has `< 2` peers with `rtt_p50_ms >= 40 ms` (100% single-region cluster) OR estimated graph min-cut `<= 1` | Alerts operator that local peering is over-concentrated in a single region/ASN. |

#### C. Deterministic Smart Auto-Peering (`k` Fast-Path + `m` Diversity)

When `[topology.auto_peering].enabled = true` (opt-in, default `false` during initial rollout):

1. **Operator-Pinned Peers & Deny-Lists Always Honored:** Every peer listed in `[p2p].peers` and `[topology.auto_peering].pinned_peers` is immutable and **never** evicted or replaced; every IP/CIDR or producer in `[p2p.bp_peering].deny_cidrs` / `deny_producers` is unconditionally rejected before dialing.
2. **Candidate Address Resolution (Zero Public IP Leakage):** Auto-peering maps candidate `producer_name`s to dialable `host:port` endpoints from either:
   - **Mode A (Static / Public Directory):** Operator-configured local peer directories (`[topology.peer_directory]`) or an explicitly operator-approved public `bp.json` peer catalog — never from `NetMessage 15` topology gossip.
   - **Mode B (Opt-In Encrypted BP Auto-Peering — Section 9):** Decrypted, on-chain authenticated `BpEndpointAnnouncement` envelopes (`NetMessage 16`, `+bpauth2`), which support **multiple regional sentries per BP** (`region_hint`, `role`, `priority`) and execute live zero-restart make-before-break `PeerRegistry` rotation (Section 9.3–9.4).
3. **Deterministic Slot Allocation (`remaining_slots = max_auto_peers`):**
   - **Fast-Path Set (`k` peers, default `k = 4`):** Select the `k` healthy (`loss_bps < 200`, `head_lag_blocks <= 2`, not flagged `TRIANGLE_ANOMALY`) unpinned candidates with lowest integer score (tie-breaking by `v.as_u64()` ascending) to guarantee minimum latency for live block and Savanna vote delivery:
     ```text
     fast_cost(self, v) = rtt_p50_ms(self, v)
                        + (rtt_p95_ms(self, v).saturating_sub(rtt_p50_ms(self, v))) / 2
                        + block_prop_p50_ms(v) / 2
                        + loss_bps(self, v)
     ```
   - **Cross-Region Diversity Set (`m` peers, default `m = 3`):** Given the already-selected set `S = pinned U fast`, iteratively pick `m` healthy candidates maximizing **minimum corroborated RTT to `S`** (deterministic farthest-first traversal), subject to `rtt_p50_ms(self, v) <= max_diversity_rtt_ms` (default `280 ms`) and `loss_bps(self, v) < 200`, tie-breaking by lower `fast_cost(self, v)` then `v.as_u64()`, guaranteeing geographic/routing diversity across continents to defeat regional partitions and eclipse attacks:
     ```text
     diversity_score(v, S) = min_{s in S} rtt_p50_ms(v, s)
     ```
4. **Anti-Flap Churn Guard:** Rotate at most **`1` auto-peer per `churn_cooldown_secs` (`600 s`)**, and only if the replacement improves the relevant slot metric by `>= 15%` (`1_500 bps`) across `>= 3` consecutive epochs.

---

### 8.2 Consumer 2 — Deterministic Latency-Optimal Producer Schedule Ordering (Tier 2)

#### A. Objective Function (Total Handoff + Worst-Hop Bound)

In Antelope Savanna, producer `p_i` produces `blocks_per_round` consecutive blocks (`30` on Alcor, `12` on Vaulta/Telos) and hands off to `p_{(i+1) mod N}`. A single bad handoff hop exceeding half the block interval (`> 100 ms` on 200 ms Alcor, `> 250 ms` on 500 ms Vaulta) hurts far more than small differences on fast hops.

For any two producers `(u, v)`, define the symmetric integer handoff cost `C(u, v) -> u64`:

```rust
/// Strictly integer handoff cost between consecutive producers u -> v (milliseconds-equivalent).
fn handoff_cost(edge: &CanonicalCorroboratedEdge, block_interval_ms: u32) -> u64 {
    let base_rtt = u64::from(edge.rtt_p50_ms);
    let tail_jitter = u64::from(edge.rtt_p95_ms.saturating_sub(edge.rtt_p50_ms)) / 2;
    let loss_penalty = u64::from(edge.loss_bps) * 2; // 1% loss (100 bps) -> +200 ms penalty

    // Soft-wall worst-hop penalty: strongly discourage hops whose p95 exceeds half a block slot
    // (100 ms on 200 ms Alcor; 250 ms on 500 ms Vaulta/Telos).
    let hop_danger_ms = u64::from(block_interval_ms / 2);
    let excess = u64::from(edge.rtt_p95_ms).saturating_sub(hop_danger_ms);
    let worst_hop_penalty = (excess * excess) / 10; // quadratic integer penalty above danger line

    base_rtt + tail_jitter + loss_penalty + worst_hop_penalty
}
```

#### B. Canonical Integer Tour Solver (Multi-Start Nearest-Neighbor + Deterministic 2-Opt + Or-Opt)

For `N = 21` active producers (or up to `N = 42`), a multi-start integer heuristic finds near-global-optimal tours in **`< 200 µs`** with 100% deterministic execution across x86-64, ARM64, Linux, macOS, and Windows:

```rust
/// Deterministic integer TSP solver for cyclic producer schedule ordering.
/// Input `producers` MUST be sorted strictly ascending by `Name::as_u64()`.
pub fn solve_optimal_schedule(
    producers: &[Name],
    cost: &dyn Fn(usize, usize) -> u64, // symmetric integer cost matrix
) -> Vec<Name> {
    let n = producers.len();
    if n <= 3 {
        return producers.to_vec();
    }

    let tour_cost = |tour: &[usize]| -> u64 {
        (0..n).map(|i| cost(tour[i], tour[(i + 1) % n])).sum()
    };

    let mut best_tour: Option<Vec<usize>> = None;
    let mut best_cost = u64::MAX;

    // 1. Multi-start Greedy Nearest-Neighbor from every starting producer (n = 21 starts)
    for start in 0..n {
        let mut tour = Vec::with_capacity(n);
        let mut visited = vec![false; n];
        tour.push(start);
        visited[start] = true;

        for _ in 1..n {
            let cur = *tour.last().unwrap();
            let mut next_idx = 0usize;
            let mut next_c = u64::MAX;
            for cand in 0..n {
                if visited[cand] {
                    continue;
                }
                let c = cost(cur, cand);
                // Canonical tie-break: smaller `cand` index == smaller Name::as_u64()
                if c < next_c {
                    next_c = c;
                    next_idx = cand;
                }
            }
            visited[next_idx] = true;
            tour.push(next_idx);
        }

        // 2. Deterministic 2-Opt refinement (canonical best-improvement scan)
        for _iter in 0..1_000 {
            let mut best_gain = 0u64;
            let mut best_move: Option<(usize, usize)> = None;
            for i in 0..n {
                let a = tour[i];
                let b = tour[(i + 1) % n];
                for j in (i + 2)..n {
                    if i == 0 && j == n - 1 {
                        continue; // adjacent edges on ring
                    }
                    let c = tour[j];
                    let d = tour[(j + 1) % n];
                    let old_e = cost(a, b) + cost(c, d);
                    let new_e = cost(a, c) + cost(b, d);
                    if new_e < old_e {
                        let gain = old_e - new_e;
                        if gain > best_gain {
                            best_gain = gain;
                            best_move = Some((i, j));
                        }
                    }
                }
            }
            match best_move {
                Some((i, j)) => tour[(i + 1)..=j].reverse(),
                None => break,
            }
        }

        // 3. Deterministic Or-Opt (single-producer relocate pass, handles outlier BPs cleanly)
        for _iter in 0..256 {
            let mut improved = false;
            'outer: for i in 0..n {
                let prev = tour[(i + n - 1) % n];
                let node = tour[i];
                let next = tour[(i + 1) % n];
                let remove_gain = (cost(prev, node) + cost(node, next))
                    .saturating_sub(cost(prev, next));
                for j in 0..n {
                    if j == i || (j + 1) % n == i {
                        continue;
                    }
                    let u = tour[j];
                    let v = tour[(j + 1) % n];
                    let insert_cost = (cost(u, node) + cost(node, v))
                        .saturating_sub(cost(u, v));
                    if insert_cost < remove_gain {
                        let elem = tour.remove(i);
                        let target = if j < i { j + 1 } else { j };
                        tour.insert(target, elem);
                        improved = true;
                        break 'outer;
                    }
                }
            }
            if !improved {
                break;
            }
        }

        // 4. Canonicalize cyclic orientation: index 0 = producer[0], tour[1] < tour[n-1]
        let pos0 = tour.iter().position(|&x| x == 0).unwrap();
        tour.rotate_left(pos0);
        if tour[1] > tour[n - 1] {
            tour[1..].reverse();
        }

        let c = tour_cost(&tour);
        let better = match &best_tour {
            None => true,
            Some(prev) => c < best_cost || (c == best_cost && tour < *prev),
        };
        if better {
            best_cost = c;
            best_tour = Some(tour);
        }
    }

    best_tour.unwrap().into_iter().map(|idx| producers[idx]).collect()
}
```

#### C. Stability Hysteresis & Anti-Thrashing Gate

To guarantee producer schedules never oscillate on `2 ms` network jitter:

A new schedule recommendation `T_opt` is emitted as **actionable** (vs. `status = "hold_hysteresis"`) if and only if **all** of the following hold:

1. **Minimum Coverage:** At least `>= 75%` of active producers (`>= 16 / 21`) have converged corroborated reports in the rolling 5-epoch window.
2. **Material Gain Threshold:**
   - Total ring handoff cost improves by `>= min_improvement_bps` (default **`1_000 bps` = 10.0%**) **AND** total raw RTT saving `>= min_abs_saving_ms` (default **`150 ms`** across the full 21-BP cycle); **OR**
   - `T_curr` contains a worst-case hop with `rtt_p95_ms > block_interval_ms / 2` that `T_opt` reduces by `>= 25 ms` without worsening total ring RTT.
3. **Sustained Persistence:** The threshold condition holds across `hysteresis_epochs` consecutive epochs (default **`6` epochs** = `12 min` at `120 s` cadence).
4. **Cooldown Window:** At least `schedule_cooldown_secs` (default **`3_600 s` = 1 hour**) has elapsed since the previous accepted schedule version or actionable recommendation.

#### D. Verifiable Off-Chain Output (CLI + Governance Workflow)

Operators and governance tooling can inspect and verify recommendations directly:

```bash
antelope-node topology recommend-schedule \
    --monitor http://127.0.0.1:9090 \
    --format table   # or --json / --msig-diff
```

Every output includes the deterministic `topology_digest`, `epoch_id`, `schedule_version`, current vs. recommended ring, per-hop corroborated `rtt_p50_ms` / `rtt_p95_ms`, total/worst-hop deltas, and hysteresis counters. Any two BPs running `recommend-schedule` on the same converged epoch verify the exact same `topology_digest` and identical producer ordering before co-signing an `eosio` msig update.

#### E. Brief Future Work — Tier 3 (On-Chain / Consensus-Committed Ordering)

Once Tier 1 and Tier 2 prove long-term stability across live testnets and mainnets, Tier 2's integer solver is already consensus-ready by construction (zero floats, deterministic `BTreeMap`, canonical `Name::as_u64()` tie-breaking):

- **System-Contract Path (Zero Hard-Fork):** Active producers periodically submit compact `(epoch_id, topology_digest, recommended_order_hash)` votes to an `eosio` system-contract action (`eosio::submittopo`). When `>= 2/3` (`15 / 21`) active BPs submit the identical `(epoch_id, topology_digest)` and hysteresis is satisfied, `eosio::update_elected_producers` orders the top-21 elected producers using the consensus-agreed permutation instead of alphabetical order.
- **Consensus-Layer Path (Optional Protocol Feature):** Long-term, a chain spec could activate a versioned protocol feature binding the deterministic solver directly to on-chain attested telemetry snapshots. Tier 3 is explicitly deferred until community operational experience validates Tier 1 and Tier 2.

---

## 9. Opt-In Encrypted BP Auto-Peering, Delegated Sentry Auth (`+bpauth2`) & Zero-Restart Live Peer Rotation

While Sections 3–8 solve **topology visibility** and **schedule optimization** with zero IP gossip, BP operators still face a persistent operational bottleneck: onboarding a new BP, adding a regional sentry, or rotating a DDoS-targeted sentry IP requires manual out-of-band IP coordination (chat channels/spreadsheets), hand-editing `[p2p].peers` across 20+ nodes, and restarting `antelope-node`.

This section specifies an **opt-in, zero-new-PKI BP peering plane (`+bpauth2`, `NetMessage` variant `16`)** built directly on `antelope-node`'s existing `PeerRegistry`, `LocalKeyStore`, `x25519-dalek`, and `ring` crates — incorporating production BP security and traffic-isolation refinements (following EOSUSA's operational review). It achieves four goals simultaneously:

1. **Zero hot block-signing or BLS finalizer keys on internet-facing sentries** via compact offline/producer-signed **`SentryPeeringCert`** credentials with monotonic `cert_seq` / `revoked_before_seq` revocation.
2. **Production Edge-to-Private-BP pipeline with safe validated transaction relay (`bp_mesh_tx_policy = "validated_only"` default)** so active producers receive locally executed, subjective-billing-filtered pending transactions across `+bpauth2` links while consensus frames (`signed_block`, Savanna `vote_message`) remain isolated in the high-priority `80 MiB` `PeerQueue`.
3. **Zero manual peering coordination & zero restarts** via authenticated, AEAD-encrypted multi-sentry endpoint announcements (supporting IPv4, IPv6, and validated DNS `hostname:port` entries protected by a strict post-resolution SSRF & DNS-rebinding guard) and make-before-break live `PeerRegistry` rotation.
4. **Zero IP leakage to public followers or Spring nodes** and **100% Spring wire compatibility** whenever `[p2p].bp_auth_mode` is `"off"` or `"prefer"`.

### 9.1 Production BP Pipeline, Delegated `SentryPeeringCert` & Mutual Auth (`+bpauth2`)

#### A. Dedicated Edge -> Private BP Peering Pipeline & `bp_mesh_tx_policy`

Real-world production BPs strictly separate public ingress from private inter-BP peering and air-gapped block production / Savanna signing:

```mermaid
flowchart LR
    Internet["Public Internet\n(Wallets, dApps, Public Peers)"]
    Edge["Public Edge / API / P2P Nodes\n(Subjective Billing & Spam Filtering\nLocal Speculative Tx Execution)"]
    Sentry["Dedicated Private BP Peering Nodes\n(bp_auth_mode = 'required', Zero Public Listener\nHolds ONLY SentryPeeringCert + Disposable Key)"]
    Mesh["Other BPs' Private Peering Nodes\n(+bpauth2 Mutual Auth & AEAD Envelopes)"]
    Prod["Air-Gapped / Internal Producer & Finalizer\n(Holds Hot Block-Signing & BLS Finalizer Keys)"]

    Internet -->|"Raw Public Txs & Sync"| Edge
    Edge -->|"Trusted Internal Link:\nSubjective-Billing-Validated Txs Only"| Sentry
    Sentry <-->|"Blocks & Savanna Votes (80 MiB High-Priority PeerQueue)\n+ Validated Pending Txs (16 MiB Tx Queue, default)"| Mesh
    Sentry <-->|"Internal Private VLAN / WireGuard\nBlocks, Votes & Validated Pending Txs"| Prod
```

To match this production topology without dropping legitimate user transactions before they reach the active block producer, `[p2p].bp_mesh_tx_policy` controls transaction relay across `+bpauth2`-authenticated links:

- **`bp_mesh_tx_policy = "validated_only"` (Default):** Dedicated private BP peering nodes forward **only** pending transactions that have already passed local execution + subjective billing validation (from trusted internal Edge/API nodes or upstream verified BP links) across `+bpauth2` links, ensuring active producers consistently receive valid pending transactions for block inclusion while **never** relaying unvalidated or raw public spam into the BP mesh.
- **`bp_mesh_tx_policy = "blocks_and_votes_only"` (Opt-In):** Disables transaction gossip across `+bpauth2` links (`suppress_tx_gossip = true` on `PeerGossipPolicy`) for operators who deliberately run a separate consensus-only mesh isolated from their transaction-relay tier.
- **Strict `PeerQueue` Priority Isolation (Both Modes):** Even under heavy valid transaction bursts in `"validated_only"` mode, consensus frames (`signed_block`, Savanna `vote_message`, and sync notices) reside strictly in the dedicated high-priority **`80 MiB` consensus `PeerQueue`**, which is **always drained ahead of** the separate **`16 MiB` transaction queue** (and the **`256 KiB` droppable extension queue** for `NetMessage 15/16`). Valid transaction forwarding can never head-of-line block or starve Savanna votes or blocks.

#### B. Listener Modes & Port Separation

Operators configure `[p2p].bp_auth_mode = "off" | "prefer" | "required"` (default `"off"`). Production BP peering nodes SHOULD run as dedicated private peering nodes with **zero public listener** (only `[p2p].bp_listen` with `bp_auth_mode = "required"`), while smaller deployments or migration stages can run `[p2p].bp_listen` (e.g. `0.0.0.0:19876` / `0.0.0.0:9877`) alongside a public/Spring-compatible `[p2p].listen` (`0.0.0.0:9876`):

| `bp_auth_mode` | Advertises `+bpauth2`? | Behavior on Spring / Public Peer (No `+bpauth2`) | Behavior on `+bpauth2` Peer | Recommended Deployment |
| :--- | :---: | :--- | :--- | :--- |
| **`"off"`** (default) | No | Standard Spring `net_plugin` session (`0x04c0`); **never** sends variant `16`. | Treated as standard peer; **never** sends variant `16`. | Public Edge/API/SHiP nodes, public full nodes, initial rollout. |
| **`"prefer"`** | Yes | Seamless fallback to standard Spring `net_plugin` session; **never** sends variant `16`. | Runs 1-RTT mutual BP auth (`SentryPeeringCert`); if valid, upgrades link to `BpAuthState::Verified`; if unscheduled/failed, falls back cleanly to unauthenticated public tier. | **Zero-downtime migration** on an existing shared `[p2p].listen` port. |
| **`"required"`** | Yes | Immediately sends `GoAwayMessage { reason: GoAwayReason::Authentication, node_id }` and closes socket before any block/vote/tx/gossip traffic. | Must pass mutual `+bpauth2` proof within `bp_auth_timeout_ms` (`2_000 ms`) or socket is immediately closed. | **Dedicated Private BP Peering Nodes** (zero public listener, `bp_mesh_tx_policy = "validated_only"` default or `"blocks_and_votes_only"` opt-in). |

Both listeners (when co-located) share the same `Arc<PeerRegistry>` and `GossipHub` in `node_runtime.rs`, while `P2pServerConfig` tracks per-listener `bp_auth_mode`, `bp_mesh_tx_policy`, and `PeerGossipPolicy`.

#### C. Key Hierarchy & Delegated `SentryPeeringCert` (Zero Hot Signing Keys on Sentries)

**Hard Production Security Invariant:** Internet-facing or dedicated peering sentries MUST **NEVER** hold hot block-signing private keys (`ProducerAuthoritySchedule`) or Savanna BLS finalizer private keys (`FinalizerPolicy`). If a sentry host is compromised, an attacker must gain **zero** ability to forge blocks or equivocate Savanna finality votes.

To uphold this invariant with zero external CA infrastructure, `+bpauth2` introduces a compact, offline/producer-signed **`SentryPeeringCert`** rooted in the BP's existing on-chain keys:

```rust
/// Compact offline- or producer-signed delegated peering certificate (~150 B on the wire).
/// Deployed on private/edge peering sentries so hot block-signing and Savanna BLS finalizer
/// private keys NEVER reside on sentry hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentryPeeringCert {
    /// Certificate schema version (must be 1).
    pub version: u8,                           // 1 B
    /// Target chain ID prefix (first 8 bytes of Checksum256; full 32 B chain_id in signing digest).
    pub chain_id_prefix: [u8; 8],              // 8 B
    /// Authorizing BP account Name (must exist in active/pending/top-N standby schedule).
    pub producer: Name,                        // 8 B
    /// Disposable sentry-local peering public key (K1/R1/ED25519); private key stays on sentry only.
    pub sentry_peering_pubkey: WirePublicKey,  // 34 B
    /// Certificate validity start (UTC ms since Unix epoch).
    pub not_before_ms: u64,                    // 8 B
    /// Certificate validity end (UTC ms; recommended 30-90 days; hard cap 365 days).
    pub not_after_ms: u64,                     // 8 B
    /// Strictly monotonic certificate sequence number per producer (unique per sentry / rotation).
    pub cert_seq: u64,                         // 8 B
    /// Monotonic revocation high-water mark: any cert for `producer` with
    /// `cert_seq < revoked_before_seq` MUST be rejected immediately and active sessions evicted.
    pub revoked_before_seq: u64,               // 8 B (invariant: revoked_before_seq <= cert_seq)
    /// Issuer authority kind:
    ///   0 = active ProducerAuthoritySchedule block-signing key (default single-key)
    ///   1 = active FinalizerPolicy BLS key (with extended BLS proof)
    ///   2 = optional on-chain `<producer>@peering` account permission (authority table lookup)
    pub issuer_kind: u8,                       // 1 B
    /// Offline/producer signature over `SHA-256(b"antelope-sentry-cert-v1\0" || chain_id || fc_encode(cert_body))`
    /// signed by the BP's on-chain block-signing key (or optional `@peering` permission).
    /// Multi-key WTMsig or BLS finalizer issuers attach their threshold/BLS proof via extended issuer auth.
    pub signature: WireSignature,              // 66 B
}

/// Authentication proof carried in AuthProof, SignedBpPeeringKey, and WireEncryptedBpEnvelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpPeeringAuth {
    /// Variant 0 (RECOMMENDED PRODUCTION DEFAULT):
    /// 2-step verification chain: on-chain BP key -> SentryPeeringCert -> live sentry_peering_privkey sig.
    DelegatedSentryCert {
        cert: SentryPeeringCert,
        live_signature: WireSignature,
    },
    /// Variant 1 (Optional fallback ONLY for single-box testnet/dev setups):
    /// Direct signature by on-chain ProducerBlockKey or FinalizerBlsKey.
    DirectOnChainKey(TopologySignerAuth),
}
```

- **2-Step Verification Chain (`on-chain BP key -> SentryPeeringCert -> live challenge sig`):**
  1. **Step 1 — Verify `SentryPeeringCert` against live `ChainState`:**
     - Check `cert.version == 1`, `cert.chain_id_prefix == local_chain_id[0..8]`, `cert.producer` is in active/pending/top-N standby schedule, `cert.not_before_ms <= now_ms + 30_000`, `now_ms <= cert.not_after_ms + 30_000`, `cert.revoked_before_seq <= cert.cert_seq`, and `cert.cert_seq >= highest_seen_revoked_before_seq[cert.producer]`.
     - Compute `cert_digest = SHA-256(b"antelope-sentry-cert-v1\0" || full_chain_id_32_bytes || fc_encode(cert_without_sig))` and verify `cert.signature` against `cert.producer`'s on-chain block-signing key (`ProducerAuthoritySchedule`), Savanna finalizer key (`FinalizerPolicy`), or optional on-chain `<producer>@peering` permission.
     - Persist/update `highest_seen_revoked_before_seq[producer] = max(existing, cert.revoked_before_seq)`. Whenever a valid higher `revoked_before_seq` arrives, immediately disconnect any active `+bpauth2` sessions authenticated with `cert_seq < revoked_before_seq` and rotate the epoch DEK.
  2. **Step 2 — Verify Live Challenge / Message Signature:**
     - Verify `live_signature` over the domain-separated message digest (`bp_auth_digest`, `peering_key_digest`, `bp_envelope_digest`, or `topology_report_digest`) using `cert.sentry_peering_pubkey`.
- **Offline Provisioning & Instant Sentry Compromise Recovery:**
  - Operators generate a disposable keypair on each sentry (`sentry_peering_privkey` never leaves the sentry) and sign its public key offline on their producer or air-gapped signing box:
    ```bash
    antelope-node bp-peering sign-cert \
        --producer mybpaccount --sentry-pubkey PUB_K1_... \
        --cert-seq 42 --revoked-before-seq 40 --valid-days 90 \
        --out sentry-eu-fra.cert
    ```
  - **Compromised Sentry Response:** If a sentry host is ever breached, **zero block-signing or Savanna finalizer keys were exposed**. The operator simply mints a replacement `SentryPeeringCert` on a clean sentry with `cert_seq = 43` and `revoked_before_seq = 43` (or bumps `revoked_before_seq` past the compromised sentry's `cert_seq`) and hot-reloads via `SIGHUP`. Every peer BP immediately evicts the compromised sentry upon seeing the higher `revoked_before_seq` — with zero on-chain key rotation and zero producer downtime.
- **Optional Testnet / Dev Fallback:** `BpPeeringAuth::DirectOnChainKey` remains available as an opt-in fallback (`auth_mode = "direct_onchain_key"`) strictly for single-box local testnets or development clusters where no separate sentry tier exists; production configs default to `auth_mode = "sentry_cert"`.

#### D. Pre-Auth DoS Hardening (Before Any Cryptographic Verification)

Exposing a `bp_auth_mode = "required"` listener (even on a private/dedicated peering node) must resist unauthenticated TCP scanner floods and signature-verification CPU exhaustion:

1. **Bounded Pre-Auth Accept Pool:** Unauthenticated connections acquire a permit from a dedicated `pre_auth_slots` semaphore (`max_pre_auth_connections = 32`), completely isolated from `max_peers` so scanner bursts can **never** starve or evict authenticated BP slots.
2. **Per-IP Connection Rate Limiter:** A fixed-capacity LRU map (`4,096` `IpAddr` entries, zero unbounded growth) enforces `max_pre_auth_per_ip = 4` concurrent pre-auth sockets and a token bucket of `2 conn/s` (burst `6`) per source IP; excess sockets are dropped at `TcpListener::accept` before spawning handshake tasks.
3. **Tight Pre-Auth Deadline (`2 s`):** Both `HandshakeMessage` (variant `0`) and mutual `AuthChallenge`/`AuthProof` (variant `16`) MUST complete within `bp_auth_timeout_ms = 2_000` ms (strictly tighter than post-auth `DEFAULT_IO_TIMEOUT_SECS = 30 s`).
4. **`O(1)` Pre-Verify Rejection:** Before calling ECDSA (`K1`/`R1`), Ed25519, ML-DSA, or BLS12-381 verification, the listener validates:
   - `SB-06` frame ceiling `len <= MAX_BP_PEERING_FRAME_BYTES` (`16 KiB`) via `NetMessage::peek_payload_tag`,
   - exact `chain_id` match from `HandshakeMessage`,
   - exact echo of the verifier's 32-byte `challenge_nonce`,
   - timestamp freshness `abs_diff(proof.timestamp_ms, local_utc_ms) <= 30_000` ms,
   - `proof.producer` exists in the cached `ChainState` active `ProducerAuthoritySchedule`, pending schedule, configured top-`N` standby set, or active `FinalizerPolicy`,
   - for `DelegatedSentryCert`: `cert.producer == proof.producer`, `[not_before_ms, not_after_ms]` validity window, and `cert.cert_seq >= highest_seen_revoked_before_seq[proof.producer]` (plus an LRU cache of already-verified `(producer, cert_seq, cert_digest)` tuples so repeat reconnects skip re-verifying the outer on-chain issuer signature).

#### E. 1-RTT Mutual Challenge-Response Protocol (Reflection- & Replay-Proof)

```mermaid
sequenceDiagram
    participant A as BP Sentry A (Initiator, +bpauth2)
    participant B as BP Sentry B (Listener, bp_auth_mode=required)

    Note over A,B: Pre-Auth Gate: per-IP rate limit + 2s deadline
    A->>B: NetMessage::Handshake (var 0, 0x04c0, node_id_A, agent="...(+topo1,bpauth2)")
    B->>A: NetMessage::Handshake (var 0, 0x04c0, node_id_B, agent="...(+topo1,bpauth2)")
    Note over A,B: Both validate chain_id, non-self node_id, and +bpauth2 token

    par Simultaneous 32-Byte CSPRNG Challenges (1 RTT total)
        A->>B: NetMessage::BpPeering::AuthChallenge (var 16.0, nonce_A, ts_A)
        B->>A: NetMessage::BpPeering::AuthChallenge (var 16.0, nonce_B, ts_B)
    end

    par Mutual 2-Step Proofs (SentryPeeringCert + Live Disposable Key Sig)
        A->>B: NetMessage::BpPeering::AuthProof (var 16.1, prod_A, x25519_pk_A, cert_A, live_sig_A)
        B->>A: NetMessage::BpPeering::AuthProof (var 16.1, prod_B, x25519_pk_B, cert_B, live_sig_B)
    end

    Note over A,B: Step 1: O(1) schedule lookup -> verify cert vs live ChainState keys & cert_seq floor
    Note over A,B: Step 2: verify live_sig over bp_auth_digest vs cert.sentry_peering_pubkey
    Note over A,B: PeerRegistry -> BpAuthState::Verified { producer, cert_seq, peering_x25519_pk }
    A<-->B: 80 MiB Consensus Queue (Blocks/Votes) > 16 MiB Validated Tx Queue > 256 KiB NetMsg 15/16
```

- **Directional, Reflection-Proof Signing Digest:** Each sentry signs with its disposable `sentry_peering_privkey` (or direct key in dev/testnet fallback):
  ```text
  bp_auth_digest = SHA-256(
      b"antelope-bp-auth-v2\0"
      || signer_role (1 B)              // 1 = signer dialed the connection, 2 = signer accepted it
      || chain_id (32 B)
      || signer_node_id (32 B)          // signer's HandshakeMessage::node_id
      || verifier_node_id (32 B)        // verifier's HandshakeMessage::node_id
      || verifier_challenge_nonce (32 B)// verifier's fresh CSPRNG nonce
      || signer_challenge_nonce (32 B)  // signer's fresh CSPRNG nonce
      || signer_producer_name_le (8 B)  // canonical Name::as_u64() LE
      || signer_cert_seq_le (8 B)       // SentryPeeringCert::cert_seq (0 for DirectOnChainKey)
      || signer_peering_x25519_pk (32 B)// authenticated ephemeral X25519 envelope public key
      || key_epoch_le (4 B)
      || timestamp_ms_le (8 B)
  )
  ```
  For `DirectOnChainKey(FinalizerBlsKey)` (dev/testnet fallback), the signer signs the exact same preimage under the dedicated BLS DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_ANTELOPE_BPAUTH_V1_`.
- **Why Reflection and Replay Are Impossible:**
  1. **Directional ordering:** Swapping initiator/responder reverses `(signer_node_id, verifier_node_id)` and `(verifier_challenge_nonce, signer_challenge_nonce)`, so an attacker can never reflect `A`'s `AuthProof` back to `A`.
  1a. **Connection role:** Both ends run the same prelude and `node_id` values come from the unauthenticated handshake, so ordering alone does not stop a relay: a party with no credential could dial two listeners, claim each one's `node_id` to the other, and pass each listener's challenge and proof across. `signer_role` closes that. A listener signs role `2` and accepts only role `1`, so a proof made by one listener never satisfies another. The retired `bpauth1` token signed a transcript without the role; nodes advertise and accept only `bpauth2`, and a peer that offers `bpauth1` is treated as not supporting BP authentication (`required` refuses it, `prefer` continues without private frames).
  1b. **Not covered:** the prelude authenticates the two ends but agrees no session key, so frames after it are not bound to the proofs. A party on the network path of a genuine dialer-to-listener connection can still relay the prelude and then read or alter the plaintext session. Nothing in the node closes this today: the P2P transport is plain TCP, and `[p2p].pq_tls` does not apply to it (it only requires TLS when fetching genesis from a peer). Until the session is keyed and bound to the proofs, run BP-to-BP links that need this protection over an independently authenticated transport such as WireGuard, another VPN, or a mutually authenticated TLS tunnel.
  2. **Per-session CSPRNG nonces & `cert_seq` binding:** Fresh 256-bit `getrandom` nonces bind every proof to a single live TCP handshake, and binding `signer_cert_seq_le` locks the live challenge signature to its specific `SentryPeeringCert` generation.
  3. **Domain separation:** `b"antelope-bp-auth-v2\0" || chain_id` (and `b"antelope-sentry-cert-v1\0" || chain_id` on the outer certificate) prevents cross-chain or cross-protocol signature reuse against blocks, Savanna votes, or topology reports.
  4. **Zero-RTT X25519 Key Binding:** Including `signer_peering_x25519_pk` and `key_epoch` directly inside `AuthProof` cryptographically authenticates the sentry's AEAD envelope-wrapping key during connection setup.
- **Wire confidentiality is not provided by the node:** blocks, votes, validated transactions and the cleartext headers of private frames travel over plain TCP. `[p2p].pq_tls` does not change that; it only requires TLS when fetching genesis from a peer. Operators who need transport encryption or protection from an on-path party must supply it outside the node (WireGuard, another VPN, or a mutually authenticated TLS tunnel) until a channel-bound transport is implemented.

### 9.2 Encrypted BP-Only Endpoint Envelopes (`NetMessage` Variant `16`, Gated on `+bpauth2`)

#### A. Cryptographic Construction (Zero New External Crates)

All cryptographic primitives are **already present in the `antelope-rust` workspace** (`crates/foundations/antelope-crypto/Cargo.toml` and `crates/node/antelope-node/Cargo.toml`):

| Primitive | Existing Workspace Crate | Role in `+bpauth2` Envelopes |
| :--- | :--- | :--- |
| **Ephemeral Peering Key Exchange** | `x25519-dalek` (`3.0.0`, `static_secrets`, `getrandom`, `zeroize`) in `antelope-crypto` | Per-BP ephemeral X25519 peering keypair (`peering_x25519_sk` / `pk`, rotated on schedule/membership change or 24 h); rejects non-contributory low-order shared secrets per RFC 8446 §7.4.2. |
| **Post-Quantum Upgrade Suite (v1.1 Ready)** | `antelope_crypto::kem::X25519MlKem768KeyPair` (`ml-kem 0.3.4`) | Reserved `cipher_suite = 1` (`X25519MLKEM768 + HKDF-SHA256 + ChaCha20-Poly1305`) for harvest-now-decrypt-later resistance with zero extra dependencies. |
| **AEAD Payload & DEK Wrapping** | `ring` (`0.17` — `ring::aead::CHACHA20_POLY1305`, optional `AES_256_GCM`) in `antelope-node` | Encrypts `BpEndpointAnnouncement` under a random 32-byte per-epoch Data Encryption Key (`DEK`) and wraps `DEK` per authorized recipient BP. |
| **Key Derivation** | `ring::hkdf::HKDF_SHA256` & `sha2` (`0.10`) | Domain-separated per-recipient wrap key derivation and Encrypt-then-Sign digests. |
| **Secret Memory Hygiene** | `zeroize` (`1.8`, `ZeroizeOnDrop`) | Automatically scrubs `DEK`, ephemeral X25519 private keys, and ECDH shared secrets on drop. |

#### B. Concrete Rust & `fc::raw` Wire Structs (`NetMessage` Variant `16`)

```rust
/// NetMessage variant tag 16 (strictly gated on negotiated `+bpauth2` capability).
pub const NET_MSG_BP_PEERING_TAG: u32 = 16;

/// Hard SB-06 wire size ceiling for any NetMessage::BpPeering frame (16 KiB).
pub const MAX_BP_PEERING_FRAME_BYTES: usize = 16_384;

/// Maximum multi-region endpoints advertised in a single BP announcement.
pub const MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT: usize = 8;

/// Maximum recipient key-wrap slots per envelope (21 active + up to 43 top-N standby BPs).
pub const MAX_ENVELOPE_RECIPIENTS: usize = 64;

/// Role of an advertised private BP peering endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BpEndpointRole {
    Producer = 0,     // Direct producer peering endpoint (rare; typically fronted by sentries)
    Sentry = 1,       // Primary regional peering sentry
    Finalizer = 2,    // Dedicated Savanna finalizer vote relay
    BackupSentry = 3, // Hot-standby failover sentry
}

/// Dialable endpoint address (exists ONLY inside AEAD-encrypted plaintext, NEVER in cleartext).
/// Accepts IPv4 literals, IPv6 literals, or validated DNS hostnames (`hostname:port`,
/// e.g., `bp-us-east.example.net:19876`) subject to strict post-resolution SSRF checks (Section 9.3.A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpEndpointAddr {
    Ipv4 { ip: [u8; 4], port: u16 },           // variant 0 (6 B; port 1..=65535)
    Ipv6 { ip: [u8; 16], port: u16 },          // variant 1 (18 B; port 1..=65535)
    /// Validated RFC 1123/1035 DNS hostname (<= 253 ASCII bytes, labels 1..=63 B of `[a-z0-9-]`,
    /// no leading/trailing `-`, zero whitespace or control characters; port 1..=65535).
    DnsName { host: String, port: u16 },       // variant 2 (host <= 253 ASCII B)
}

/// Single regional peering endpoint inside an encrypted BpEndpointAnnouncement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpEndpoint {
    pub addr: BpEndpointAddr,
    pub role: BpEndpointRole,
    /// Lower value = higher operator preference within the same latency tier (0 = highest).
    pub priority: u8,
    /// Short ASCII region tag, zero-padded (e.g., *b"eu-fra\0\0", *b"us-va\0\0\0", *b"ap-tyo\0\0").
    pub region_hint: [u8; 8],
    /// Bitflags: bit 0 = BP_AUTH_REQUIRED, bit 1 = PQ_TLS_SUPPORTED,
    ///           bit 2 = BLOCKS_AND_VOTES_ONLY (0 = default `validated_only` tx relay).
    pub transport_flags: u8,
}

/// Plaintext endpoint announcement serialized via fc::raw and AEAD-encrypted inside WireEncryptedBpEnvelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpEndpointAnnouncement {
    pub version: u8,                           // must be 1
    pub producer: Name,                        // 8 B
    /// Strictly monotonic per producer; bumping `seq` triggers make-before-break migration.
    pub seq: u64,                              // 8 B
    pub issued_at_ms: u64,                     // 8 B UTC ms
    /// Validity lifetime in ms (default 86_400_000 = 24 h; hard cap 7 days).
    pub ttl_ms: u64,                           // 8 B
    /// Encodes `(schedule_version << 32) | top_n_membership_hash_u32`.
    pub membership_epoch: u64,                 // 8 B
    /// Grace delay (ms) peers should wait before closing superseded sockets (default 15_000 ms).
    pub drain_old_after_ms: u32,               // 4 B
    /// Up to MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT sorted by (priority, role).
    pub endpoints: Vec<BpEndpoint>,
}

/// Authenticated ephemeral X25519 peering public key published by each active/top-N BP.
/// Allows any authorized BP to wrap an epoch DEK even before direct TCP peering exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBpPeeringKey {
    pub ttl: u8,                               // hop count (<= 8, not covered by sig)
    pub version: u8,                           // 1
    pub chain_id_prefix: [u8; 8],
    pub producer: Name,
    pub key_epoch: u32,                        // strictly monotonic per producer
    pub peering_x25519_pk: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,                    // <= issued_at_ms + 7 days
    pub auth: BpPeeringAuth,                   // DelegatedSentryCert (default) or DirectOnChainKey
}

/// Per-recipient wrapped 32-byte Data Encryption Key (exact fixed size: 60 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedEpochKey {
    pub recipient: Name,                       // 8 B (sorted strictly ascending by Name::as_u64())
    pub recipient_key_epoch: u32,              // 4 B
    /// ChaCha20-Poly1305(wrap_key, nonce=0, AAD=publisher||recipient||seq, plaintext=DEK) -> 32 B + 16 B tag.
    pub wrapped_dek: [u8; 48],                 // 48 B
} // Total: 60 bytes

/// Authenticated, AEAD-encrypted BP endpoint envelope (strictly relayed across +bpauth2 links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireEncryptedBpEnvelope {
    pub ttl: u8,                               // hop count (<= 8, not covered by sig)
    pub version: u8,                           // 1
    /// 0 = X25519 + HKDF-SHA256 + ChaCha20-Poly1305; 1 = reserved X25519MLKEM768 hybrid.
    pub cipher_suite: u8,
    pub chain_id_prefix: [u8; 8],
    pub publisher: Name,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub ttl_ms: u64,
    pub membership_epoch: u64,
    /// Fresh per-envelope ephemeral X25519 public key (sender scrubs secret immediately after wrap).
    pub sender_ephemeral_x25519_pk: [u8; 32],
    /// Random 96-bit AEAD nonce for encrypting `BpEndpointAnnouncement`.
    pub payload_nonce: [u8; 12],
    /// Strictly ascending by `recipient.as_u64()`, len <= MAX_ENVELOPE_RECIPIENTS.
    pub recipients: Vec<WrappedEpochKey>,
    /// ChaCha20-Poly1305 ciphertext + 16 B Poly1305 tag over `fc_encode(BpEndpointAnnouncement)`
    /// with AAD = `fc_encode(envelope_header_without_ttl)`.
    pub ciphertext: Vec<u8>,
    /// Encrypt-then-Sign over `SHA-256(b"antelope-bp-envelope-v1\0" || chain_id || header || SHA-256(ciphertext))`.
    pub auth: BpPeeringAuth,                   // DelegatedSentryCert (default) or DirectOnChainKey
}

/// Top-level sub-enum for NetMessage variant 16 (gated on `+bpauth2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireBpPeeringMessage {
    /// Sub-variant 0: 1-RTT mutual auth challenge.
    AuthChallenge {
        version: u8,
        challenge_nonce: [u8; 32],
        timestamp_ms: u64,
    },
    /// Sub-variant 1: 1-RTT mutual BP auth proof (SentryPeeringCert 2-step chain recommended).
    AuthProof {
        producer: Name,
        key_epoch: u32,
        peering_x25519_pk: [u8; 32],
        timestamp_ms: u64,
        auth: BpPeeringAuth,
    },
    /// Sub-variant 2: Gossiped ONLY across +bpauth2-verified BP links.
    PeeringKeyAnnounce(SignedBpPeeringKey),
    /// Sub-variant 3: Gossiped ONLY across +bpauth2-verified BP links.
    EndpointEnvelope(WireEncryptedBpEnvelope),
}
```

#### C. Epoch Key Wrapping, Re-Keying & Strict BP-Only Relay Invariant

1. **Wrapping Formula:** To publish an announcement, producer `P` generates a fresh 32-byte `DEK` and ephemeral X25519 keypair `(e_sk, e_pk)` via `getrandom`. For each authorized BP `R` in `active_schedule U top_N_standby` with a valid `SignedBpPeeringKey`:
   ```text
   ss       = X25519(e_sk, R.peering_x25519_pk)   // abort recipient if all-zero (RFC 8446 §7.4.2)
   wrap_key = HKDF-SHA256(
                  salt = chain_id || membership_epoch_le,
                  ikm  = ss,
                  info = b"antelope-bp-wrap-v1" || P.as_u64().to_le_bytes()
                         || R.as_u64().to_le_bytes() || R.key_epoch.to_le_bytes()
              )                                   // 32 B
   wrapped_dek = ChaCha20-Poly1305(
                     key       = wrap_key,
                     nonce     = [0u8; 12],       // unique wrap_key per fresh (e_sk, R)
                     aad       = P_le || R_le || seq_le,
                     plaintext = DEK
                 )                                // 48 B (32 B + 16 B tag)
   ```
   `e_sk`, `ss`, `wrap_key`, and `DEK` are immediately zeroized after encryption.
2. **Automatic Membership Re-Keying:** Whenever `ChainState` updates `ProducerAuthoritySchedule` or the configured top-`N` standby set (or any recipient rotates `key_epoch`), `P` mints a brand-new random `DEK`, omits any departed BP from `recipients`, and publishes `seq + 1` — guaranteeing **forward secrecy against newly ejected producers**.
3. **Strict BP-Only Gossip Boundary (Zero Public Ciphertext Exposure):**
   - `PeeringKeyAnnounce` (`16.2`) and `EndpointEnvelope` (`16.3`) are **ONLY** relayed to peers in `PeerRegistry` with `bp_auth == BpAuthState::Verified { .. }`.
   - Public followers, light clients, and Spring peers **never even receive encrypted envelopes**. Even if an untrusted relay somehow intercepted a wire frame, the envelope header contains **zero IP addresses, hostnames, ports, or region hints** — only AEAD ciphertext authenticated by Encrypt-then-Sign.
4. **Envelope Wire Byte Budget:**

| Membership Scope | Fixed Header + `e_pk` + Nonce | Recipient Wraps (`60 B` each) | Encrypted 3-Sentry Payload + Tag | Auth (`SentryPeeringCert` / Direct K1) | Total Frame Size | Amortized Link Traffic |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **21 Active BPs (`SentryPeeringCert`, default)** | `89 B` | `21 × 60 = 1,260 B` | `~180 B` (incl. DNS) | `~217 B` | **`~1,746 B`** | **`< 0.1 B/s`** (event-driven + 12 h refresh) |
| **21 Active BPs (Direct K1 dev fallback)** | `89 B` | `21 × 60 = 1,260 B` | `~140 B` | `67 B` | **`~1,556 B`** | **`< 0.1 B/s`** |
| **42 Active + Standby BPs (`SentryPeeringCert`)** | `89 B` | `42 × 60 = 2,520 B` | `~180 B` | `~217 B` | **`~3,006 B`** | **`< 0.2 B/s`** |
| **Protocol Max (`64` BPs, `8` DNS endpoints)** | `89 B` | `3,840 B` | `~2,150 B` | `<= 520 B` | **`<= 6,599 B`** (`< 16 KiB` cap) | Negligible |

### 9.3 Zero-Restart Live Peer Mesh Reconciler (`PeerRegistry` Live Mutation)

Today, `node_runtime.rs` spawns outbound dial loops once at startup from static `[p2p].peers`. To achieve **zero-restart IP rotation and live BP mesh healing**, `antelope-node` adds a `LivePeerReconciler` task managing a dynamic `HashMap<DynamicPeerKey, DynamicOutboundHandle>` directly against the shared `Arc<PeerRegistry>` and `GossipHub`:

#### A. Immutable Operator Guardrails, DNS Hostname Validation & Post-Resolution SSRF Guard

- **Operator-Pinned Peers Are Sacred:** Every endpoint in `[p2p].peers` and `[topology.auto_peering].pinned_peers` is tagged `PeerOrigin::OperatorPinned` in `PeerRegistry` and is **never** modified, drained, or evicted by auto-peering or `BpEndpointAnnouncement` updates.
- **DNS Hostname (`hostname:port`) Syntax Validation:** `BpEndpointAddr::DnsName` allows production BPs to advertise DNS hostnames (e.g., `bp-us-east.example.net:19876`) alongside literal IPv4/IPv6 addresses for clean cloud/anycast/DNS failover operations. Before any DNS lookup is attempted, the decoder and reconciler strictly validate:
  1. `1 <= host.len() <= 253` ASCII bytes, `port` in `1..=65535`,
  2. zero whitespace, control characters (`< 0x20` or `0x7f`), slashes, colons, or non-ASCII bytes,
  3. RFC 1123/1035 label syntax: dot-separated labels (`1..=63` bytes each, `[A-Za-z0-9-]`, no leading or trailing `-` in any label, no empty labels / leading or trailing `.`), normalized to lowercase.
- **Strict Post-Resolution SSRF & DNS-Rebinding Guard:** Before dialing **any** decrypted `BpEndpoint` (literal IP or `DnsName`):
  1. Reject if `producer` is in `[p2p.bp_peering].deny_producers`.
  2. For `DnsName`, resolve via `tokio::net::lookup_host((host, port))` into concrete `Vec<SocketAddr>` **before** calling `TcpStream::connect()`, then **inspect every resolved `IpAddr`** (unmapping IPv4-mapped IPv6 `::ffff:0:0/96` to IPv4 first, and checking embedded IPv4 in NAT64 `64:ff9b::/96`).
  3. Reject any `IpAddr` matching `[p2p.bp_peering].deny_cidrs` (reusing `p2p_server::IpCidr`).
  4. When `block_private_ips = true` (**default**), unconditionally reject every non-globally-routable address (unless explicitly matched by an opt-in private-testnet `[p2p.bp_peering].allow_private_cidrs` entry):
     - **IPv4 blocked ranges:** IANA non-global ranges (`Ipv4Addr::is_private` / RFC 1918 Class A/B/C private blocks, RFC 6598 CGNAT / shared address space, `0.0.0.0/8` unspecified / "this network", `127.0.0.0/8` loopback, `169.254.0.0/16` link-local & cloud metadata `169.254.169.254`, `192.0.0.0/24` IETF protocol assignments, `198.18.0.0/15` benchmarking, `224.0.0.0/4` multicast, and `240.0.0.0/4` reserved/broadcast `255.255.255.255`).
     - **IPv6 blocked ranges:** `::/128` (unspecified), `::1/128` (loopback), `fc00::/7` (ULA private), `fe80::/10` (link-local), `ff00::/8` (multicast), plus IPv4-mapped `::ffff:0:0/96` evaluated against the IPv4 rules above.
     - If a hostname returns *any* blocked `IpAddr` (or if all resolved addresses are blocked), drop the blocked addresses (strict mode: reject the entire resolution if mixed public + private IPs indicate DNS-rebinding tampering) and increment `antelope_bp_peering_ssrf_blocked_total`.
  5. **Anti-TOCTOU / DNS-Rebinding Enforcement:** `TcpStream::connect()` MUST be called strictly on the already-validated `SocketAddr` (never passing the hostname string again to `TcpStream::connect`, which would trigger a second unvalidated lookup). Every reconnect attempt and periodic DNS TTL refresh (`dns_recheck_interval_secs`, default `300 s`) re-resolves and re-runs the full post-resolution SSRF check — ensuring a compromised DNS zone cannot pass initial validation with a public IP and then rebind to `127.0.0.1` or `169.254.169.254`.

#### B. Make-Before-Break Endpoint Migration (Zero Missed Blocks or Votes)

When BP `B` publishes a new encrypted `BpEndpointAnnouncement` (`seq_new > seq_old`) rotating an IP or promoting a new sentry (`E_old -> E_new`):

1. **Decrypt & Validate:** Reconciler decrypts `BpEndpointAnnouncement`, verifies `announcement.producer == envelope.publisher` and `announcement.seq == envelope.seq`, filters endpoints through SSRF/deny-CIDR checks, and selects `E_new` via the Topology Map sentry selector (Section 9.4).
2. **Dial New First (`Make`):** Spawns a new outbound session to `E_new` holding a `MigrationOverlap { producer: B, replaces_conn_id: old_id }` reservation in `PeerRegistry` — temporarily permitting two concurrent connections for producer `B` (suppressing Spring's duplicate-`node_id` eviction until the health gate finishes).
3. **Live Health Gate (`migration_verify_timeout_secs = 30 s`):** `E_new` is NOT promoted until it satisfies **all three**:
   - completes `+bpauth2` mutual authentication verifying `producer == B`,
   - records `>= 1` valid `TimeMessage` RTT response, **and**
   - observes live block or Savanna vote delivery (or confirms `peer.fork_db_head_num >= local_head.saturating_sub(2)`).
   - If `E_new` fails verification, `E_old` remains **completely untouched**, `antelope_bp_peering_migration_failed_total` increments, and the reconciler automatically tries the next-priority healthy sentry in `B`'s announcement.
4. **Graceful Drain & Close (`Break`):** Once `E_new` passes the health gate:
   - Mark `E_old` as `Draining` in `PeerRegistry`: stop enqueuing new outbound broadcasts to `E_old` while continuing to read any in-flight inbound blocks/votes on `E_old`.
   - Wait for `PeerQueue::drained()` on `E_old`'s consensus queue up to `min(announcement.drain_old_after_ms, local.drain_timeout_secs * 1000)` (default `15 s`).
   - Send `GoAwayMessage { reason: GoAwayReason::BenignOther, node_id }` via `InboundPeerControl::disconnect`, drop `E_old`'s `OutboundPeerGuard`, and cancel its dial task cleanly.
   - **Outcome:** Zero missed blocks, zero dropped Savanna votes, and zero `antelope-node` restarts.

#### C. Schedule Exit, `SentryPeeringCert` Revocation & Local Hot Reload

- **Immediate `SentryPeeringCert` Revocation (`revoked_before_seq`):** Whenever a peer receives any validly signed `SentryPeeringCert` for `producer` carrying a higher `revoked_before_seq`, it raises its monotonic floor `highest_seen_revoked_before_seq[producer]`, immediately disconnects any active `+bpauth2` sockets authenticated by `cert_seq < revoked_before_seq` with `GoAway(Authentication)`, rejects any further envelopes/reports from revoked certs, and triggers a fresh epoch DEK wrap on next announcement.
- **Schedule / Top-N Exit Grace Window (`schedule_exit_grace_secs = 600` = 10 min):** When `ChainState` removes producer `X` from the active + configured top-`N` standby set:
  1. Mark `X` as `GraceExiting { deadline: now + 600 s }` (preventing thrashing if `X` briefly bounces across the rank-21/22 boundary).
  2. During the grace window, existing sockets remain up for smooth handoff, while `X` is immediately excluded from any newly published encrypted envelopes.
  3. On deadline expiry (if `X` has not re-entered):
     - `bp_auth_mode = "required"` listeners send `GoAway(Authentication)` and close `X`'s socket via `InboundPeerControl::disconnect`.
     - `bp_auth_mode = "prefer"` listeners downgrade `X`'s `PeerEntry` to `BpAuthState::Unauthenticated` (revoking `NetMessage 16` relay while allowing public block sync).
     - Any non-pinned auto-peered outbound session to `X` is drained and closed, and the local node triggers a DEK rotation (`seq + 1`) on next announcement (or immediately when `rotate_key_on_exit = true`).
- **Zero-Restart Self-Advertisement Updates (`SIGHUP`):** Preserving `monitor.rs`'s strict read-only HTTP security boundary (no HTTP mutation endpoints), an operator can update `[p2p.bp_peering].advertise_endpoints` in `node-config.toml` and send `SIGHUP` to `antelope-node` — immediately bumping `seq`, sealing a new `WireEncryptedBpEnvelope`, and migrating all peer BPs to the new sentry IP within seconds without restarting the producer or finalizer!

### 9.4 Integration with Topology Map (Consumer 1 & Consumer 2)

Encrypted multi-sentry announcements amplify both Topology Map consumers directly:

1. **Lowest-Latency Regional Sentry Selection (Consumer 1 — Fast-Path & Schedule Neighbors):**
   - A global BP running sentries in `eu-fra`, `us-va`, and `ap-tyo` advertises all three inside one `BpEndpointAnnouncement`.
   - When the local BP selects target producer `B` for a `k` fast-path slot or immediate schedule-neighbor link (`p_{i-1}` / `p_{i+1}`), `LivePeerReconciler` evaluates `B`'s advertised sentries (prioritizing matching `region_hint` first, then bounded passive `TimeMessage` RTT probes capped at `<= 1` candidate probe per `60 s`) and connects directly to **`B`'s lowest-latency healthy sentry**.
2. **Region-Aware Cross-Region Diversity (`m` Diversity Slots):**
   - For the `m` diversity slots (farthest-first traversal maximizing `min_{s in S} rtt_p50_ms(v, s)`), the reconciler intentionally prefers peers whose advertised `region_hint` **differs** from the local node's own `local_region_hint` (and from already-selected diversity regions), ensuring multi-sentry BPs cannot collapse all `k + m` links into a single cloud metro or submarine-cable corridor.
3. **Compounding Gains for Schedule Optimization (Consumer 2):**
   - Once each BP connects to its neighbors' closest regional sentries, passive `TimeMessage` and `block_prop_p50_ms` measurements shrink naturally inside `TopologyMapSnapshot`, enabling Consumer 2 (`solve_optimal_schedule`) to optimize the 21-BP production ring over the *true* multi-sentry latency matrix rather than legacy single-endpoint bottlenecks.

---

## 10. Configuration Schema (`node-config.toml` & `specs/*.toml`)

Following `crates/node/antelope-node/src/config.rs` (`#[serde(default, deny_unknown_fields)]`), operators opt in via `[p2p]`, `[p2p.bp_peering]`, and `[topology]`, while chain defaults can live in `specs/*.toml`:

```toml
[p2p]
# Dedicated Private BP Peering Nodes SHOULD omit `listen` (zero public listener)
# and expose ONLY `bp_listen` with `bp_auth_mode = "required"`.
listen = "0.0.0.0:9876"                # Public / Spring-compatible listener (omit on dedicated BP peering nodes)
peers = ["seed.example.net:9876"]      # Operator-pinned static / internal edge peers (NEVER evicted)

# Opt-in mutual BP authentication (+bpauth2) & BP mesh transaction relay policy
bp_auth_mode = "off"                   # "off" | "prefer" | "required" (default "off")
bp_listen = "0.0.0.0:19876"            # Dedicated private BP peering listener (defaults to bp_auth_mode = "required")
bp_mesh_tx_policy = "validated_only"   # "validated_only" (default: locally executed + subjective-billing-validated txs)
                                       # | "blocks_and_votes_only" (opt-in consensus-only mesh)
bp_auth_timeout_ms = 2000              # Strict pre-auth deadline before socket close (default 2s)
bp_max_pre_auth_connections = 32       # Isolated pre-auth accept semaphore (never starves max_peers)
bp_max_pre_auth_per_ip = 4             # Per-IP concurrent pre-auth cap (rate-limited at 2 conn/s, burst 6)
# Optional: layer hybrid PQ TLS 1.3 (X25519MLKEM768) underneath +bpauth2
pq_tls = false

[p2p.bp_peering]
enabled = false                        # Opt-in encrypted NetMessage 16 endpoint envelopes & live reconciler
auth_mode = "sentry_cert"              # "sentry_cert" (RECOMMENDED production default — zero hot BP keys on sentries)
                                       # | "direct_onchain_key" (optional single-box testnet/dev fallback only)
sentry_cert_path = "/etc/antelope/sentry-eu-fra.cert"       # Offline/producer-signed SentryPeeringCert
sentry_peering_key_path = "/etc/antelope/sentry-peering.key" # Disposable sentry-local private key (never leaves sentry)
local_region_hint = "eu-fra"           # Optional <=8-char ASCII region tag for sentry & diversity selection
allow_standby_top_n = 10               # Include active schedule + top-N standby BPs in auth & DEK wraps
key_rotation_secs = 86400              # Rotate ephemeral X25519 peering key every 24h (also on exit)
envelope_ttl_secs = 86400              # Announcement validity lifetime (refreshed every 12h or on change)
schedule_exit_grace_secs = 600         # 10-min grace window before disconnecting an exited BP
rotate_key_on_exit = true              # Immediately mint fresh epoch DEK when an exited BP's grace expires
migration_verify_timeout_secs = 30     # Health-gate deadline for new endpoint before draining old socket
drain_timeout_secs = 15                # Max graceful PeerQueue::drained() wait before GoAway(BenignOther)
block_private_ips = true               # Post-DNS SSRF guard: reject 0/8, 10/8, 100.64/10, 127/8, 169.254/16,
                                       # 172.16/12, 192.168/16, multicast, ::1, fc00::/7, fe80::/10, ::ffff:0:0/96
dns_recheck_interval_secs = 300        # Re-resolve & re-validate DNS hostnames on TTL refresh and every reconnect
allow_private_cidrs = []               # Opt-in CIDR allowlist strictly for private LAN / Docker testnets (empty on mainnet)
deny_cidrs = []                        # Additional operator-blocked IPv4/IPv6 CIDRs (p2p_server::IpCidr)
deny_producers = []                    # Producer names never dialed by auto-peering

# Private endpoints advertised ONLY inside AEAD-encrypted envelopes (reloaded on SIGHUP).
# Supports validated DNS hostnames (<= 253 B, post-resolve SSRF-checked) and literal IPv4/IPv6 (RFC 5737 examples).
[[p2p.bp_peering.advertise_endpoints]]
addr = "bp-us-east.example.net:19876"  # Validated DNS hostname:port (re-checked after DNS resolution)
role = "sentry"                        # "producer" | "sentry" | "finalizer" | "backup_sentry"
priority = 0
region_hint = "us-va"
bp_auth_required = true

[[p2p.bp_peering.advertise_endpoints]]
addr = "198.51.100.10:19876"
role = "backup_sentry"
priority = 1
region_hint = "eu-fra"
bp_auth_required = true

[topology]
enabled = false                        # Opt-in; advertises `+topo1` in HandshakeMessage::agent
epoch_duration_secs = 120              # Configurable 60..=300 s (default 120 s)
rolling_window_epochs = 5              # Multi-epoch median window (default 5)
gossip_ttl = 6                         # Max relay hops (1..=8)
include_standby_top_n = 0              # 0 = active schedule only; e.g. 30 = active + top standby
include_non_producer_edges = false     # Keep false for strict Producer(Name)-only edges
expose_full_matrix_metrics = false     # Avoid high-cardinality Prometheus labels unless opted in

# Signer selection (reuses SentryPeeringCert on sentries — zero hot BP keys on edge/sentry hosts)
sign_with = "sentry_cert"              # "sentry_cert" (recommended) | "producer_block_key" | "finalizer_bls_key" | "none"

[topology.auto_peering]
enabled = false                        # Consumer 1 smart auto-peering (pinned [p2p].peers untouched)
fast_peers_k = 4                       # Lowest-cost fast-path peers (picks lowest-latency sentry)
diversity_peers_m = 3                  # Cross-region farthest-first diversity peers
max_diversity_rtt_ms = 280             # Ceiling for diversity peer RTT
churn_cooldown_secs = 600              # Max 1 peer rotated per cooldown
min_peer_improvement_bps = 1500        # 15% improvement required to rotate an auto-peer
pinned_peers = []                      # Additional immutable peer addresses

[topology.schedule_optimizer]
enabled = true                         # Consumer 2 deterministic off-chain schedule advisor
min_improvement_bps = 1000             # 10% minimum ring improvement
min_abs_saving_ms = 150                # 150 ms minimum absolute cycle RTT saving
hysteresis_epochs = 6                  # Must hold across 6 consecutive epochs
schedule_cooldown_secs = 3600          # 1-hour minimum interval between recommendations
```

---

## 11. Security Threat Model & Mitigations

| Threat / Attack Vector | Attack Mechanics | Mitigation in This RFC |
| :--- | :--- | :--- |
| **Sybil Report Flooding** | Unprivileged nodes spam fake `SignedTopologyReport` frames to pollute the graph or burn CPU. | Strictly require `reporter` in on-chain active (or configured top-N standby) `ProducerAuthoritySchedule` / `FinalizerPolicy` checked **before** signature verification; reject unknown signers in `O(1)` and never relay. |
| **Unilateral Latency Spoofing (`1 ms` Lie)** | Dishonest BP reports `1 ms` RTT to all peers to attract peering or capture favorable schedule slots. | Symmetric `A <-> B` corroboration takes conservative `max(d_AB, d_BA)` on asymmetric outliers (`diff > max(15 ms, lo/4)`); reverse-triangle check flags `TRIANGLE_ANOMALY` and drops liar's unilateral claims. |
| **Colluding BP Clique** | Two or more colluding BPs mutually report `1 ms` to each other and fake distances to honest BPs. | Triangle-inequality checks against the remaining honest majority (`> 2/3`) expose impossible shortcuts to non-colluding peers; colluding pair can at most place *themselves* adjacent (which is harmless if they truly sit in the same DC). |
| **Replay & Stale-Report Injection** | Attacker replays a valid past `SignedTopologyReport` or `WireEncryptedBpEnvelope` from an earlier outage to trigger bad peering or route traffic to a retired IP. | Bounded freshness window (`|ts - now| <= 2 * epoch_duration_ms` for reports; `ttl_ms` for envelopes), strictly monotonic per-producer `seq`, and `(producer, epoch/seq)` LRU deduplication. |
| **Cross-Protocol Signature Replay** | Attacker tries to repurpose a sentry cert, topology, auth, or envelope signature as a block header or Savanna vote signature (or vice versa). | Distinct domain separation prefixes (`b"antelope-sentry-cert-v1\0"`, `b"antelope-topology-report-v1\0"`, `b"antelope-bp-auth-v2\0"`, `b"antelope-bp-envelope-v1\0"`) paired with full 32-byte `chain_id`, and dedicated BLS DSTs (`..._ANTELOPE_TOPO_V1_`, `..._ANTELOPE_BPAUTH_V1_`). |
| **`+bpauth2` Handshake Reflection, Relay & Replay** | Active MITM reflects Node `A`'s `AuthProof` back to `A`, relays proofs between two listeners it dialed, or replays a recorded `AuthProof` on a fresh socket. | Mutual 1-RTT proof binds the signer's connection role (dialer or listener), directional `(signer_node_id, verifier_node_id)`, `signer_cert_seq_le`, and both fresh 256-bit CSPRNG nonces `(verifier_challenge_nonce, signer_challenge_nonce)` plus `timestamp_ms` (`<= 30 s` window); swapping roles, certs, or sessions invalidates the digest immediately. |
| **Compromised Sentry Host / Key Theft** | Attacker achieves root on an internet-facing or private peering sentry and steals its on-disk keys. | **Block-signing and Savanna BLS finalizer private keys are NEVER deployed on sentries** (`SentryPeeringCert` holds only a disposable `sentry_peering_privkey`). Recovery requires **zero** on-chain BP key rotation: the operator issues a new `SentryPeeringCert` with bumped `cert_seq` / `revoked_before_seq` (and rotates the sentry IP via `SIGHUP`), causing every peer BP to immediately evict the compromised sentry's cert and re-key the epoch DEK. |
| **Pre-Auth Listener DoS / Scanner Flood** | Botnet opens thousands of sockets to `[p2p].bp_listen` sending garbage or forged `AuthProof` signatures to exhaust slots or CPU. | Dedicated `pre_auth_slots` semaphore (`32`, isolated from `max_peers`), bounded per-IP rate limiter (`2/s`, burst `6`, max `4` pre-auth sockets/IP), tight `2 s` pre-auth deadline, `16 KiB` `SB-06` cap, and `O(1)` schedule-membership, `revoked_before_seq`, + nonce pre-filter before any ECDSA/BLS verify. |
| **Private IP / Sentry Leak to Public Followers** | Adversary runs public follower nodes to harvest private BP peering IPs for targeted DDoS. | **Dual isolation:** `SignedTopologyReport` (`15`) contains zero IP/hostname/port fields; `WireEncryptedBpEnvelope` (`16.3`) is AEAD-encrypted to active/top-N BPs and relayed **exclusively across `+bpauth2`-verified BP links** so public followers never even receive ciphertext. |
| **Sentry IP Leak Defense-in-Depth (Compromised/Rogue Peer)** | A rogue or previously authorized BP leaks a sentry's IP or DNS hostname publicly. | Because dedicated private peering nodes run `bp_auth_mode = "required"` with zero public listener, unauthorized third-party sockets are dropped pre-auth with `GoAway(Authentication)` in `< 2 s`. The operator rotates the sentry endpoint via `SIGHUP` (`seq + 1`) and every authorized BP migrates live with zero downtime. |
| **Compromised or Ejected BP Key Rotation** | A BP is voted out of the active/top-N schedule or rotates its on-chain signing/finalizer key after a compromise. | `ChainState` schedule updates immediately re-evaluate authorized keys: on-chain key rotation invalidates old `SentryPeeringCert`s and direct signatures instantaneously; schedule exit starts `schedule_exit_grace_secs` (`10 min`), excludes the exited BP from new DEK wraps, rotates the epoch DEK (`rotate_key_on_exit = true`), and disconnects its `required` BP sockets cleanly. |
| **SSRF / Internal Network Probing & DNS Rebinding via `BpEndpointAnnouncement`** | A compromised BP advertises `127.0.0.1:8888`, `169.254.169.254:80`, RFC 1918/CGNAT IPs, or a DNS hostname that initially resolves to a public IP and then rebinds to an internal IP to force peer nodes to dial local admin/metadata ports. | `BpEndpointAddr::DnsName` enforces strict RFC 1123 hostname syntax (`<= 253` B, no whitespace/control chars). `LivePeerReconciler` enforces `block_private_ips = true` (rejecting `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224/4`, `240/4`, `::/128`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`, and unmapped `::ffff:0:0/96`) plus `[p2p.bp_peering].deny_cidrs` **strictly after DNS resolution** on every resolved `IpAddr` immediately before `TcpStream::connect(validated_sockaddr)` — and re-validates on every reconnect and DNS TTL refresh to defeat DNS rebinding (configurable opt-in `allow_private_cidrs` for private testnets only). |
| **Consensus Queue Starvation / Public Tx Spam Flood** | Raw public transaction spam or a flood of oversized topology/envelope frames attempts to stall `signed_block` or `vote_message` delivery across the BP mesh. | Production pipeline filters raw public spam at the Edge tier via subjective billing; dedicated private BP peering nodes enforce `bp_mesh_tx_policy = "validated_only"` (default) or `"blocks_and_votes_only"` (opt-in). Crucially, consensus frames (`signed_block`, Savanna `vote_message`, notices) stay isolated in the high-priority **`80 MiB` `PeerQueue`** drained strictly ahead of the **`16 MiB` tx queue** and the droppable **`256 KiB` extension queue** (`MAX_TOPOLOGY_REPORT_BYTES = 4 KiB` / `MAX_BP_PEERING_FRAME_BYTES = 16 KiB`, `SB-06` pre-decode caps). |
| **Eclipse Attack via Smart Auto-Peering** | Adversary manipulates peer metrics or sentry advertisements to force a node into connecting solely to attacker-controlled peers in one cluster. | Operator-pinned `[p2p].peers` are never evicted; `m` cross-region diversity slots enforce distinct `region_hint`s and farthest-first RTT maximization; churn is capped at `1` peer per `10 min`. |
| **Clock-Skew Poisoning** | Local NTP drift skews `block_prop_p50_ms` (`first_seen_utc - block.timestamp`). | Passive 4-timestamp `TimeMessage` median clock-offset correction applied before computing block propagation lag; `CLOCK_OFFSET_CORRECTED` flag recorded per edge. |
| **Spring Peer Disconnection Regression** | Sending unknown `NetMessage` tags `15` or `16` or modified `HandshakeMessage` disconnects live Spring `net_plugin` peers. | `HandshakeMessage` binary layout and `network_version` (`0x04c0`) remain 100% untouched; variants `15` and `16` are strictly gated on negotiated `+topo1` / `+bpauth2` capabilities in `PeerRegistry` (never sent to Spring peers in `bp_auth_mode = "off"` or `"prefer"`). |

---

## 12. Crate Placement, Zero-Downtime Migration & Phased Rollout Plan

### 12.1 Workspace & Crate Boundary Alignment

Per [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md), consensus crates (`antelope-primitives`, `antelope-finality`, `antelope-chain`) stay completely free of networking and P2P gossip logic, and **zero new external Cargo dependencies** are introduced:

- **`crates/node/antelope-node/src/p2p.rs`:** Add `NetMessage::TopologyReport(Box<WireSignedTopologyReport>)` (tag `15`), `NetMessage::BpPeering(Box<WireBpPeeringMessage>)` (tag `16`), `PeerCapabilities` parsing (`+topo1`, `+bpauth2`) from `HandshakeMessage::agent`, and `FcEncode`/`FcDecode` with strict `SB-06` size caps & canonical ordering validation.
- **`crates/node/antelope-node/src/p2p_server.rs` & `node_runtime.rs`:** Track `PeerCapabilities`, `BpAuthState` (including `cert_seq`), `PeerOrigin` (`OperatorPinned` vs. `AutoPeered`), `bp_mesh_tx_policy` (`validated_only` default vs. `blocks_and_votes_only`), and `MigrationOverlap` in `PeerRegistry`; add pre-auth accept semaphore + per-IP rate limiter + `2 s` pre-auth timeout; preserve strict 3-tier queue draining (`80 MiB` consensus > `16 MiB` validated tx/sync > `256 KiB` extension) and per-peer inbound token buckets; wire `LivePeerReconciler` + `SIGHUP` reload into `GossipHub` and dynamic outbound dialer tasks.
- **`crates/node/antelope-node/src/bp_peering/` (new zero-`unsafe` submodule):**
  - `wire.rs` (`SentryPeeringCert`, `BpPeeringAuth`, `WireBpPeeringMessage`, `BpEndpointAnnouncement`, `BpEndpointAddr` with RFC 1123 `<= 253` B DNS validation, `SignedBpPeeringKey`, `WireEncryptedBpEnvelope`)
  - `auth.rs` (1-RTT mutual challenge-response state machine, 2-step `SentryPeeringCert` verifier + monotonic `revoked_before_seq` revocation store + optional direct-key fallback, directional digest, `ChainState` key & optional `@peering` permission lookup via `LocalKeyStore` + `antelope-crypto`)
  - `envelope.rs` (`x25519-dalek` + `ring::hkdf::HKDF_SHA256` + `ring::aead::CHACHA20_POLY1305` epoch DEK seal/open, `ZeroizeOnDrop` key hygiene, membership & cert-revocation re-keying)
  - `reconciler.rs` (`LivePeerReconciler`: post-resolution DNS SSRF & rebinding guard + `allow_private_cidrs` / `deny_cidrs` filter, multi-sentry selection, make-before-break dial-verify-drain migration, schedule-exit grace window)
- **`crates/node/antelope-node/src/topology/` (new zero-`unsafe` submodule):**
  - `wire.rs` (payload & signing/verification against `ProducerAuthoritySchedule` / `FinalizerPolicy`)
  - `collector.rs` (passive taps for `TimeMessage`, block arrival, `BlockExecutionProfile`, `vote_processor`)
  - `engine.rs` (anti-gaming corroboration, triangle checks, 5-epoch rolling integer median, `topology_digest`, anomaly detector)
  - `peering.rs` (Consumer 1 deterministic `k + m` smart auto-peering + multi-sentry planner)
  - `schedule.rs` (Consumer 2 deterministic integer TSP solver + hysteresis gate)
- **`crates/node/antelope-node/src/monitor.rs` & `monitor_ui.html`:** Expose read-only `GET /v1/monitor/topology` (including anonymized `+bpauth2` session/reconciler counters — **never** exposing decrypted peer IPs on unauthenticated HTTP endpoints!), Prometheus topology & BP-auth series on `/metrics`, and the Canvas Topology tab.
- **`crates/node/antelope-node/src/main.rs` & `config.rs`:** Add `[p2p]` BP-auth & `bp_mesh_tx_policy` fields, `[p2p.bp_peering]` (including `SentryPeeringCert` paths and DNS SSRF/testnet allowlist settings), `[topology]` TOML config, `antelope-node bp-peering sign-cert` offline cert-minting CLI, and `antelope-node topology recommend-schedule` CLI subcommand.

### 12.2 Zero-Downtime Migration Path (Static `[p2p].peers` -> `+bpauth2` Auto-Peering)

BPs can migrate a live Savanna network from manual static peering to encrypted `+bpauth2` auto-peering with **zero coordinated flag-day and zero downtime**:

1. **Stage A — Offline `SentryPeeringCert` Provisioning & Dual-Mode Upgrade (`bp_auth_mode = "prefer"`):**
   - Operators generate a disposable peering keypair on each private sentry, mint its offline-signed `SentryPeeringCert` on the producer/air-gapped signing host (keeping hot block-signing and BLS finalizer keys completely off sentries), and enable `bp_auth_mode = "prefer"` and `[topology].enabled = true` alongside existing static `[p2p].peers`.
   - Upgraded `antelope-rust` BPs immediately authenticate each other over existing sockets (`BpAuthState::Verified`) while remaining 100% compatible with Spring peers and non-upgraded nodes.
2. **Stage B — Dedicated Private BP Peering Nodes (`bp_listen`, `bp_auth_mode = "required"`, `bp_mesh_tx_policy = "validated_only"`):**
   - Operators deploy dedicated private BP peering nodes (zero public listener, wired internally to their subjective-billing public Edge/API nodes and air-gapped producer) running `bp_listen = "0.0.0.0:19876"`, `bp_auth_mode = "required"`, `bp_mesh_tx_policy = "validated_only"`, and advertising regional IPv4/IPv6 or DNS `hostname:port` sentries under `[[p2p.bp_peering.advertise_endpoints]]`.
   - `LivePeerReconciler` automatically discovers peer sentries via `NetMessage 16`, validates DNS + post-resolution SSRF checks, dials the lowest-latency sentry for each neighbor, verifies `+bpauth2` + live block/vote flow, and establishes redundant encrypted BP links alongside existing static peers.
3. **Stage C — Retire Static Peer Lists & Enable Zero-Restart Rotation:**
   - Once Monitor metrics confirm all active BPs are peered via `+bpauth2` (`antelope_bp_peering_verified_peers`), operators trim legacy manual IP entries from `[p2p].peers` (keeping 1–2 trusted internal edge / bootstrap seeds pinned). From this point forward, sentry rotations (`SIGHUP`), compromised-sentry revocations (`revoked_before_seq` bump), and top-21 schedule changes happen automatically across the mesh with zero restarts.

### 12.3 Phased Rollout Plan

| Phase | Deliverables | Verification Gate |
| :--- | :--- | :--- |
| **Phase 1 — Passive Telemetry & Spring-Safe Wire** | `+topo1` capability negotiation, `NetMessage` variant `15` codec, `ChainState` + `SentryPeeringCert` key verifier, passive taps (`RTT`, `block_prop`, `apply_p99` + CPU skew, `vote_latency`), `GET /v1/monitor/topology` + `/metrics`. | Interop soak against live Spring `v1.2.2` / `v1.4.1` peers confirming **0** unexpected disconnects, **0** variant `15` frames sent to Spring, and `100%` `FcEncode`/`FcDecode` fuzz + `SB-06` bounds tests. |
| **Phase 2 — Anti-Gaming Engine & Monitor WebUI** | Symmetric `A <-> B` corroboration, triangle-inequality filter, 5-epoch rolling integer median, canonical `topology_digest`, anomaly detector (including Alcor Phase 10 skew replay test), Monitor WebUI Canvas graph. | Deterministic property tests verifying bit-identical `topology_digest` under arbitrary report arrival permutations + adversarial simulation tests (`1 ms` liar, colluding pair, clock drift). |
| **Phase 3 — `SentryPeeringCert`, `+bpauth2` Handshake, Encrypted Envelopes & Zero-Restart Reconciler** | Offline `SentryPeeringCert` (`sign-cert` CLI, 2-step chain, monotonic `revoked_before_seq` eviction), `+bpauth2` 1-RTT mutual auth (`off`/`prefer`/`required`), `bp_mesh_tx_policy` (`validated_only` default / `blocks_and_votes_only` opt-in) with `80 MiB` consensus > `16 MiB` tx queue isolation, pre-auth per-IP rate limiter & `2 s` timeout, `NetMessage` variant `16` AEAD envelope (`x25519-dalek` + `ring`), `LivePeerReconciler` make-before-break migration, post-resolution DNS SSRF & DNS-rebinding guards, schedule-exit grace window, `SIGHUP` hot reload. | Adversarial P2P tests (reflection/replay rejection, `revoked_before_seq` instant sentry eviction, scanner flood isolation, post-DNS SSRF rejection covering RFC 1918/CGNAT/loopback/link-local/IPv4-mapped IPv6/DNS rebinding, `validated_only` tx-flood vs. `80 MiB` consensus queue priority, zero-ciphertext-to-followers assertion) + live sentry IP/DNS rotation soak confirming **0 missed blocks** and **0 dropped Savanna votes**. |
| **Phase 4 — Smart Auto-Peering & Tier 2 Schedule Advisor** | Opt-in `k + m` multi-sentry auto-peering (preserving pinned peers + churn guard), integer multi-start NN + 2-opt/Or-opt solver + hysteresis gate, `antelope-node topology recommend-schedule` CLI. | Multi-region Alcor Testnet soak (`200 ms` Savanna) comparing handoff latency & missed-slot rates before vs. after multi-sentry peering and recommended schedule; zero peer flapping over 72 h. |
| **Phase 5 — Community Pilot & Tier 3 Evaluation** | Cross-BP pilot on Alcor / Jungle4 / Telos Testnet / Vaulta; refine defaults from real BP feedback; author separate Tier 3 RFC if BPs want on-chain `eosio::submittopo` automation. | Published public telemetry report + BP governance sign-off. |

---

## 13. Open Questions for Community Review

We specifically invite feedback from **Alcor, EOSUSA, Vaulta, Telos, and Antelope BP operators** on ten design parameters before locking v1 wire constants:

1. **Reporting Cadence & Rolling Window (`60 s` vs `120 s` vs `300 s`):**
   - Is a `120 s` default epoch (`5`-epoch = `10 min` median window) fast enough to catch transient BGP detours and CPU billing bursts on `200 ms` chains like Alcor, or should `60 s` be the default given the tiny `~216 B/s` per-link bandwidth footprint?
2. **`SentryPeeringCert` Lifetimes & Optional `@peering` Permission (EOSUSA Refinement Incorporated):**
   - Incorporating EOSUSA's operational review, v1 makes offline/producer-signed **`SentryPeeringCert`** the **recommended production default** so hot block-signing and Savanna BLS finalizer private keys never touch internet-facing or peering sentries (with `DirectOnChainKey` retained strictly for single-box dev/testnet setups).
   - What default certificate lifetime feels most ergonomic for BP operations (`30`, `90`, or `180` days), and do BPs want standardized support for signing `SentryPeeringCert` via an optional on-chain `<producer>@peering` permission in addition to the active block-signing / finalizer key?
3. **Capability Negotiation (`HandshakeMessage::agent` `+topo1,bpauth2` Tokens):**
   - Confirming with operators running diverse Spring versions (`v1.1`, `v1.2`, Telos `v1.4`, Alcor forks) and custom P2P firewalls/proxies: do any existing monitoring scripts or P2P filters match exact `agent` strings and break if `antelope-rust-node` appends `(+topo1,bpauth2)`? Would explicit opt-in defaults (`enabled = false`, `bp_auth_mode = "off"`) sufficiently protect existing scripts?
4. **Dedicated Private BP Peering Pipeline & `bp_mesh_tx_policy` Default (EOSUSA Refinement Incorporated):**
   - Incorporating EOSUSA's production pipeline feedback (`Public Internet -> Public Edge/API/P2P (subjective billing) -> Dedicated Private BP Peering (bp_auth_mode = "required", zero public listener) -> Other BPs & Producer`), v1 defaults to `[p2p].bp_mesh_tx_policy = "validated_only"` (with `80 MiB` consensus `PeerQueue` strictly prioritized ahead of the `16 MiB` tx queue) and offers `"blocks_and_votes_only"` as an opt-in mode.
   - Are there any additional subjective-billing or tx-size guardrails operators want enforced before a validated pending transaction is relayed across `+bpauth2` links?
5. **Schedule-Exit Grace Window (`10 min` vs. `30 min`) & Standby Top-N Inclusion:**
   - Should the default trust set for both topology reports and encrypted BP endpoint envelopes include only the active `21` producers, or top `30–42` paid standby producers (`allow_standby_top_n = 10..=21`) so newly promoted BPs already have verified `+bpauth2` peering and corroborated latency edges before entering active rotation?
   - Is `schedule_exit_grace_secs = 600` (`10 min`) the right grace window before disconnecting an exited BP and rotating the epoch DEK, or would `1,800 s` (`30 min`) better smooth frequent rank-21/22 vote flips?
6. **Envelope Cipher Suite Default (`X25519` vs. Hybrid `X25519MLKEM768`):**
   - `antelope-crypto` already ships pure-Rust `X25519MlKem768KeyPair` (`ml-kem 0.3.4`). Wrapping a 21-BP envelope with `X25519` is `~1.6 KiB`, whereas hybrid `X25519MLKEM768` adds `1,088 B` per recipient (`~24 KiB` for 21 BPs, still `< 1 B/s` amortized). Should v1 default to compact `X25519` (`cipher_suite = 0`) with opt-in `X25519MLKEM768` (`cipher_suite = 1`), or ship hybrid PQ wrapping enabled by default?
7. **Schedule Hysteresis & Churn Thresholds:**
   - Are the proposed Tier 2 defaults (**`>= 10%` ring improvement + `>= 150 ms` absolute saving**, sustained for **`6` consecutive epochs**, **`1 hour`** cooldown) well-calibrated for BP msig review, or would operators prefer a longer cooldown (e.g., `6–24 hours`) for mainnet governance ergonomics?
8. **Worst-Hop Penalty vs. Total Ring Minimization (`200 ms` vs. `500 ms` Chains):**
   - On `200 ms` Alcor, a single `240 ms` transoceanic handoff hop risks missing the next producer's first block, whereas on `500 ms` Vaulta/Telos there is wider slack. Should the quadratic worst-hop threshold (`block_interval_ms / 2`) be exposed directly in `specs/*.toml` so each chain tunes its own hop-vs-total-ring tradeoff?
9. **DNS Hostnames (`hostname:port`) & Post-Resolution SSRF Recheck Cadence (EOSUSA Refinement Incorporated):**
   - Incorporating EOSUSA's review, v1 explicitly supports validated DNS hostnames (`hostname:port`, `<= 253` B, e.g., `bp-us-east.example.net:19876`) in `BpEndpoint` alongside IPv4/IPv6 literals, enforcing the private/loopback/link-local/CGNAT/multicast SSRF check strictly **after** DNS resolution on every resolved `IpAddr` immediately before `TcpStream::connect()` and re-validating on every reconnect and DNS TTL refresh.
   - Is `dns_recheck_interval_secs = 300` (`5 min`) the right refresh floor for DNS-backed sentries (respecting shorter DNS TTLs when exposed by the resolver), and should mixed public+private DNS responses reject the whole record strictly (recommended) or merely filter out the private IPs?
10. **Monitor Exposure of BP Peering State:**
    - Should `GET /v1/monitor/topology` expose strictly aggregate counters (`verified_bp_peers`, `active_migrations`, `peer_producer_names`, `region_hints`) with zero IP addresses so `--monitor-listen` stays safe behind read-only team dashboards, while any IP-level troubleshooting lives solely in structured local logs / local Unix-socket CLI inspection?

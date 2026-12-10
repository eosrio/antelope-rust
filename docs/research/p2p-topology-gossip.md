# RFC: Native P2P Topology Gossip, Smart Auto-Peering & Deterministic Schedule Optimization (`antelope-rust`)

**Status:** Draft RFC for Community & BP Review (Tier 1 + Tier 2, `antelope-rust`-native)  
**Date:** 2026-12-10  
**Scope:** Signed, zero-new-PKI P2P topology telemetry gossip (`antelope-node`), 100% Spring-compatible capability negotiation, anti-gaming deterministic integer topology map, operational monitoring + smart auto-peering (Tier 1), and deterministic latency-optimal producer schedule ordering (Tier 2).  
**Consensus & Compatibility Guarantee:** Strictly **zero consensus changes** in Tier 1 and Tier 2. Preserves 100% wire compatibility with `AntelopeIO/spring` `net_plugin` (`NET_VERSION_BASE + 11 = 0x04c0`): extension frames are **never emitted** to Spring peers.

---

## Executive Summary

Antelope Savanna networks achieve sub-second finality (`200 ms` blocks on Alcor, `500 ms` on Vaulta and Telos), yet the Antelope P2P layer (`net_plugin`) remains **topology-blind**:

1. Operators maintain static, manually curated peer lists without real-time visibility into cross-network RTT, asymmetric links, or regional eclipse risk.
2. On-chain transaction receipts record only the *producing* node's billed CPU time (`cpu_usage_us`), masking hardware or execution skew across validating peers — as exposed during the **Alcor Phase 10 burst**, where a fast producer billed **`1.34 ms`** on-chain while slower validators required **`~200 ms`** to apply the exact same block (nearly saturating the entire 200 ms slot budget).
3. Slow or silently failing Savanna finalizers degrade strong QC formation before an outright stall (`halt_weight = W - T + 1 = 7` on a 21-finalizer committee), yet no shared P2P diagnostic surface exposes per-finalizer vote latency and participation network-wide.
4. Active producer schedules are ordered alphabetically (or arbitrarily by governance) rather than by physical inter-BP latency, causing unnecessary transoceanic handoff hops (`200–300 ms`) on every round boundary.

This RFC specifies a lightweight, **`antelope-rust`-native** (no Spring sidecar) **P2P Topology Gossip** protocol delivering two equal-priority, chain-configurable consumers from a single deterministic integer topology map:

- **100% Spring Wire-Compatible:** Capability negotiation uses an opt-in `+topo1` token inside `HandshakeMessage::agent` and gates the new `NetMessage` variant (`15`) strictly on negotiated peers. Spring nodes never receive unknown wire frames or altered handshake layouts.
- **Zero New PKI & Privacy-Preserving:** Active (and optionally top-N standby) producers sign compact `SignedTopologyReport` payloads every `60–300 s` using their existing on-chain **block-signing key** (`ProducerAuthoritySchedule`) and/or **Savanna finalizer key** (`FinalizerPolicy`). Edges are keyed strictly by `producer_name` (`Name`) or salted `node_id_hash` — **private peering IPs and hostnames are never gossiped**.
- **Passive, Zero-Flood Telemetry (~24 B/edge, ~612 B/report):** Reuses existing `TimeMessage` keepalives, `BlockExecutionProfile`, and `vote_processor` timestamps to report transport RTT/jitter/loss, end-to-end block propagation lag, local block apply `p50`/`p99` + CPU billing skew, and Savanna vote latency/participation at **`< 250 B/s`** per link.
- **Anti-Gaming & Bit-Exact Integer Determinism:** Symmetric `A <-> B` corroboration, triangle-inequality consistency checks, and rolling multi-epoch integer medians defeat self-reported `1 ms` spoofing and colluding outliers. Every converged node computes the exact same `topology_digest` with zero floating-point arithmetic.
- **Dual Consumers (Equal Priority):**
  - **Consumer 1 (Tier 1 — Operations & Smart Auto-Peering):** Read-only `GET /v1/monitor/topology`, Prometheus `/metrics`, live Monitor WebUI Canvas graph, automated anomaly detection (CPU skew, lagging finalizers, asymmetric links, eclipse risk), and deterministic `k` fast-path + `m` cross-region diversity auto-peering (always preserving operator-pinned peers).
  - **Consumer 2 (Tier 2 — Deterministic Schedule Ordering):** Integer multi-start Nearest-Neighbor + deterministic 2-opt/Or-opt tour optimizer with stability hysteresis, producing verifiable off-chain `antelope-node topology recommend-schedule` diffs ready for BP msig review (with a clean future path to Tier 3 on-chain commitment).

---

## 1. Motivation & Grounding in Current `antelope-rust` Codebase

### 1.1 Existing Primitives We Build Directly On

Rather than introducing an external daemon or sidecar, `antelope-rust` already owns every measurement tap, cryptographic verifier, and read-only telemetry surface inside `crates/node/antelope-node`, `crates/foundations/antelope-primitives`, and `crates/core/antelope-finality`:

| Subsystem | Existing Source Location | Concrete Primitives Available Today |
| :--- | :--- | :--- |
| **P2P Framing & `NetMessage`** | `crates/node/antelope-node/src/p2p.rs` | `[u32 LE len][fc::raw net_message]`, `SB-06` `DEFAULT_MAX_FRAME_BYTES = 8 MiB`, `NET_VERSION_BASE = 0x04b5`, `PROTO_VERSION_MAX = 11` (`0x04c0`, Spring 1.2.2 parity), `NetMessage` variants `0..=14` (`14` = `PqVote`), `TimeMessage { org, rec, xmt, dst }`. |
| **Peer Registry & Keepalives** | `crates/node/antelope-node/src/p2p_server.rs` | `PeerRegistry`, `PeerGossipPolicy`, `DEFAULT_KEEPALIVE_INTERVAL = 10s`, passive `TimeMessage` ping/reply loop (`p2p_server.rs:4319, 4831`), `last_rtt_ms`, separated priority `PeerQueue` budgets (`80 MiB` consensus, `16 MiB` tx, `16 MiB` sync). |
| **Producer & Key Schedules** | `crates/foundations/antelope-primitives/src/block.rs` & `name.rs` | `Name(pub u64)` (`as_u64()`), `ProducerAuthoritySchedule`, `ProducerAuthority`, `BlockSigningAuthority::V0` (`threshold`, `Vec<KeyWeight>`), `WirePublicKey` (`K1`/`R1`/`WA`/`EM`/`ED`/`ML-DSA`), `WireSignature`. |
| **Savanna Finalizer Policy** | `crates/core/antelope-finality/src/quorum.rs` | `FinalizerPolicy`, `FinalizerAuthority { description, weight, public_key }`, `QuorumThresholds` (`W = 21`, `T = 15`, `halt_weight = 7`, `equivocation_weight = 9`), `VoteMessage`. |
| **Execution Profiling** | `crates/core/antelope-chain` & `crates/node/antelope-node/src/monitor.rs` | `BlockExecutionProfile` (`total_us`, `header_qc_us`, `trx_exec_us`, `wasm_exec_us`, `state_commit_us`, `lib_flush_us`), `ScheduleHealthView`, `PeerTelemetryView`, strictly read-only `MonitorServer` (`GET`/`HEAD` only) with `/api/snapshot`, `/api/stream`, `/metrics`, and embedded `monitor_ui.html`. |
| **Chain & Node Config** | `crates/foundations/antelope-primitives/src/spec.rs` & `crates/node/antelope-node/src/config.rs` | Data-driven `ChainSpec` (`specs/*.toml`, `TimingSpec`), strict `#[serde(default, deny_unknown_fields)]` TOML config sections. |

### 1.2 Real-World Operational Blind Spots Addressed

1. **Hardware & CPU Billing Skew (Alcor Phase 10 Burst Pattern):** During the live Alcor Phase 10 burst workload, a high-frequency producer executed and billed a transaction burst at **`1.34 ms`** on-chain, while slower validating nodes took **`~200 ms`** to apply the exact same block — consuming nearly `100%` of Alcor's `200 ms` slot interval (versus steady-state Track P2 `antelope-rust` apply p50 of `0.67 ms` documented in [`spring-vs-rust-performance.md`](./spring-vs-rust-performance.md)). Because on-chain receipts record only the producer's local execution time, the network had no early warning until validators fell behind. Gossiping `apply_p50_us` / `apply_p99_us` alongside `cpu_skew_ratio_bps` makes validator hardware skew visible in real time.
2. **Pre-Stall Savanna Finalizer Visibility:** In Savanna (`W = 21`, `T = 15`), finality halts when `7` finalizers (`halt_weight = W - T + 1`) fail to deliver timely strong votes. Today each node sees only its local arrival stream; sharing `vote_latency_p50_ms` and `vote_participation_bps` surfaces degraded finalizers or regional vote-relay bottlenecks *before* quorum collapses.
3. **Inter-BP Handoff Latency & Partition Risk:** On a `200 ms` (Alcor) or `500 ms` (Vaulta/Telos) chain, consecutive producers placed across `220–280 ms` transoceanic links consume over half a slot just propagating the boundary block and its parent QC, raising missed-slot and micro-fork rates. Simultaneously, naive latency-only peering risks clustering a node entirely inside one metro/cloud region (eclipse/partition vulnerability).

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

    subgraph DetEngine["Anti-Gaming & Deterministic Integer Engine"]
        A1["Symmetric A<->B Corroboration\n+ Triangle-Inequality Filter"]
        A2["5-Epoch Rolling Integer Median\nBTreeMap + Name u64 Tie-Break"]
        A3["Canonical TopologyMap\n+ Bit-Exact topology_digest"]
    end

    subgraph Consumers["Dual Consumers (Equal Priority, Chain-Configurable)"]
        C1["Consumer 1 (Tier 1): Ops & Peering\n/v1/monitor/topology | /metrics | WebUI\nAnomaly Alerts | k Fast + m Diverse Peers"]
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
```

### Explicit Non-Goals (Tier 1 & Tier 2)

- **No Spring sidecar or Spring fork required:** Mixed Spring + `antelope-rust` meshes operate seamlessly; `antelope-rust` nodes form a self-healing topology overlay over existing P2P links.
- **No consensus rule changes:** Neither block validity, QC verification, nor automatic on-chain schedule rotation is altered in Tier 1 or Tier 2.
- **No private infrastructure leakage:** IPv4/IPv6 addresses, listening ports, internal hostnames, and `p2p_address` strings are **strictly excluded** from all gossiped payloads.
- **No consensus-queue contention:** Topology gossip runs strictly off the consensus critical path and never shares byte budgets with `signed_block` or `vote_message` queues.

---

## 3. 100% Spring-Compatible Capability Negotiation & Wire Framing

### 3.1 Why Naive P2P Extensions Break Spring `net_plugin`

Inspection of `crates/node/antelope-node/src/p2p.rs` and upstream `AntelopeIO/spring` (`protocol.hpp`, `net_plugin.cpp`) establishes three hard wire invariants:

1. **`HandshakeMessage` (`variant 0`) is fixed-schema `fc::raw`:** Appending fields to `HandshakeMessage` causes Spring's `fc::raw::unpack` to leave trailing bytes or fail deserialization and immediately close the socket.
2. **`network_version` must stay within `NET_VERSION_BASE..=NET_VERSION_BASE + NET_VERSION_RANGE` (`0x04b5..=0x051f`):** Encoding capability bitflags in the upper bits of `network_version` causes Spring's `to_protocol_version` to downgrade the connection to `PROTO_VERSION_BASE (0)`, disabling Savanna votes (`PROTO_VERSION_SAVANNA = 9`) and `block_range` notices (`PROTO_VERSION_BLOCK_RANGE = 8`).
3. **`net_message` is a closed `fc::static_variant` (`0..=13` in Spring):** Sending any variant tag `>= 14` (such as `antelope-rust`'s `14 = PqVote` or a new topology tag `15`) to a Spring peer triggers an `fc::exception` in `unpack` and drops the peer connection.

### 3.2 Zero-Breakage Capability Negotiation (`+topo1`)

To preserve **100% Spring compatibility** with zero handshake round-trip overhead:

1. **Advertisement in `HandshakeMessage::agent`:**
   - Keep `network_version = LIGHT_CLIENT_NETWORK_VERSION` (`0x04c0`, Spring 1.2.2 v11) and `HandshakeMessage` binary layout **100% unchanged**.
   - `antelope-rust` nodes with `[topology].enabled = true` append a structured capability suffix to their UTF-8 `agent` string, e.g.:
     ```text
     antelope-rust-node/0.5 (+topo1)
     ```
     (Multiple future capabilities use comma-separated tokens inside `(+...)`, e.g. `(+topo1,pq1)`.)
   - Spring treats `agent` purely as a logged/displayed `std::string` (`max 256 B`) with zero protocol parsing.
2. **Symmetric Per-Peer Capability Gate in `PeerRegistry`:**
   - Add `capabilities: PeerCapabilities` (bitflags: `TOPO_V1 = 1 << 0`) to each active peer record in `PeerRegistry` (`crates/node/antelope-node/src/p2p_server.rs`).
   - Upon completing a valid `HandshakeMessage` (matching `chain_id`, non-duplicate `node_id`), parse the peer's `agent` string for the exact token `+topo1` (delimited by `(` / `,` and `,` / `)`).
   - **Transmit Invariant (Fail-Closed):** `NetMessage::TopologyReport` (variant `15`) is **ONLY** enqueued to peers where `local_config.topology.enabled && peer.capabilities.contains(PeerCapabilities::TOPO_V1)`. It is **NEVER** sent to Spring peers, light clients (`:blk`), or pre-handshake sockets.
   - **Receive Invariant (Fail-Closed):** If a peer that did *not* advertise `+topo1` (or has not completed handshake) sends variant tag `15`, the frame is rejected before body decode (`SB-06` tag peek via `NetMessage::peek_payload_tag`) and the connection's misbehavior counter is incremented.

### 3.3 Wire Framing & Queue Isolation (`SB-06` Hardened)

| Parameter | Value / Rule | Rationale |
| :--- | :--- | :--- |
| **TCP Frame Envelope** | `[u32 LE len][varuint32(15)][fc::raw WireSignedTopologyReport]` | Identical framing to Spring `net_message`; reuses `SB-06` pre-allocation length check. |
| **Hard Max Frame Size** | `MAX_TOPOLOGY_REPORT_BYTES = 4_096` (`4 KiB`) | Checked on the 4-byte length prefix *after* `peek_payload_tag == 15` and *before* `FcDecode` allocation — prevents memory amplification. |
| **Outbound Queue Isolation** | Dedicated bounded low-priority `PeerQueue` (`64` frames / `256 KiB` per peer), drained **strictly below** consensus (`80 MiB`) and sync (`16 MiB`) queues | Topology frames are droppable on congestion; they can **never** delay, drop, or disconnect a peer over `signed_block` or `vote_message` traffic. |
| **Inbound Rate Limit** | Per-peer token bucket: `1 report / 2 s`, burst `24` (covers full 21-BP epoch catch-up on reconnect) | Stops topology relay floods before signature verification CPU is spent. |
| **Pre-Verify Fast Reject** | Check `len <= 4096`, `ttl <= 8`, `chain_id == local`, freshness window, dedup LRU, and `signer in active_schedule` **before** cryptographic verify | Eliminates signature-verification DoS from unscheduled/replayed packets in `O(1)` time. |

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

/// Cryptographic authentication envelope using existing on-chain keys (zero new PKI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologySignerAuth {
    /// Variant 0: Signed by reporter's active BlockSigningAuthority (single key or WTMsig Vec).
    /// Supports K1, R1, ED, and future ML-DSA-87 keys already registered in ProducerAuthoritySchedule.
    ProducerBlockKey {
        signatures: Vec<WireSignature>,
    },
    /// Variant 1: Signed by a Savanna finalizer BLS12-381 key registered in active FinalizerPolicy.
    /// Useful when a BP separates block-signing HSMs from finalizer nodes.
    FinalizerBlsKey {
        finalizer_key: WireBlsPublicKey,
        signature: WireBlsSignature,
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
   - **Sybil Rejection:** Any report whose `reporter` is not in the active (or configured top-N standby) schedule — or whose signature fails — is immediately rejected, counted under `antelope_topology_reports_rejected_total{reason=...}`, and **never relayed**.
3. **Canonical Edge Ordering Invariant:** `body.edges` MUST be strictly ascending by `peer_producer.as_u64()` with zero duplicates and `peer_producer != body.reporter`. Non-canonical edge arrays fail `FcDecode` validation immediately, ensuring unique signing digests and `O(E)` merge operations.

### 4.4 Wire Byte Budget & Network Bandwidth Overhead

| Scenario | Header + `ttl` + `self_metrics` | Edges (`24 B` each) | Auth Envelope | Total Frame Size | Network Traffic per Link (`60 s` cadence, 21 BPs) | Network Traffic per Link (`120 s` cadence, 21 BPs) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Standard 21-BP Active Set (K1/R1 sig)** | `70 B` | `20 × 24 = 480 B` | `67 B` (`1` K1 sig) | **`617 B`** | **`216 B/s`** (`1.73 kbps`) | **`108 B/s`** (`0.86 kbps`) |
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
  server_proc_us = clamp(reply.xmt.saturating_sub(reply.rec) / 1_000, 0, rtt_us)
  net_rtt_ms = (rtt_us.saturating_sub(server_proc_us) + 500) / 1_000   // integer rounding
  ```
- **Integer Jitter (RFC 3550-style EWMA, `1/16` smoothing, zero floats):**
  ```text
  delta_us = abs_diff(net_rtt_us, prev_rtt_us)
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

1. **Operator Local Peer Labels (Highest Trust):** Optional local-only mapping in `[topology.peer_labels]` (`"peer-endpoint" = "producername"`) — never transmitted over the wire.
2. **Optional Handshake Key Match:** If the peer populates `HandshakeMessage::key` + `sig` (existing Spring `peer-key` / `peer-private-key` authentication) matching a key in active `ProducerAuthoritySchedule`, the connection is cryptographically bound to that `producer_name`.
3. **Observed Direct-Hop Attribution (Fallback for `block_prop` / `vote_latency`):** Even without a direct link label, `block_prop_p50_ms` / `block_prop_p95_ms` and `vote_latency_p50_ms` are *always* cryptographically self-attributing because every block header is signed by `header.producer` and every vote is signed by `finalizer_key`. In that case, `DIRECT_P2P_PEER = 0` and `rtt_p50_ms = u16::MAX` (unavailable) while end-to-end propagation metrics are still reported cleanly.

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

1. **Operator-Pinned Peers Always Honored:** Every peer listed in `[p2p].peers` and `[topology.auto_peering].pinned_peers` is immutable and **never** evicted or replaced.
2. **Candidate Address Resolution (Zero IP Gossip):** Auto-peering maps candidate `producer_name`s to dialable `host:port` endpoints exclusively from operator-configured local peer directories (`[topology.peer_directory]`) or an explicitly operator-approved on-chain/signed `bp.json` peer catalog — never from gossip packets.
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

## 9. Configuration Schema (`node-config.toml` & `specs/*.toml`)

Following `crates/node/antelope-node/src/config.rs` (`#[serde(default, deny_unknown_fields)]`), operators opt in via `[topology]`, while chain defaults can live in `specs/*.toml`:

```toml
[topology]
enabled = false                        # Opt-in; advertises `+topo1` in HandshakeMessage::agent
epoch_duration_secs = 120              # Configurable 60..=300 s (default 120 s)
rolling_window_epochs = 5              # Multi-epoch median window (default 5)
gossip_ttl = 6                         # Max relay hops (1..=8)
include_standby_top_n = 0              # 0 = active schedule only; e.g. 30 = active + top standby
include_non_producer_edges = false     # Keep false for strict Producer(Name)-only edges
expose_full_matrix_metrics = false     # Avoid high-cardinality Prometheus labels unless opted in

# Signer selection (reuses existing [producer] keys; zero new PKI)
sign_with = "producer_block_key"       # "producer_block_key" | "finalizer_bls_key" | "none" (observer)

[topology.auto_peering]
enabled = false                        # Consumer 1 smart auto-peering (pinned [p2p].peers untouched)
fast_peers_k = 4                       # Lowest-cost fast-path peers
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

## 10. Security Threat Model & Mitigations

| Threat / Attack Vector | Attack Mechanics | Mitigation in This RFC |
| :--- | :--- | :--- |
| **Sybil Report Flooding** | Unprivileged nodes spam fake `SignedTopologyReport` frames to pollute the graph or burn CPU. | Strictly require `reporter` in on-chain active (or configured top-N standby) `ProducerAuthoritySchedule` / `FinalizerPolicy` checked **before** signature verification; reject unknown signers in `O(1)` and never relay. |
| **Unilateral Latency Spoofing (`1 ms` Lie)** | Dishonest BP reports `1 ms` RTT to all peers to attract peering or capture favorable schedule slots. | Symmetric `A <-> B` corroboration takes conservative `max(d_AB, d_BA)` on asymmetric outliers (`diff > max(15 ms, lo/4)`); reverse-triangle check flags `TRIANGLE_ANOMALY` and drops liar's unilateral claims. |
| **Colluding BP Clique** | Two or more colluding BPs mutually report `1 ms` to each other and fake distances to honest BPs. | Triangle-inequality checks against the remaining honest majority (`> 2/3`) expose impossible shortcuts to non-colluding peers; colluding pair can at most place *themselves* adjacent (which is harmless if they truly sit in the same DC). |
| **Replay & Stale-Report Injection** | Attacker replays a valid past `SignedTopologyReport` from an earlier outage to trigger bad peering or schedule churn. | Bounded freshness window (`|ts - now| <= 2 * epoch_duration_ms`, `epoch_id` within `+-1`), strictly monotonic per-reporter `seq`, and `(reporter, epoch_id, seq)` LRU deduplication. |
| **Cross-Protocol Signature Replay** | Attacker tries to repurpose a topology signature as a block header or Savanna vote signature (or vice versa). | Explicit domain separation prefix `b"antelope-topology-report-v1\0" || chain_id` for block keys and dedicated BLS DST `..._ANTELOPE_TOPO_V1_` for finalizer keys. |
| **Private IP / Sentry Deanonymization** | Adversary parses gossip payloads to harvest private BP peering IPs for targeted DDoS. | **Zero IP/hostname/port fields exist in the wire schema.** Edges key strictly on `Name` (or opt-in epoch-salted 8-byte `node_id_hash`). Smart auto-peering resolves addresses exclusively via local/public operator directories. |
| **Consensus Queue Starvation / Memory DoS** | Flood of oversized or rapid topology frames stalls `signed_block` or `vote_message` delivery. | `MAX_TOPOLOGY_REPORT_BYTES = 4 KiB` enforced before decode (`SB-06`), dedicated droppable low-priority outbound queue (`256 KiB`), per-peer token bucket (`1 / 2 s`, burst `24`), and `<= 64` edges / `<= 8` sigs cap. |
| **Eclipse Attack via Smart Auto-Peering** | Adversary manipulates peer metrics to force a node into connecting solely to attacker-controlled peers in one cluster. | Operator-pinned peers are never evicted; `m` cross-region diversity slots force geographic spread via farthest-first RTT maximization; churn capped at `1` peer per `10 min`. |
| **Clock-Skew Poisoning** | Local NTP drift skews `block_prop_p50_ms` (`first_seen_utc - block.timestamp`). | Passive 4-timestamp `TimeMessage` median clock-offset correction applied before computing block propagation lag; `CLOCK_OFFSET_CORRECTED` flag recorded per edge. |
| **Spring Peer Disconnection Regression** | Sending unknown `NetMessage` tag `15` or modified `HandshakeMessage` disconnects live Spring `net_plugin` peers. | `HandshakeMessage` binary layout and `network_version` (`0x04c1`) remain 100% untouched; variant `15` is strictly gated on negotiated `+topo1` capability in `PeerRegistry`. |

---

## 11. Crate Placement & Phased Rollout Plan

### 11.1 Workspace & Crate Boundary Alignment

Per [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md), consensus crates (`antelope-primitives`, `antelope-finality`, `antelope-chain`) stay completely free of networking and P2P gossip logic:

- **`crates/node/antelope-node/src/p2p.rs`:** Add `NetMessage::TopologyReport(Box<WireSignedTopologyReport>)` (tag `15`), `PeerCapabilities` parsing from `HandshakeMessage::agent`, and `FcEncode`/`FcDecode` with strict `MAX_TOPOLOGY_REPORT_BYTES` & canonical edge-order validation.
- **`crates/node/antelope-node/src/p2p_server.rs`:** Track `PeerCapabilities` in `PeerRegistry`, add dedicated low-priority topology outbound queue and per-peer inbound token bucket, and expose passive `TimeMessage` RTT/jitter/loss/clock-offset samples.
- **`crates/node/antelope-node/src/topology/` (new zero-`unsafe` submodule):**
  - `wire.rs` (payload & signing/verification against `ProducerAuthoritySchedule` / `FinalizerPolicy`)
  - `collector.rs` (passive taps for `TimeMessage`, block arrival, `BlockExecutionProfile`, `vote_processor`)
  - `engine.rs` (anti-gaming corroboration, triangle checks, 5-epoch rolling integer median, `topology_digest`, anomaly detector)
  - `peering.rs` (Consumer 1 deterministic `k + m` smart auto-peering planner)
  - `schedule.rs` (Consumer 2 deterministic integer TSP solver + hysteresis gate)
- **`crates/node/antelope-node/src/monitor.rs` & `monitor_ui.html`:** Expose `GET /v1/monitor/topology`, Prometheus topology series on `/metrics`, and the Canvas Topology tab.
- **`crates/node/antelope-node/src/main.rs` & `config.rs`:** Add `[topology]` TOML config and `antelope-node topology recommend-schedule` CLI subcommand.

### 11.2 Phased Rollout Plan

| Phase | Deliverables | Verification Gate |
| :--- | :--- | :--- |
| **Phase 1 — Passive Telemetry & Spring-Safe Wire** | `+topo1` capability negotiation, `NetMessage` variant `15` codec, `ChainState` key verifier, passive taps (`RTT`, `block_prop`, `apply_p99` + CPU skew, `vote_latency`), `GET /v1/monitor/topology` + `/metrics`. | Interop soak against live Spring `v1.2.2` / `v1.4.1` peers confirming **0** unexpected disconnects, **0** variant `15` frames sent to Spring, and `100%` `FcEncode`/`FcDecode` fuzz + `SB-06` bounds tests. |
| **Phase 2 — Anti-Gaming Engine & Monitor WebUI** | Symmetric `A <-> B` corroboration, triangle-inequality filter, 5-epoch rolling integer median, canonical `topology_digest`, anomaly detector (including Alcor Phase 10 skew replay test), Monitor WebUI Canvas graph. | Deterministic property tests verifying bit-identical `topology_digest` under arbitrary report arrival permutations + adversarial simulation tests (`1 ms` liar, colluding pair, clock drift). |
| **Phase 3 — Smart Auto-Peering & Tier 2 Schedule Advisor** | Opt-in `k + m` auto-peering (preserving pinned peers + churn guard), integer multi-start NN + 2-opt/Or-opt solver + hysteresis gate, `antelope-node topology recommend-schedule` CLI. | Multi-region Alcor Testnet soak (`200 ms` Savanna) comparing handoff latency & missed-slot rates before vs. after applying recommended schedule; zero peer flapping over 72 h. |
| **Phase 4 — Community Pilot & Tier 3 Evaluation** | Cross-BP pilot on Alcor / Jungle4 / Telos Testnet / Vaulta; refine defaults from real BP feedback; author separate Tier 3 RFC if BPs want on-chain `eosio::submittopo` automation. | Published public telemetry report + BP governance sign-off. |

---

## 12. Open Questions for Community Review

We specifically invite feedback from **Alcor, EOSUSA, Vaulta, Telos, and Antelope BP operators** on six design parameters before locking v1 wire constants:

1. **Reporting Cadence & Rolling Window (`60 s` vs `120 s` vs `300 s`):**
   - Is a `120 s` default epoch (`5`-epoch = `10 min` median window) fast enough to catch transient BGP detours and CPU billing bursts on `200 ms` chains like Alcor, or should `60 s` be the default given the tiny `~216 B/s` per-link bandwidth footprint?
2. **Privacy, Multi-Node BP Topologies & Identity Mapping:**
   - Many BPs run a split architecture (public sentry/relay nodes fronting a private signing producer). Should `SignedTopologyReport` allow a BP to optionally attach a `relay_role` flag or sign from a designated sentry key authorized via `WTMSIG` / `FinalizerBlsKey`, while keeping **zero IP addresses / hostnames** on the wire?
   - Are there any concerns with keying edges strictly by `producer_name` (`Name`) for active/standby BPs and omitting non-producer edges by default?
3. **Capability Negotiation (`HandshakeMessage::agent` `+topo1` Token):**
   - Confirming with operators running diverse Spring versions (`v1.1`, `v1.2`, Telos `v1.4`, Alcor forks) and custom P2P firewalls/proxies: do any existing monitoring scripts or P2P filters match exact `agent` strings and break if `antelope-rust-node` appends `(+topo1)`? Would an explicit opt-in config flag (`enabled = false` initially) sufficiently protect existing scripts?
4. **Schedule Hysteresis & Churn Thresholds:**
   - Are the proposed Tier 2 defaults (**`>= 10%` ring improvement + `>= 150 ms` absolute saving**, sustained for **`6` consecutive epochs**, **`1 hour`** cooldown) well-calibrated for BP msig review, or would operators prefer a longer cooldown (e.g., `6–24 hours`) for mainnet governance ergonomics?
5. **Active-21 vs. Top-N Standby Participation:**
   - Should the default trust set include only the active `21` producers in `ProducerAuthoritySchedule`, or top `30–42` paid standby producers so that a newly promoted BP already has corroborated latency edges before entering the active rotation?
6. **Worst-Hop Penalty vs. Total Ring Minimization (`200 ms` vs. `500 ms` Chains):**
   - On `200 ms` Alcor, a single `240 ms` transoceanic handoff hop risks missing the next producer's first block, whereas on `500 ms` Vaulta/Telos there is wider slack. Should the quadratic worst-hop threshold (`block_interval_ms / 2`) be exposed directly in `specs/*.toml` so each chain tunes its own hop-vs-total-ring tradeoff?

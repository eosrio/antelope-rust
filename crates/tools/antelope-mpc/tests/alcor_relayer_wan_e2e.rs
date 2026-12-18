//! End-to-end integration tests for the Alcor MPC Relayer & WAN Fixes:
//! 1. O(1) Savanna observer finality jump across a 55,000-block gap (`#100 -> #55_100`, same
//!    finalizer policy generation) + enriched `/v1/chain/get_action_proof` skipping `leaf_index = 0`
//!    (`eosio::onblock`) to prove `leaf_index = 1` (`mpc.signer::sign`) + Alcor `beta.8` stringified
//!    `u64` table rows + Mode 2 (`allow_direct_sign = false`) threshold ECDSA signing + `respond`
//!    transaction push & verification.
//! 2. Negative O(1) jump security invariants (cross-generation refusal, tampered finalizer policy,
//!    forged BLS12-381 QC signature, incomplete 1-chain finality, non-rollback historical lookup).
//! 3. Configurable WAN I/O timeouts + incremental multi-pair `POST /v1/mpc/triples`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use antelope_crypto::{
    CanonicalCheckMode, MerkleTree, MeshIdentitySecret, PrivateKey, SavannaMerkle, base58_decode,
    bls_aggregate_signatures, bls_sign, recover_k1,
};
use antelope_finality::{
    BlsSecretKey, FinalizerAuthority, FinalizerPolicy, LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
    LIGHT_HEADER_PROTOCOL_VERSION_MINOR, NextHeaderBuildInput, QcClaim, SavannaActionProof,
    SavannaBlockHeaderState,
};
use antelope_mpc::net_node::{
    DEFAULT_CEREMONY_IO_TIMEOUT_SECS, DEFAULT_PEER_IO_TIMEOUT_SECS, MpcNetNode, NetNodeConfig,
    NetNodeStatus, PeerEntry,
};
use antelope_mpc::observer::{ObserverConfig, SavannaMpcObserver, SignActionPayload, TrustAnchor};
use antelope_mpc::relayer::{
    DEFAULT_LEADER_FAILOVER_DELAY_SECS, DEFAULT_MPC_HTTP_TIMEOUT_SECS, MpcRelayer, RelayerConfig,
    RespondActionPayload, TargetChainBroadcastConfig, format_wire_signature,
};
use antelope_mpc::service::{DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, SignedResponse};
use antelope_primitives::{
    Action, ActionReceipt, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, BlockSlot, Checksum256, DynamicBitset, Extension, FcDecode,
    FinalityExtension, FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight, Name,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, Qc, QcSig,
    QuorumCertificateExtension, SavannaValidState, SignedBlock, SignedBlockHeader, TimingSpec,
    Transaction, VarUint32, WireBlsSignature, WirePublicKey,
};
use serde_json::Value;

const ADMIN_TOKEN: &str = "alcor-relayer-wan-e2e-admin-token-0123456789abcdef";

// MpcNetNode::start binds by address. Serialize committee setup and peer
// restarts so the other test cannot reserve a port during that handoff.
static COMMITTEE_START: Mutex<()> = Mutex::new(());

struct ReservedPorts {
    p2p: TcpListener,
    http: TcpListener,
}

impl ReservedPorts {
    fn start(self, config: NetNodeConfig) -> MpcNetNode {
        drop(self);
        MpcNetNode::start(config).unwrap()
    }
}

// All peer addresses must be known up front. Keep all six sockets bound
// until their respective node starts, or the OS can assign a port twice.
fn reserve_committee(secrets: &[MeshIdentitySecret; 3]) -> ([ReservedPorts; 3], Vec<PeerEntry>) {
    let bind = || TcpListener::bind("127.0.0.1:0").expect("reserve committee port");
    let ports = std::array::from_fn(|_| ReservedPorts {
        p2p: bind(),
        http: bind(),
    });
    let peers = ports
        .iter()
        .enumerate()
        .map(|(i, pair)| PeerEntry {
            participant_id: (i + 1) as u16,
            addr: pair.p2p.local_addr().unwrap().to_string(),
            public_key: secrets[i].public_key().to_prefixed_hex(),
        })
        .collect();
    (ports, peers)
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    auth: Option<&str>,
) -> (u16, String) {
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(300))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if let Some(tok) = auth {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("Connection: close\r\n\r\n");
    }
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap_or_else(|err| {
        panic!(
            "HTTP {method} {path} to {addr} failed after {:?}: {err:?}",
            started.elapsed()
        )
    });
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, resp_body.to_owned())
}

fn slot_to_iso8601(slot: BlockSlot, timing: &TimingSpec) -> String {
    let unix_ms = timing.epoch_ms + i64::from(slot.as_u32()) * (timing.block_interval_ms as i64);
    let total_secs = unix_ms.div_euclid(1_000);
    let ms = unix_ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days (inverse of days_from_civil).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}")
}

fn format_exts_json(exts: &[Extension]) -> Value {
    Value::Array(
        exts.iter()
            .map(|e| serde_json::json!([e.kind, hex::encode(&e.data)]))
            .collect(),
    )
}

fn format_get_block_header_json(sb: &SignedBlock, timing: &TimingSpec) -> Value {
    let hdr = &sb.signed_header.header;
    let id = sb.block_id().unwrap();
    let sig = format_wire_signature(&sb.signed_header.producer_signature).unwrap();
    serde_json::json!({
        "id": id.to_string(),
        "block_num": sb.block_num(),
        "signed_block_header": {
            "timestamp": slot_to_iso8601(hdr.timestamp, timing),
            "producer": hdr.producer.to_string(),
            "confirmed": hdr.confirmed,
            "previous": hdr.previous.to_string(),
            "transaction_mroot": hdr.transaction_mroot.to_string(),
            "action_mroot": hdr.action_mroot.to_string(),
            "schedule_version": hdr.schedule_version,
            "new_producers": Value::Null,
            "header_extensions": format_exts_json(&hdr.header_extensions),
            "producer_signature": sig,
        },
        "block_extensions": format_exts_json(&sb.block_extensions),
    })
}

/// Deterministic Savanna chain segment builder supporting arbitrary starting heights (e.g. `#100`
/// and `#55_099`) under the exact same BLS12-381 `FinalizerPolicy` generation for O(1) jump tests.
struct SavannaSegment {
    chain_id: Checksum256,
    timing: TimingSpec,
    head_state: SavannaBlockHeaderState,
    valid_state: SavannaValidState,
    fin_sks: Vec<BlsSecretKey>,
    prod_sks: BTreeMap<Name, PrivateKey>,
    next_slot: u32,
    next_global_seq: u64,
    recv_seqs: BTreeMap<Name, u64>,
}

struct ProducedSegmentBlock {
    block_num: u32,
    block_id: Checksum256,
    bootstrap_json: String,
    header_json: Value,
    pre_validation_tree: IncrementalMerkleTree,
    finality_leaf: FinalityLeafNode,
    finality_mroot: Checksum256,
    actions: Vec<(Action, Vec<u8>, ActionReceipt, Checksum256)>,
}

impl SavannaSegment {
    fn at_height(
        chain_id: Checksum256,
        start_block_num: u32,
        policy_generation: u32,
        fin_seed_offset: u8,
    ) -> Self {
        let timing = TimingSpec::ANTELOPE_500MS;
        let sk_a = PrivateKey::from_k1_bytes([0x31u8; 32]).unwrap();
        let sk_b = PrivateKey::from_k1_bytes([0x32u8; 32]).unwrap();
        let prod_a = Name::from_str("proda").unwrap();
        let prod_b = Name::from_str("prodb").unwrap();

        let fin_sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| {
                BlsSecretKey::from_seed(&[i.wrapping_mul(29).wrapping_add(fin_seed_offset); 32])
                    .unwrap()
            })
            .collect();

        let fin_pol = FinalizerPolicy {
            generation: policy_generation,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("alcor-fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };

        let mk_prod = |name: Name, pk: WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                mk_prod(prod_a, sk_a.public_key()),
                mk_prod(prod_b, sk_b.public_key()),
            ],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&(start_block_num - 1).to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: start_block_num,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(
                FinalizerPolicy::default().create_diff(&fin_pol).unwrap(),
            ),
            new_proposer_policy_diff: None,
        };
        let gen_header = BlockHeader {
            timestamp: BlockSlot(start_block_num),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(gen_fin_ext)
                    .to_extension()
                    .unwrap(),
            ],
        };

        let head_state =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: start_block_num,
            timestamp: BlockSlot(start_block_num),
            parent_timestamp: BlockSlot(0),
            finality_digest: head_state.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut tree = IncrementalMerkleTree::default();
        tree.append(gen_leaf.digest().unwrap());
        let valid_state = SavannaValidState {
            validation_mroots: vec![tree.root()],
            validation_tree: tree,
        };

        let mut prod_sks = BTreeMap::new();
        prod_sks.insert(prod_a, sk_a);
        prod_sks.insert(prod_b, sk_b);

        Self {
            chain_id,
            timing,
            head_state,
            valid_state,
            fin_sks,
            prod_sks,
            next_slot: start_block_num + 1,
            next_global_seq: u64::from(start_block_num) * 10,
            recv_seqs: BTreeMap::new(),
        }
    }

    fn current_bootstrap_json(&self) -> String {
        serde_json::json!({
            "chain_id": self.chain_id.to_string(),
            "block_num": self.head_state.block_num(),
            "block_id": self.head_state.block_id().to_string(),
            "last_irreversible_block_num": self.head_state.last_final_block_num(),
            "timing_spec": self.timing,
            "bootstrap": self.head_state.to_bootstrap(),
        })
        .to_string()
    }

    fn produce_block(
        &mut self,
        actions: Vec<(Action, Vec<u8>)>,
        attach_strong_qc_on_parent: bool,
    ) -> ProducedSegmentBlock {
        let slot = BlockSlot(self.next_slot);
        self.next_slot += 1;

        let producer = self
            .head_state
            .producer_for_block_at(slot, &self.timing)
            .unwrap()
            .producer_name;
        let prod_sk = self.prod_sks.get(&producer).unwrap();

        let qc_opt = if attach_strong_qc_on_parent {
            Some(self.make_strong_qc(
                self.head_state.block_num(),
                &self.head_state.strong_digest(),
            ))
        } else {
            None
        };
        let qc_claim = qc_opt
            .as_ref()
            .map(|q| QcClaim::from(q.to_qc_claim()))
            .unwrap_or_else(|| self.head_state.latest_qc_claim());
        let f_mroot = self
            .head_state
            .finality_mroot_claim_for(&self.valid_state, qc_claim)
            .unwrap();

        let applied = self
            .head_state
            .build_next_header_state(
                NextHeaderBuildInput {
                    timestamp: slot,
                    producer,
                    transaction_mroot: Checksum256::ZERO,
                    qc_claim,
                    finality_mroot_claim: f_mroot,
                    new_protocol_feature_activations: Vec::new(),
                    new_proposer_policy: None,
                    new_finalizer_policy: None,
                },
                &self.timing,
            )
            .unwrap();

        let prod_sig = prod_sk.sign_digest(&applied.block_id).unwrap();
        let mut block_extensions = Vec::new();
        if let Some(qc) = qc_opt {
            block_extensions.push(
                BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                    .to_extension()
                    .unwrap(),
            );
        }
        let sb = SignedBlock {
            signed_header: SignedBlockHeader {
                header: applied.state.header().clone(),
                producer_signature: prod_sig,
            },
            transactions: Vec::new(),
            block_extensions,
        };

        let mut recorded = Vec::with_capacity(actions.len());
        let mut receipt_digests = Vec::with_capacity(actions.len());
        for (act, ret_val) in actions {
            let act_digest = act.digest(&ret_val).unwrap();
            let gseq = self.next_global_seq;
            self.next_global_seq += 1;
            let rseq = {
                let e = self.recv_seqs.entry(act.account).or_insert(0);
                *e += 1;
                *e
            };
            let mut auth_sequence = BTreeMap::new();
            for perm in &act.authorization {
                auth_sequence.insert(perm.actor, gseq);
            }
            let receipt = ActionReceipt {
                receiver: act.account,
                act_digest,
                global_sequence: gseq,
                recv_sequence: rseq,
                auth_sequence,
                code_sequence: VarUint32(1),
                abi_sequence: VarUint32(1),
            };
            let digest = receipt.digest_savanna(act.account, act.name).unwrap();
            receipt_digests.push(digest);
            recorded.push((act, ret_val, receipt, digest));
        }

        let action_mroot = if receipt_digests.is_empty() {
            Checksum256::ZERO
        } else {
            SavannaMerkle.root(&receipt_digests)
        };
        let pre_validation_tree = self.valid_state.validation_tree.clone();
        let finality_leaf = FinalityLeafNode::new(
            applied.block_num,
            slot,
            self.head_state.timestamp(),
            applied.strong_digest,
            action_mroot,
        );
        let next_valid = self
            .valid_state
            .advance(
                self.head_state.last_final_block_num(),
                applied.new_lib,
                &finality_leaf,
            )
            .unwrap();
        let finality_mroot = next_valid.validation_tree.root();

        self.head_state = applied.state;
        self.valid_state = next_valid;

        let header_json = format_get_block_header_json(&sb, &self.timing);
        let bootstrap_json = self.current_bootstrap_json();

        ProducedSegmentBlock {
            block_num: applied.block_num,
            block_id: applied.block_id,
            bootstrap_json,
            header_json,
            pre_validation_tree,
            finality_leaf,
            finality_mroot,
            actions: recorded,
        }
    }

    fn make_strong_qc(&self, block_num: u32, digest: &Checksum256) -> Qc {
        let mut bits = DynamicBitset::new(3);
        bits.set(0, true);
        bits.set(1, true);
        let s0 = bls_sign(self.fin_sks[0].as_bytes(), digest.as_bytes()).unwrap();
        let s1 = bls_sign(self.fin_sks[1].as_bytes(), digest.as_bytes()).unwrap();
        let agg = bls_aggregate_signatures(&[s0, s1]).unwrap();
        Qc {
            block_num,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature::from(agg),
            },
            pending_policy_sig: None,
        }
    }
}

fn read_http_req(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let sep = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..sep]).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[sep + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, path, body))
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn build_enriched_action_proof_json(
    chain_id: Checksum256,
    block: &ProducedSegmentBlock,
    leaf_index: usize,
) -> Value {
    let digests: Vec<Checksum256> = block.actions.iter().map(|(_, _, _, d)| *d).collect();
    let action_proof = SavannaMerkle::generate_inclusion_proof(&digests, leaf_index).unwrap();
    let (act, ret_val, rcpt, rd) = &block.actions[leaf_index];
    serde_json::json!({
        "block_num": block.block_num,
        "block_id": block.block_id.to_string(),
        "action_mroot": block.finality_leaf.action_mroot.to_string(),
        "finality_mroot": block.finality_mroot.to_string(),
        "finality_leaf": block.finality_leaf,
        "pre_validation_tree": block.pre_validation_tree,
        "receipt_digest": rd.to_string(),
        "leaf_index": leaf_index,
        "leaf_count": block.actions.len(),
        "action_proof": action_proof,
        "chain_id": chain_id.to_string(),
        "action": {
            "account": act.account.to_string(),
            "name": act.name.to_string(),
            "authorization": act.authorization,
            "data": hex::encode(&act.data),
        },
        "return_value": hex::encode(ret_val),
        "receipt": rcpt,
    })
}

struct MockAlcorNodeState {
    chain_id: Checksum256,
    head_block_num: u32,
    head_block_id: Checksum256,
    lib_block_num: u32,
    lib_block_id: Checksum256,
    bootstraps: BTreeMap<u32, String>,
    headers: BTreeMap<u32, Value>,
    target_block: ProducedSegmentBlock,
    table_rows_raw: Value,
    relayer_expected_pk: [u8; 33],
    fetched_header_blocks: Vec<u32>,
    fetched_bootstrap_blocks: Vec<u32>,
    action_proof_queries: Vec<Value>,
    pushed_responds: Vec<RespondActionPayload>,
}

fn spawn_mock_alcor_node(state: Arc<Mutex<MockAlcorNodeState>>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_f = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_f.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((_method, path, body)) = read_http_req(&mut s) else {
                        continue;
                    };
                    let mut st = state.lock().unwrap();
                    match path.as_str() {
                        "/v1/chain/get_info" => {
                            let info = serde_json::json!({
                                "chain_id": st.chain_id.to_string(),
                                "head_block_num": st.head_block_num,
                                "head_block_id": st.head_block_id.to_string(),
                                "head_block_time": "2026-12-10T20:00:00.000",
                                "last_irreversible_block_num": st.lib_block_num,
                                "last_irreversible_block_id": st.lib_block_id.to_string(),
                            });
                            write_http_json(&mut s, "200 OK", &info.to_string());
                        }
                        "/v1/chain/get_table_rows" => {
                            let body_json = serde_json::json!({
                                "rows": st.table_rows_raw,
                                "more": false,
                                "next_key": "",
                            });
                            write_http_json(&mut s, "200 OK", &body_json.to_string());
                        }
                        "/v1/chain/get_light_bootstrap" => {
                            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let bn = req["block_num_or_id"]
                                .as_u64()
                                .or_else(|| req["block_num"].as_u64())
                                .unwrap_or(0) as u32;
                            st.fetched_bootstrap_blocks.push(bn);
                            if let Some(bs) = st.bootstraps.get(&bn) {
                                write_http_json(&mut s, "200 OK", bs);
                            } else {
                                write_http_json(
                                    &mut s,
                                    "400 Bad Request",
                                    &format!(r#"{{"error":"no bootstrap for block {bn}"}}"#),
                                );
                            }
                        }
                        "/v1/chain/get_block_header" => {
                            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let bn = req["block_num_or_id"]
                                .as_u64()
                                .or_else(|| req["block_num"].as_u64())
                                .unwrap_or(0) as u32;
                            st.fetched_header_blocks.push(bn);
                            if let Some(hdr) = st.headers.get(&bn) {
                                write_http_json(&mut s, "200 OK", &hdr.to_string());
                            } else {
                                write_http_json(
                                    &mut s,
                                    "400 Bad Request",
                                    &format!(r#"{{"error":"no header for block {bn}"}}"#),
                                );
                            }
                        }
                        "/v1/chain/get_action_proof" => {
                            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            st.action_proof_queries.push(req.clone());
                            let bn = req["block_num_or_id"]
                                .as_u64()
                                .or_else(|| req["block_num"].as_u64())
                                .unwrap_or(0) as u32;
                            if bn != st.target_block.block_num {
                                write_http_json(
                                    &mut s,
                                    "400 Bad Request",
                                    r#"{"error":"unknown proof block"}"#,
                                );
                                continue;
                            }
                            let selected_idx = if let Some(idx) = req["action_index"].as_u64() {
                                Some(idx as usize)
                            } else {
                                let acct = req["account"].as_str();
                                let aname = req["action_name"].as_str();
                                let recv = req["receiver"].as_str();
                                let needle = req["data_contains_hex"]
                                    .as_str()
                                    .map(|h| h.trim_start_matches("0x").to_ascii_lowercase());
                                st.target_block
                                    .actions
                                    .iter()
                                    .position(|(act, _, rcpt, _)| {
                                        let acct_ok =
                                            acct.is_none_or(|a| act.account.to_string() == a);
                                        let name_ok =
                                            aname.is_none_or(|n| act.name.to_string() == n);
                                        let recv_ok =
                                            recv.is_none_or(|r| rcpt.receiver.to_string() == r);
                                        let data_ok = needle
                                            .as_deref()
                                            .is_none_or(|h| hex::encode(&act.data).contains(h));
                                        acct_ok && name_ok && recv_ok && data_ok
                                    })
                            };
                            match selected_idx {
                                Some(idx) => {
                                    let out = build_enriched_action_proof_json(
                                        st.chain_id,
                                        &st.target_block,
                                        idx,
                                    );
                                    write_http_json(&mut s, "200 OK", &out.to_string());
                                }
                                None => {
                                    write_http_json(
                                        &mut s,
                                        "400 Bad Request",
                                        r#"{"error":"no matching action in block"}"#,
                                    );
                                }
                            }
                        }
                        "/v1/chain/push_transaction" => {
                            let req: Value = serde_json::from_slice(&body).unwrap();
                            let sig_str = req["signatures"][0].as_str().unwrap();
                            let raw_sig =
                                base58_decode(sig_str.strip_prefix("SIG_K1_").unwrap()).unwrap();
                            let sig65: [u8; 65] = raw_sig[..65].try_into().unwrap();
                            let raw_trx = hex::decode(req["packed_trx"].as_str().unwrap()).unwrap();
                            let tx = Transaction::from_fc_bytes(&raw_trx).unwrap();
                            let digest = tx.sig_digest(&st.chain_id, &[]).unwrap();
                            let recovered =
                                recover_k1(&digest, &sig65, CanonicalCheckMode::EnforceCanonical)
                                    .unwrap();
                            assert_eq!(recovered, st.relayer_expected_pk);
                            assert_eq!(tx.actions.len(), 1);
                            assert_eq!(
                                tx.actions[0].account,
                                Name::from_str("mpc.signer").unwrap()
                            );
                            assert_eq!(tx.actions[0].name, Name::from_str("respond").unwrap());
                            let resp_payload =
                                RespondActionPayload::from_fc_bytes(&tx.actions[0].data).unwrap();
                            st.pushed_responds.push(resp_payload);
                            let tx_id = tx.id().unwrap().to_string();
                            write_http_json(
                                &mut s,
                                "202 Accepted",
                                &serde_json::json!({ "transaction_id": tx_id }).to_string(),
                            );
                        }
                        _ => write_http_json(&mut s, "404 Not Found", r#"{"error":"not found"}"#),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop)
}

#[test]
fn o1_observer_jump_55k_blocks_enriched_leaf_index_1_mode2_relayer_and_multipair_triples_e2e() {
    let dir =
        std::env::temp_dir().join(format!("antelope-mpc-alcor-wan-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0xac; 32]);

    // 1. Anchor segment at block #100 (finalizer policy generation 1).
    let anchor_seg = SavannaSegment::at_height(chain_id, 100, 1, 0);
    let anchor_boot_json = anchor_seg.current_bootstrap_json();
    let anchor = TrustAnchor::from_bootstrap_json(&anchor_boot_json).unwrap();
    assert_eq!(anchor.block_num, 100);
    let anchor_boot_path = dir.join("bootstrap-100.json");
    fs::write(&anchor_boot_path, &anchor_boot_json).unwrap();

    // 2. Jumped segment 55,000 blocks later at #55_100 (exact same gen 1 FinalizerPolicy!).
    let mut jumped_seg = SavannaSegment::at_height(chain_id, 55_099, 1, 0);
    let payload_hash = Checksum256([0x77; 32]);
    let sign_payload = SignActionPayload {
        caller: Name::from_str("alcoruser").unwrap(),
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "ethereum/0".into(),
        payload_hash,
        callback_contract: Name::from_raw(0), // Mode 2 (off-chain fetch)
        callback_action: Name::from_raw(0),
    };
    let onblock_action = Action {
        account: Name::from_str("eosio").unwrap(),
        name: Name::from_str("onblock").unwrap(),
        authorization: vec![PermissionLevel {
            actor: Name::from_str("eosio").unwrap(),
            permission: Name::from_str("active").unwrap(),
        }],
        data: vec![0x00, 0x01, 0x02],
    };
    let sign_action = Action {
        account: Name::from_str("mpc.signer").unwrap(),
        name: Name::from_str("sign").unwrap(),
        authorization: vec![PermissionLevel {
            actor: sign_payload.caller,
            permission: Name::from_str("active").unwrap(),
        }],
        data: sign_payload.to_fc_bytes().unwrap(),
    };
    // leaf_index = 0 is eosio::onblock, leaf_index = 1 is mpc.signer::sign!
    let b55100 = jumped_seg.produce_block(
        vec![(onblock_action, Vec::new()), (sign_action, Vec::new())],
        false,
    );
    assert_eq!(b55100.block_num, 55_100);
    let b55101 = jumped_seg.produce_block(Vec::new(), true);
    assert_eq!(b55101.block_num, 55_101);
    let b55102 = jumped_seg.produce_block(Vec::new(), true);
    assert_eq!(b55102.block_num, 55_102);
    assert_eq!(jumped_seg.head_state.last_final_block_num(), 55_100);

    // 3. Spin up mock Alcor antelope-node serving beta.8 stringified table rows + enriched proof.
    let relayer_sk = PrivateKey::from_k1_bytes([0x66; 32]).unwrap();
    let WirePublicKey::K1(relayer_pk33) = relayer_sk.public_key() else {
        panic!("expected K1 key");
    };
    let mut bootstraps = BTreeMap::new();
    bootstraps.insert(55_100, b55100.bootstrap_json.clone());
    let mut headers = BTreeMap::new();
    headers.insert(55_101, b55101.header_json.clone());
    headers.insert(55_102, b55102.header_json.clone());

    let mock_state = Arc::new(Mutex::new(MockAlcorNodeState {
        chain_id,
        head_block_num: b55102.block_num,
        head_block_id: b55102.block_id,
        lib_block_num: b55100.block_num,
        lib_block_id: b55100.block_id,
        bootstraps,
        headers,
        target_block: b55100,
        // Live Alcor beta.8 JSON format: stringified u64/u32/u8, uppercase hex, extra `created_time`, NO action_index!
        table_rows_raw: serde_json::json!([
            {
                "request_id": "2",
                "caller": "alcoruser",
                "domain_id": "0",
                "path": "ethereum/0",
                "payload_hash": payload_hash.to_string().to_ascii_uppercase(),
                "callback_contract": "",
                "callback_action": "",
                "status": "0",
                "created_block": "55100",
                "created_time": "1765400000"
            }
        ]),
        relayer_expected_pk: relayer_pk33,
        fetched_header_blocks: Vec::new(),
        fetched_bootstrap_blocks: Vec::new(),
        action_proof_queries: Vec::new(),
        pushed_responds: Vec::new(),
    }));
    let startup = COMMITTEE_START.lock().unwrap();
    let (rpc_url, stop_rpc) = spawn_mock_alcor_node(Arc::clone(&mock_state));

    // 4. Start a live 3-node encrypted AMPC02 committee anchored at block #100 with
    //    `allow_direct_sign = false` (production Mode 2 proof-gated configuration!).
    let secrets = std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let (ports, peers) = reserve_committee(&secrets);

    let mut nodes = Vec::new();
    for (idx, pair) in ports.into_iter().enumerate() {
        let id = (idx + 1) as u16;
        let cfg = NetNodeConfig {
            participant_id: id,
            threshold: 2,
            cluster_id: "alcor-o1-jump-e2e".into(),
            chain_id: chain_id.to_string(),
            mpc_contract: "mpc.signer".into(),
            block_interval_ms: 500,
            require_sign_receipt: false,
            allow_direct_sign: false, // STRICT proof-gated Mode 2!
            p2p_listen: peers[idx].addr.clone(),
            http_listen: pair.http.local_addr().unwrap().to_string(),
            identity_secret: secrets[idx].to_prefixed_hex(),
            vault_path: dir
                .join(format!("node{id}.vault.json"))
                .to_string_lossy()
                .into_owned(),
            vault_passphrase: format!("alcor-vault-pass-{id}!"),
            antelope_rpc_url: Some(rpc_url.clone()),
            bootstrap_json_path: Some(anchor_boot_path.to_string_lossy().into_owned()),
            observer_state_path: Some(
                dir.join(format!("node{id}.observer.json"))
                    .to_string_lossy()
                    .into_owned(),
            ),
            admin_token: ADMIN_TOKEN.into(),
            insecure_unauthenticated_admin: false,
            public_observe_and_sign: false,
            trust_anchor: Some(anchor.clone()),
            peer_io_timeout_secs: DEFAULT_PEER_IO_TIMEOUT_SECS,
            ceremony_io_timeout_secs: DEFAULT_CEREMONY_IO_TIMEOUT_SECS,
            peers: peers.clone(),
        };
        nodes.push(pair.start(cfg));
    }
    drop(startup);
    let http_addrs: Vec<_> = nodes
        .iter()
        .map(|node| node.http_addr().to_string())
        .collect();

    // Confirm all 3 nodes initialized at anchor block #100.
    for addr in &http_addrs {
        let (code, body) = http_call(addr, "GET", "/v1/mpc/status", None, None);
        assert_eq!(code, 200);
        let st: NetNodeStatus = serde_json::from_str(&body).unwrap();
        assert_eq!(st.observer.as_ref().unwrap().head_block_num, 100);
    }

    // Run distributed DKG across all 3 nodes.
    let (code, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/dkg",
        Some("{}"),
        Some(ADMIN_TOKEN),
    );
    assert_eq!(code, 200, "DKG failed: {body}");

    // Verify multi-pair incremental Beaver triple generation (`pairs: 3` -> 3 pairs = 6 triples).
    let (code, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs": 3}"#),
        Some(ADMIN_TOKEN),
    );
    assert_eq!(code, 200, "multi-pair triples failed: {body}");
    let tri_val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tri_val["pairs_requested"], 3);
    assert_eq!(tri_val["pairs_completed"], 3);
    assert_eq!(tri_val["triples_generated"], 6);
    assert_eq!(tri_val["triple_ids"].as_array().unwrap().len(), 6);

    // Direct /v1/mpc/sign MUST be refused because `allow_direct_sign = false`!
    let (c_direct, _) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/sign",
        Some(
            &serde_json::json!({
                "domain_id": 0,
                "caller": "alcoruser",
                "path": "ethereum/0",
                "payload_hex": payload_hash.to_string(),
            })
            .to_string(),
        ),
        Some(ADMIN_TOKEN),
    );
    assert_eq!(
        c_direct, 400,
        "direct sign must be refused when allow_direct_sign=false"
    );

    // 5. Run MpcRelayer with `use_action_proofs = true`!
    let relayer_cfg = RelayerConfig {
        antelope_rpc_url: rpc_url.clone(),
        mpc_node_url: format!("http://{}", http_addrs[0]),
        mpc_contract: "mpc.signer".into(),
        chain_id: Some(chain_id.to_string()),
        responder: "relayer.mpc".into(),
        responder_permission: "active".into(),
        relayer_key_file: None,
        relayer_key_env: "ANTELOPE_MPC_RELAYER_KEY".into(),
        mpc_admin_token_file: None,
        mpc_admin_token_env: "ANTELOPE_MPC_ADMIN_TOKEN".into(),
        state_path: Some(
            dir.join("relayer.state.json")
                .to_string_lossy()
                .into_owned(),
        ),
        poll_interval_ms: 100,
        table_batch_limit: 50,
        require_irreversible: true,
        use_action_proofs: true,
        eosio_canonical: false,
        tx_expiration_secs: 60,
        max_retries: 2,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        mpc_http_timeout_secs: DEFAULT_MPC_HTTP_TIMEOUT_SECS,
        leader_failover_delay_secs: DEFAULT_LEADER_FAILOVER_DELAY_SECS,
        metrics_listen: None,
        offchain_only_domains: Vec::new(),
        target_chain: TargetChainBroadcastConfig::default(),
    };
    let mut relayer = MpcRelayer::new(relayer_cfg, relayer_sk, ADMIN_TOKEN.into()).unwrap();
    let report = relayer.poll_once().unwrap();
    assert!(
        report.errors.is_empty(),
        "relayer poll errors: {:?}",
        report.errors
    );
    assert_eq!(report.relayed_request_ids, vec![2]);

    // 6. Verify O(1) observer jump on all 3 nodes + exact RPC call counts + respond payload!
    for addr in &http_addrs {
        let (code, body) = http_call(addr, "GET", "/v1/mpc/status", None, None);
        assert_eq!(code, 200);
        let st: NetNodeStatus = serde_json::from_str(&body).unwrap();
        let obs = st.observer.unwrap();
        assert_eq!(obs.head_block_num, 55_102);
        assert_eq!(obs.last_irreversible_block_num, 55_100);
    }

    let mst = mock_state.lock().unwrap();
    // O(1) jump proof: ONLY block 55_100 bootstrap and blocks 55_101 & 55_102 headers were fetched!
    assert_eq!(mst.fetched_bootstrap_blocks, vec![55_100, 55_100, 55_100]);
    assert!(
        mst.fetched_header_blocks
            .iter()
            .all(|&bn| bn == 55_101 || bn == 55_102),
        "expected O(1) jump fetching only 55_101 & 55_102, got {:?}",
        mst.fetched_header_blocks
    );
    assert_eq!(mst.fetched_header_blocks.len(), 6); // 2 headers * 3 nodes

    // Enriched action proof query filtered by account/action_name/receiver/data_contains_hex (skipping onblock).
    assert_eq!(mst.action_proof_queries.len(), 1);
    assert_eq!(mst.action_proof_queries[0]["block_num_or_id"], 55_100);
    assert!(mst.action_proof_queries[0].get("block_num").is_none());
    assert_eq!(mst.action_proof_queries[0]["account"], "mpc.signer");
    assert_eq!(mst.action_proof_queries[0]["action_name"], "sign");
    assert_eq!(mst.action_proof_queries[0]["receiver"], "mpc.signer");
    assert_eq!(
        mst.action_proof_queries[0]["data_contains_hex"],
        payload_hash.to_string()
    );

    // Submitted `mpc.signer::respond` transaction carries verified threshold ECDSA signature!
    assert_eq!(mst.pushed_responds.len(), 1);
    let pushed = &mst.pushed_responds[0];
    assert_eq!(pushed.request_id, 2);
    assert_eq!(pushed.responder, Name::from_str("relayer.mpc").unwrap());
    assert_eq!(pushed.derived_pubkey.len(), 33);
    assert_eq!(pushed.signature.len(), 65);
    let sig65: [u8; 65] = pushed.signature.as_slice().try_into().unwrap();
    let expected_k1: [u8; 33] = pushed.derived_pubkey.as_slice().try_into().unwrap();
    let rec_pk = recover_k1(
        &payload_hash,
        &sig65,
        CanonicalCheckMode::AllowNonCanonicalK1,
    )
    .unwrap();
    assert_eq!(rec_pk, expected_k1);

    drop(mst);
    stop_rpc.store(true, Ordering::Relaxed);
    drop(nodes);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn observer_o1_jump_rejects_cross_gen_tampered_policy_forged_qc_and_incomplete_finality() {
    let chain_id = Checksum256([0xbd; 32]);
    let anchor_seg = SavannaSegment::at_height(chain_id, 100, 1, 0);
    let anchor_boot = anchor_seg.current_bootstrap_json();

    // Valid same-gen jumped segment at #55_100 (gen 1, same BLS finalizer keys).
    let mut jumped_ok = SavannaSegment::at_height(chain_id, 55_099, 1, 0);
    let b55100 = jumped_ok.produce_block(Vec::new(), false);
    let b55101 = jumped_ok.produce_block(Vec::new(), true);
    let b55102 = jumped_ok.produce_block(Vec::new(), true);

    // 1. Cross-generation segment (gen 2) MUST be rejected fail-closed!
    let mut jumped_gen2 = SavannaSegment::at_height(chain_id, 55_099, 2, 0);
    let g2_55100 = jumped_gen2.produce_block(Vec::new(), false);
    let g2_55101 = jumped_gen2.produce_block(Vec::new(), true);
    let g2_55102 = jumped_gen2.produce_block(Vec::new(), true);

    let mut obs = SavannaMpcObserver::from_bootstrap_json(
        ObserverConfig::default_for_chain(chain_id),
        &anchor_boot,
    )
    .unwrap();
    let err_gen = obs
        .apply_same_gen_jump_proof(
            55_100,
            &g2_55100.bootstrap_json,
            &[
                g2_55101.header_json.to_string(),
                g2_55102.header_json.to_string(),
            ],
        )
        .unwrap_err();
    assert!(
        err_gen.to_string().contains("finalizer policy mismatch"),
        "{err_gen}"
    );
    assert_eq!(obs.status().head_block_num, 100);

    // 2. Same generation number (1) but DIFFERENT finalizer keys MUST be rejected fail-closed!
    let mut jumped_rogue_keys = SavannaSegment::at_height(chain_id, 55_099, 1, 99);
    let rk_55100 = jumped_rogue_keys.produce_block(Vec::new(), false);
    let rk_55101 = jumped_rogue_keys.produce_block(Vec::new(), true);
    let rk_55102 = jumped_rogue_keys.produce_block(Vec::new(), true);
    let err_keys = obs
        .apply_same_gen_jump_proof(
            55_100,
            &rk_55100.bootstrap_json,
            &[
                rk_55101.header_json.to_string(),
                rk_55102.header_json.to_string(),
            ],
        )
        .unwrap_err();
    assert!(
        err_keys.to_string().contains("finalizer policy mismatch"),
        "{err_keys}"
    );
    assert_eq!(obs.status().head_block_num, 100);

    // 3. Incomplete 1-chain finality (only #55_101, missing #55_102) MUST be rejected!
    let err_1chain = obs
        .apply_same_gen_jump_proof(
            55_100,
            &b55100.bootstrap_json,
            &[b55101.header_json.to_string()],
        )
        .unwrap_err();
    assert!(
        err_1chain.to_string().contains("2-chain Savanna finality"),
        "{err_1chain}"
    );
    assert_eq!(obs.status().head_block_num, 100);

    // 4. Forged BLS12-381 QC signature in #55_101 MUST be rejected!
    let mut forged_hdr = b55101.header_json.clone();
    let bad_ext_hex = forged_hdr["block_extensions"][0][1]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bad_bytes = hex::decode(&bad_ext_hex).unwrap();
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0xff;
    forged_hdr["block_extensions"][0][1] = Value::String(hex::encode(bad_bytes));
    let err_qc = obs
        .apply_same_gen_jump_proof(
            55_100,
            &b55100.bootstrap_json,
            &[forged_hdr.to_string(), b55102.header_json.to_string()],
        )
        .unwrap_err();
    assert!(
        err_qc.to_string().contains("follow-up header failed"),
        "{err_qc}"
    );
    assert_eq!(obs.status().head_block_num, 100);

    // 5. Honest 2-chain same-gen jump succeeds and advances head to #55_102 / LIB #55_100!
    obs.apply_same_gen_jump_proof(
        55_100,
        &b55100.bootstrap_json,
        &[
            b55101.header_json.to_string(),
            b55102.header_json.to_string(),
        ],
    )
    .unwrap();
    assert_eq!(obs.status().head_block_num, 55_102);
    assert_eq!(obs.status().last_irreversible_block_num, 55_100);

    // 6. Historical same-gen jump to an earlier block (#40_000) verifies proof WITHOUT rolling
    //    `head_block_num` backwards!
    let mut hist_seg = SavannaSegment::at_height(chain_id, 39_999, 1, 0);
    let sign_payload = SignActionPayload {
        caller: Name::from_str("alice").unwrap(),
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "evm/hist".into(),
        payload_hash: Checksum256([0x42; 32]),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let sign_act = Action {
        account: Name::from_str("mpc.signer").unwrap(),
        name: Name::from_str("sign").unwrap(),
        authorization: vec![PermissionLevel {
            actor: sign_payload.caller,
            permission: Name::from_str("active").unwrap(),
        }],
        data: sign_payload.to_fc_bytes().unwrap(),
    };
    let b40000 = hist_seg.produce_block(vec![(sign_act, Vec::new())], false);
    let b40001 = hist_seg.produce_block(Vec::new(), true);
    let b40002 = hist_seg.produce_block(Vec::new(), true);
    obs.apply_same_gen_jump_proof(
        40_000,
        &b40000.bootstrap_json,
        &[
            b40001.header_json.to_string(),
            b40002.header_json.to_string(),
        ],
    )
    .unwrap();
    assert_eq!(obs.status().head_block_num, 55_102);
    let digests: Vec<Checksum256> = b40000.actions.iter().map(|(_, _, _, d)| *d).collect();
    let action_proof = SavannaMerkle::generate_inclusion_proof(&digests, 0).unwrap();
    let (act, ret_val, rcpt, rd) = &b40000.actions[0];
    let hist_env = antelope_mpc::observer::SignRequestProofEnvelope {
        chain_id,
        action: act.clone(),
        return_value: ret_val.clone(),
        receipt: rcpt.clone(),
        proof: SavannaActionProof {
            finality_leaf: b40000.finality_leaf,
            pre_validation_tree: b40000.pre_validation_tree,
            receipt_digest: *rd,
            action_proof,
        },
    };
    let verified = obs.observe_sign_request(&hist_env).unwrap();
    assert_eq!(verified.block_num, 40_000);
    assert_eq!(verified.payload, sign_payload);
}

#[test]
fn failed_observe_and_sign_retries_cleanly_and_caches_idempotently_across_nodes() {
    let dir = std::env::temp_dir().join(format!(
        "antelope-mpc-polish-retry-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x6c; 32]);
    let mut devnet = antelope_mpc::devnet::SavannaDevnet::new(chain_id).unwrap();
    let dev_boot = dir.join("dev_bootstrap.json");
    fs::write(&dev_boot, &devnet.genesis_bootstrap_json).unwrap();
    let anchor = TrustAnchor::from_bootstrap_json(&devnet.genesis_bootstrap_json).unwrap();

    let payload = SignActionPayload {
        caller: Name::from_str("alcoruser").unwrap(),
        domain_id: DOMAIN_FROST_ED25519,
        path: "sol/retry-0".into(),
        payload_hash: Checksum256([0x99; 32]),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };

    // Start a 2-of-3 committee on loopback.
    let secrets = std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let startup = COMMITTEE_START.lock().unwrap();
    let (ports, peers) = reserve_committee(&secrets);
    let http_addrs = ports
        .each_ref()
        .map(|pair| pair.http.local_addr().unwrap().to_string());

    let make_dev_cfg = |i: usize| NetNodeConfig {
        participant_id: (i + 1) as u16,
        threshold: 2,
        cluster_id: "alcor-polish-retry-v1".into(),
        chain_id: chain_id.to_string(),
        mpc_contract: "mpc.signer".into(),
        block_interval_ms: 500,
        require_sign_receipt: false,
        allow_direct_sign: false,
        p2p_listen: peers[i].addr.clone(),
        http_listen: http_addrs[i].clone(),
        identity_secret: secrets[i].to_prefixed_hex(),
        vault_path: dir
            .join(format!("devnode{}.vault.json", i + 1))
            .to_string_lossy()
            .into_owned(),
        vault_passphrase: format!("polish-retry-pass-{}", i + 1),
        antelope_rpc_url: None,
        bootstrap_json_path: Some(dev_boot.to_string_lossy().into_owned()),
        observer_state_path: Some(
            dir.join(format!("devnode{}.observer.json", i + 1))
                .to_string_lossy()
                .into_owned(),
        ),
        admin_token: ADMIN_TOKEN.into(),
        insecure_unauthenticated_admin: false,
        public_observe_and_sign: true,
        trust_anchor: Some(anchor.clone()),
        peer_io_timeout_secs: DEFAULT_PEER_IO_TIMEOUT_SECS,
        ceremony_io_timeout_secs: DEFAULT_CEREMONY_IO_TIMEOUT_SECS,
        peers: peers.clone(),
    };

    let [first, second, third] = ports;
    let mut node1 = first.start(make_dev_cfg(0));
    let mut node2 = second.start(make_dev_cfg(1));
    let mut node3 = third.start(make_dev_cfg(2));
    drop(startup);
    let http1 = node1.http_addr().to_string();

    let (cd, bd) = http_call(&http1, "POST", "/v1/mpc/dkg", Some("{}"), Some(ADMIN_TOKEN));
    assert_eq!(cd, 200, "dkg failed: {bd}");

    let db101 = devnet
        .produce_block(
            vec![(
                antelope_mpc::devnet::SavannaDevnet::build_sign_action(&payload).unwrap(),
                Vec::new(),
            )],
            false,
        )
        .unwrap();
    let db102 = devnet.produce_block(Vec::new(), true).unwrap();
    let db103 = devnet.produce_block(Vec::new(), true).unwrap();
    for b in [&db101, &db102, &db103] {
        let (cs, bs) = http_call(
            &http1,
            "POST",
            "/v1/mpc/sync_block",
            Some(
                &serde_json::json!({ "raw_signed_block_hex": hex::encode(&b.raw_signed_block) })
                    .to_string(),
            ),
            Some(ADMIN_TOKEN),
        );
        assert_eq!(cs, 200, "sync_block failed: {bs}");
    }
    let dev_env = devnet.build_sign_proof_envelope(101, 0).unwrap();
    let env_json = serde_json::to_string(&dev_env).unwrap();

    // 1. Bring BOTH peer 2 and peer 3 offline so quorum cannot be reached -> signing fails!
    let restart = COMMITTEE_START.lock().unwrap();
    node2.shutdown();
    node3.shutdown();
    let (c_fail, b_fail) = http_call(
        &http1,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&env_json),
        None,
    );
    assert_eq!(c_fail, 400, "signing with 1/3 peers must fail: {b_fail}");

    // 2. Restart peer 2 cleanly, sync blocks #101..#103 to peer 2, and retry the EXACT same
    //    `observe_and_sign` on node 1 -> MUST SUCCEED because the failed attempt released
    //    `in_flight` and did NOT burn `seen_requests`!
    let _ = fs::remove_file(dir.join("devnode2.observer.json"));
    let mut node2 = MpcNetNode::start(make_dev_cfg(1)).unwrap();
    drop(restart);
    let http2 = node2.http_addr().to_string();
    for b in [&db101, &db102, &db103] {
        let (cs, bs) = http_call(
            &http2,
            "POST",
            "/v1/mpc/sync_block",
            Some(
                &serde_json::json!({ "raw_signed_block_hex": hex::encode(&b.raw_signed_block) })
                    .to_string(),
            ),
            Some(ADMIN_TOKEN),
        );
        assert_eq!(cs, 200, "sync_block on restarted peer 2 failed: {bs}");
    }
    let (c_ok, b_ok) = http_call(
        &http1,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&env_json),
        None,
    );
    assert_eq!(c_ok, 200, "retry after peer recovery must succeed: {b_ok}");
    let signed: SignedResponse = serde_json::from_str(&b_ok).unwrap();

    // 3. Duplicate `POST /v1/mpc/observe_and_sign` after success MUST return `200 OK` with that
    //    exact cached `SignedResponse` idempotently (even after peer 2 goes offline again)!
    node2.shutdown();
    let (c_dup, b_dup) = http_call(
        &http1,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&env_json),
        None,
    );
    assert_eq!(
        c_dup, 200,
        "duplicate observe_and_sign must return cached 200 OK: {b_dup}"
    );
    let dup: SignedResponse = serde_json::from_str(&b_dup).unwrap();
    assert_eq!(dup, signed);

    node1.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

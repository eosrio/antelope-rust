//! Companion CLI for `antelope-mpc`: `keygen`, `dkg`, `reshare-demo`, `reshare-arm`,
//! `reshare-exec`, `derive`, `relayer`, `sign-demo`, `serve`, `peer-keygen`, `node`, and
//! `trust-anchor`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::MeshIdentitySecret;
use antelope_mpc::ckd_bls::CkdEphemeralKeypair;
use antelope_mpc::cross_chain::{
    ed25519_to_solana_address, eth_address_eip55, secp256k1_to_eth_address,
};
use antelope_mpc::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::dkg::{dealer_keygen, proactive_refresh, reshare_shares, run_pedersen_dkg};
use antelope_mpc::frost_bip340::{TaprootTweakMode, derive_taproot_key};
use antelope_mpc::kdf::{
    derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_taproot_tweak, derive_tweak,
};
use antelope_mpc::net_node::{ADMIN_TOKEN_ENV, MpcNetNode, NetNodeConfig, ResharePlan};
use antelope_mpc::observer::{ObserverConfig, SavannaMpcObserver, SignActionPayload, TrustAnchor};
use antelope_mpc::relayer::{MpcRelayer, RelayerConfig};
use antelope_mpc::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, DOMAIN_TAPROOT_BIP340,
    MpcCoordinator, MpcHttpServer,
};
use antelope_primitives::{Checksum256, Name};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use sha3::{Digest, Sha3_256};

#[derive(Debug, Parser)]
#[command(
    name = "antelope-mpc",
    version,
    about = "Antelope Savanna companion threshold MPC / Chain Signatures node & CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCurve {
    Secp256k1,
    Ed25519,
    Bls12381,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Trusted-dealer Shamir/Feldman `t-of-n` key generation for a single curve.
    Keygen {
        /// Target elliptic curve.
        #[arg(long, value_enum, default_value_t = CliCurve::Secp256k1)]
        curve: CliCurve,
        /// Reconstruction threshold `t`.
        #[arg(long, default_value_t = 2)]
        threshold: u16,
        /// Committee size `n`.
        #[arg(long, default_value_t = 3)]
        total: u16,
    },
    /// Dealerless 2-round Pedersen DKG (plus optional proactive refresh) across all 3 domains.
    Dkg {
        /// Reconstruction threshold `t`.
        #[arg(long, default_value_t = 2)]
        threshold: u16,
        /// Committee size `n`.
        #[arg(long, default_value_t = 3)]
        total: u16,
        /// Also execute a proactive refresh ceremony verifying group public key preservation.
        #[arg(long, default_value_t = false)]
        refresh: bool,
    },
    /// End-to-end 3-domain threshold signing + SavannaActionProof light-client demo.
    SignDemo {
        /// Reconstruction threshold `t`.
        #[arg(long, default_value_t = 2)]
        threshold: u16,
        /// Committee size `n`.
        #[arg(long, default_value_t = 3)]
        total: u16,
        /// Requesting Antelope account name.
        #[arg(long, default_value = "alice")]
        caller: String,
        /// Derivation path.
        #[arg(long, default_value = "ethereum/0")]
        path: String,
    },
    /// Run the companion HTTP+JSON MPC status, public-key derivation, and signature fetch service.
    Serve {
        /// Bind address (`host:port`).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Reconstruction threshold `t`.
        #[arg(long, default_value_t = 2)]
        threshold: u16,
        /// Committee size `n`.
        #[arg(long, default_value_t = 3)]
        total: u16,
        /// Pinned 64-hex Antelope chain ID (defaults to devnet chain ID).
        #[arg(long)]
        chain_id: Option<String>,
        /// Optional `antelope-node` HTTP RPC URL to bootstrap the embedded Savanna light client.
        #[arg(long, requires = "trust_anchor")]
        rpc_url: Option<String>,
        /// TOML file with the pinned `[trust_anchor]` table (as printed by `trust-anchor`);
        /// required with `--rpc-url`.
        #[arg(long)]
        trust_anchor: Option<String>,
        /// Initial offline Beaver triple pairs to precompute at startup.
        #[arg(long, default_value_t = 2)]
        triple_pairs: usize,
    },
    /// Generate a pinned Ed25519 peer identity keypair (`ed25519:...` / `ed25519-priv:...`).
    PeerKeygen,
    /// Run a real networked multi-process MPC committee node from a TOML config file.
    Node {
        /// Path to the node's TOML configuration file.
        #[arg(long)]
        config: String,
    },
    /// Print the pinned `[trust_anchor]` TOML table for an independently verified
    /// `get_light_bootstrap` JSON file.
    TrustAnchor {
        /// Path to the verified bootstrap JSON (`/v1/chain/get_light_bootstrap` response).
        #[arg(long)]
        bootstrap_json: String,
    },
    /// Offline demonstration of dynamic committee resharing `(t_old, n_old) -> (t_new, n_new)`
    /// across all 3 active curves, proving bit-for-bit root key and derived address preservation.
    ReshareDemo {
        /// Initial reconstruction threshold `t_old`.
        #[arg(long, default_value_t = 2)]
        old_threshold: u16,
        /// Initial committee size `n_old`.
        #[arg(long, default_value_t = 3)]
        old_total: u16,
        /// Target reconstruction threshold `t_new`.
        #[arg(long, default_value_t = 3)]
        new_threshold: u16,
        /// Target committee size `n_new`.
        #[arg(long, default_value_t = 5)]
        new_total: u16,
    },
    /// Arm a live `antelope-mpc node` for a planned dynamic committee reshare
    /// (`POST /v1/mpc/reshare/arm`).
    ReshareArm {
        /// Target node HTTP admin URL (e.g. `http://127.0.0.1:8787`).
        #[arg(long)]
        node_url: String,
        /// Path to the shared TOML or JSON reshare plan file.
        #[arg(long)]
        plan: String,
        /// Admin bearer token (falls back to `ANTELOPE_MPC_ADMIN_TOKEN` env var).
        #[arg(long)]
        admin_token: Option<String>,
        /// Explicit operator confirmation flag (required; sets `confirm = true` on the request).
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Trigger a live dynamic committee reshare on the coordinating `antelope-mpc node`
    /// (`POST /v1/mpc/reshare`) after every participating operator has armed their node.
    ReshareExec {
        /// Coordinating node HTTP admin URL (e.g. `http://127.0.0.1:8787`).
        #[arg(long)]
        node_url: String,
        /// Path to the shared TOML or JSON reshare plan file.
        #[arg(long)]
        plan: String,
        /// Admin bearer token (falls back to `ANTELOPE_MPC_ADMIN_TOKEN` env var).
        #[arg(long)]
        admin_token: Option<String>,
        /// Explicit operator confirmation flag (required; sets `confirm = true` on the request).
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Query a derived child public key / address (including Domain 3 Taproot `bc1p...`/`tb1p...`)
    /// from a running `antelope-mpc node` (`GET /v1/mpc/derive`).
    Derive {
        /// Target node HTTP URL (e.g. `http://127.0.0.1:8787`).
        #[arg(long)]
        node_url: String,
        /// Target domain ID (`0 = ECDSA`, `1 = FROST Ed25519`, `2 = BLS CKD`, `3 = Taproot BIP-340`).
        #[arg(long, default_value_t = 3)]
        domain_id: u64,
        /// Caller Antelope account name.
        #[arg(long)]
        caller: String,
        /// Derivation path (e.g. `btc/0`).
        #[arg(long)]
        path: String,
        /// Optional 32-byte BIP-341 Tapscript Merkle root hex (Domain 3 only).
        #[arg(long)]
        merkle_root_hex: Option<String>,
        /// Derive raw untweaked BIP-340 internal key instead of BIP-341 key-path TapTweak (Domain 3 only).
        #[arg(long, default_value_t = false)]
        untweaked: bool,
    },
    /// Run the reference relayer daemon polling `mpc.signer::requests`, collecting threshold
    /// signatures from `antelope-mpc node`, and pushing signed `mpc.signer::respond` transactions.
    Relayer {
        /// Path to the relayer TOML configuration file.
        #[arg(long)]
        config: String,
        /// Run exactly one poll cycle, print the JSON report, and exit.
        #[arg(long, default_value_t = false)]
        once: bool,
        /// Override Antelope node HTTP RPC URL from config.
        #[arg(long)]
        antelope_rpc_url: Option<String>,
        /// Override MPC node HTTP URL from config.
        #[arg(long)]
        mpc_url: Option<String>,
        /// Override Prometheus `/metrics` listen address from config.
        #[arg(long)]
        metrics_listen: Option<String>,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TrustAnchorFile {
    trust_anchor: TrustAnchor,
}

fn parse_chain_id(opt: Option<&str>) -> Result<Checksum256> {
    match opt {
        Some(hex_str) => Checksum256::from_str(hex_str).context("invalid --chain-id hex"),
        None => Ok(Checksum256([0xaa; 32])),
    }
}

fn run_keygen_for<C: MpcCurve>(threshold: u16, total: u16) -> Result<serde_json::Value> {
    let participants: Vec<u16> = (1..=total).collect();
    let shares = dealer_keygen::<C>(threshold, &participants, 0)?;
    let commits: Vec<String> = shares[0]
        .feldman_commitments
        .iter()
        .map(C::point_to_hex)
        .collect();
    Ok(serde_json::json!({
        "mode": "dealer_feldman_split",
        "curve": C::KIND,
        "threshold": threshold,
        "total": total,
        "epoch": shares[0].epoch,
        "group_public_key_hex": C::point_to_hex(&shares[0].group_public_key),
        "feldman_commitments_hex": commits,
        "participants": participants,
    }))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen {
            curve,
            threshold,
            total,
        } => {
            let out = match curve {
                CliCurve::Secp256k1 => run_keygen_for::<Secp256k1>(threshold, total)?,
                CliCurve::Ed25519 => run_keygen_for::<Ed25519>(threshold, total)?,
                CliCurve::Bls12381 => run_keygen_for::<Bls12381G2>(threshold, total)?,
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Dkg {
            threshold,
            total,
            refresh,
        } => {
            let participants: Vec<u16> = (1..=total).collect();
            let mut k1 = run_pedersen_dkg::<Secp256k1>(threshold, &participants, 0)?;
            let mut ed = run_pedersen_dkg::<Ed25519>(threshold, &participants, 0)?;
            let mut bls = run_pedersen_dkg::<Bls12381G2>(threshold, &participants, 0)?;
            let orig_k1 = Secp256k1::point_to_hex(&k1[0].group_public_key);
            let orig_ed = Ed25519::point_to_hex(&ed[0].group_public_key);
            let orig_bls = Bls12381G2::point_to_hex(&bls[0].group_public_key);

            if refresh {
                k1 = proactive_refresh(&k1, threshold)?;
                ed = proactive_refresh(&ed, threshold)?;
                bls = proactive_refresh(&bls, threshold)?;
                if Secp256k1::point_to_hex(&k1[0].group_public_key) != orig_k1
                    || Ed25519::point_to_hex(&ed[0].group_public_key) != orig_ed
                    || Bls12381G2::point_to_hex(&bls[0].group_public_key) != orig_bls
                {
                    bail!("proactive refresh failed to preserve group public key");
                }
            }
            let summary = serde_json::json!({
                "mode": "dealerless_pedersen_dkg",
                "threshold": threshold,
                "total": total,
                "epoch": k1[0].epoch,
                "refreshed": refresh,
                "domains": {
                    "0_secp256k1": orig_k1,
                    "1_ed25519": orig_ed,
                    "2_bls12381_g2": orig_bls,
                }
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::SignDemo {
            threshold,
            total,
            caller,
            path,
        } => {
            let chain_id = Checksum256([0x5a; 32]);
            let caller_name = Name::from_str(&caller).context("invalid Antelope caller name")?;
            let mut devnet = SavannaDevnet::new(chain_id)?;
            let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, threshold, total, 1)?;
            let obs = SavannaMpcObserver::from_bootstrap_json(
                ObserverConfig::default_for_chain(chain_id),
                &devnet.genesis_bootstrap_json,
            )?;
            coord.attach_observer(obs)?;

            let payload_hash = Checksum256(Sha3_256::digest(b"antelope-mpc demo tx").into());
            let sign_payload_ecdsa = SignActionPayload {
                caller: caller_name,
                domain_id: DOMAIN_ECDSA_SECP256K1,
                path: path.clone(),
                payload_hash,
                callback_contract: Name::from_raw(0),
                callback_action: Name::from_raw(0),
            };
            let sign_payload_ed = SignActionPayload {
                caller: caller_name,
                domain_id: DOMAIN_FROST_ED25519,
                path: format!("{path}/ed"),
                payload_hash,
                callback_contract: Name::from_raw(0),
                callback_action: Name::from_raw(0),
            };
            // A CKD request's payload_hash commits to the requester's blinding key.
            let ckd_eph = CkdEphemeralKeypair::generate()?;
            let sign_payload_ckd = SignActionPayload {
                caller: caller_name,
                domain_id: DOMAIN_CKD_BLS12381,
                path: format!("{path}/ckd"),
                payload_hash: Checksum256(ckd_eph.public.request_payload_hash()),
                callback_contract: Name::from_raw(0),
                callback_action: Name::from_raw(0),
            };
            let sign_payload_taproot = SignActionPayload {
                caller: caller_name,
                domain_id: DOMAIN_TAPROOT_BIP340,
                path: format!("{path}/taproot"),
                payload_hash,
                callback_contract: Name::from_raw(0),
                callback_action: Name::from_raw(0),
            };

            // Produce block #101 with all 4 domain requests, then #102 & #103 with real BLS Strong
            // QCs so Savanna 2-chain finality advances LIB to #101!
            let b101 = devnet.produce_block(
                vec![
                    (
                        SavannaDevnet::build_sign_action(&sign_payload_ecdsa)?,
                        Vec::new(),
                    ),
                    (
                        SavannaDevnet::build_sign_action(&sign_payload_ed)?,
                        Vec::new(),
                    ),
                    (
                        SavannaDevnet::build_sign_action(&sign_payload_ckd)?,
                        Vec::new(),
                    ),
                    (
                        SavannaDevnet::build_sign_action(&sign_payload_taproot)?,
                        Vec::new(),
                    ),
                ],
                false,
            )?;
            let b102 = devnet.produce_block(Vec::new(), true)?;
            let b103 = devnet.produce_block(Vec::new(), true)?;

            for raw in [
                &b101.raw_signed_block,
                &b102.raw_signed_block,
                &b103.raw_signed_block,
            ] {
                coord
                    .observer_mut()
                    .expect("observer")
                    .apply_signed_block_bytes(raw)?;
            }

            let signers = coord.default_signers();
            let env0 = devnet.build_sign_proof_envelope(101, 0)?;
            let env1 = devnet.build_sign_proof_envelope(101, 1)?;
            let env2 = devnet.build_sign_proof_envelope(101, 2)?;
            let env3 = devnet.build_sign_proof_envelope(101, 3)?;

            let resp_ecdsa = coord.observe_and_sign(&signers, &env0, None)?;
            let resp_ed = coord.observe_and_sign(&signers, &env1, None)?;
            let resp_ckd = coord.observe_and_sign(&signers, &env2, Some(&ckd_eph.public))?;
            let resp_taproot = coord.observe_and_sign(&signers, &env3, None)?;

            let out = serde_json::json!({
                "observer": coord.status().observer,
                "ecdsa": resp_ecdsa,
                "frost_ed25519": resp_ed,
                "ckd_bls12381": resp_ckd,
                "taproot_bip340": resp_taproot,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Serve {
            listen,
            threshold,
            total,
            chain_id,
            rpc_url,
            trust_anchor,
            triple_pairs,
        } => {
            let cid = parse_chain_id(chain_id.as_deref())?;
            let mut coord = MpcCoordinator::bootstrap_dkg(cid, threshold, total, triple_pairs)?;
            if let Some(url) = rpc_url.as_deref() {
                let anchor_path = trust_anchor
                    .as_deref()
                    .context("--rpc-url requires --trust-anchor <file>")?;
                let raw = std::fs::read_to_string(anchor_path)
                    .with_context(|| format!("failed to read trust anchor {anchor_path}"))?;
                let anchor: TrustAnchorFile = toml::from_str(&raw)
                    .with_context(|| format!("invalid trust anchor TOML {anchor_path}"))?;
                let obs = SavannaMpcObserver::bootstrap_from_http(
                    ObserverConfig::default_for_chain(cid),
                    url,
                    &anchor.trust_anchor,
                )?;
                coord.attach_observer(obs)?;
            }
            let shared = Arc::new(Mutex::new(coord));
            let server = MpcHttpServer::start(&listen, shared)?;
            eprintln!(
                "antelope-mpc HTTP service listening on http://{}",
                server.local_addr()
            );
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        Command::PeerKeygen => {
            let sk = MeshIdentitySecret::generate()
                .map_err(|e| anyhow::anyhow!("peer keygen failed: {e}"))?;
            let pk = sk.public_key();
            let out = serde_json::json!({
                "public_key": pk.to_prefixed_hex(),
                "secret_key": sk.to_prefixed_hex(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Node { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("failed to read node config {config}"))?;
            let cfg: NetNodeConfig = toml::from_str(&raw)
                .with_context(|| format!("invalid node config TOML {config}"))?;
            let node = MpcNetNode::start(cfg)?;
            eprintln!(
                "antelope-mpc node listening p2p={} http={}",
                node.p2p_addr(),
                node.http_addr()
            );
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        Command::TrustAnchor { bootstrap_json } => {
            let raw = std::fs::read_to_string(&bootstrap_json)
                .with_context(|| format!("failed to read bootstrap JSON {bootstrap_json}"))?;
            let anchor = TrustAnchor::from_bootstrap_json(&raw)?;
            print!(
                "{}",
                toml::to_string_pretty(&TrustAnchorFile {
                    trust_anchor: anchor
                })?
            );
        }
        Command::ReshareDemo {
            old_threshold,
            old_total,
            new_threshold,
            new_total,
        } => {
            let old_p: Vec<u16> = (1..=old_total).collect();
            let new_p: Vec<u16> = (1..=new_total).collect();
            let k1_old = run_pedersen_dkg::<Secp256k1>(old_threshold, &old_p, 0)?;
            let ed_old = run_pedersen_dkg::<Ed25519>(old_threshold, &old_p, 0)?;
            let bls_old = run_pedersen_dkg::<Bls12381G2>(old_threshold, &old_p, 0)?;

            let k1_new = reshare_shares(&k1_old, new_threshold, &new_p)?;
            let ed_new = reshare_shares(&ed_old, new_threshold, &new_p)?;
            let bls_new = reshare_shares(&bls_old, new_threshold, &new_p)?;

            if k1_new[0].group_public_key != k1_old[0].group_public_key
                || ed_new[0].group_public_key != ed_old[0].group_public_key
                || bls_new[0].group_public_key != bls_old[0].group_public_key
            {
                bail!("dynamic reshare failed to preserve group root public keys");
            }

            let chain_id = Checksum256([0xaa; 32]);
            let caller = Name::from_str("alice")?;
            let tweak = derive_tweak(&chain_id, caller, "alcor/0");
            let child_k1_sec1: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
                &k1_new[0].group_public_key,
                &tweak,
            ))
            .try_into()
            .map_err(|_| anyhow::anyhow!("derived secp256k1 key is identity"))?;
            let eth_addr = eth_address_eip55(&secp256k1_to_eth_address(&child_k1_sec1)?);
            let sol_pk = derive_ed25519_child_pk(&ed_new[0].group_public_key, &tweak)
                .compress()
                .to_bytes();
            let sol_addr = ed25519_to_solana_address(&sol_pk);
            let taproot_tweak = derive_taproot_tweak(&chain_id, caller, "alcor/0");
            let taproot_key = derive_taproot_key(
                &k1_new[0].group_public_key,
                &taproot_tweak,
                TaprootTweakMode::KeyPathOnly,
            )?;

            let out = serde_json::json!({
                "mode": "verifiable_dynamic_reshare",
                "from": { "threshold": old_threshold, "participants": old_p, "epoch": 0 },
                "to": { "threshold": new_threshold, "participants": new_p, "epoch": k1_new[0].epoch },
                "root_keys_preserved": true,
                "domains": {
                    "0_secp256k1": Secp256k1::point_to_hex(&k1_new[0].group_public_key),
                    "1_ed25519": Ed25519::point_to_hex(&ed_new[0].group_public_key),
                    "2_bls12381_g2": Bls12381G2::point_to_hex(&bls_new[0].group_public_key),
                    "3_taproot_bip340": Secp256k1::point_to_hex(&k1_new[0].group_public_key),
                },
                "sample_derived_addresses": {
                    "caller": "alice",
                    "path": "alcor/0",
                    "ethereum_eip55": eth_addr,
                    "solana_base58": sol_addr,
                    "antelope_k1_sec1_hex": hex::encode(child_k1_sec1),
                    "bitcoin_taproot_mainnet": taproot_key.mainnet_address,
                    "bitcoin_taproot_testnet": taproot_key.testnet_address,
                }
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::ReshareArm {
            node_url,
            plan,
            admin_token,
            confirm,
        } => {
            let mut parsed = load_reshare_plan(&plan)?;
            if confirm {
                parsed.confirm = true;
            }
            if !parsed.confirm {
                bail!("refusing to arm reshare without --confirm (or confirm = true in plan)");
            }
            let token = resolve_cli_admin_token(admin_token)?;
            let resp = post_admin_json(&node_url, "/v1/mpc/reshare/arm", &token, &parsed)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Command::ReshareExec {
            node_url,
            plan,
            admin_token,
            confirm,
        } => {
            let mut parsed = load_reshare_plan(&plan)?;
            if confirm {
                parsed.confirm = true;
            }
            if !parsed.confirm {
                bail!("refusing to execute reshare without --confirm (or confirm = true in plan)");
            }
            let token = resolve_cli_admin_token(admin_token)?;
            let resp = post_admin_json(&node_url, "/v1/mpc/reshare", &token, &parsed)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Command::Derive {
            node_url,
            domain_id,
            caller,
            path,
            merkle_root_hex,
            untweaked,
        } => {
            let mut query = format!(
                "/v1/mpc/derive?domain_id={domain_id}&caller={}&path={}",
                percent_encode_query(&caller),
                percent_encode_query(&path),
            );
            if let Some(mr) = merkle_root_hex.as_deref().filter(|s| !s.is_empty()) {
                query.push_str("&merkle_root_hex=");
                query.push_str(&percent_encode_query(mr));
            }
            if untweaked {
                query.push_str("&untweaked=true");
            }
            let resp = get_node_json(&node_url, &query)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Command::Relayer {
            config,
            once,
            antelope_rpc_url,
            mpc_url,
            metrics_listen,
        } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("failed to read relayer config {config}"))?;
            let mut cfg: RelayerConfig = toml::from_str(&raw)
                .with_context(|| format!("invalid relayer config TOML {config}"))?;
            if let Some(u) = antelope_rpc_url {
                cfg.antelope_rpc_url = u;
            }
            if let Some(u) = mpc_url {
                cfg.mpc_node_url = u;
            }
            if let Some(m) = metrics_listen {
                cfg.metrics_listen = Some(m);
            }
            let mut relayer = MpcRelayer::from_config(cfg)?;
            if let Some(addr) = relayer.metrics_addr() {
                eprintln!("antelope-mpc relayer metrics listening on http://{addr}/metrics");
            }
            if once {
                let report = relayer.poll_once()?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let stop = AtomicBool::new(false);
                relayer.run_loop(&stop)?;
            }
        }
    }
    Ok(())
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn get_node_json(node_url: &str, path_and_query: &str) -> Result<serde_json::Value> {
    let host_port = node_url
        .strip_prefix("http://")
        .unwrap_or(node_url)
        .trim_end_matches('/');
    if host_port.starts_with("https://") {
        bail!(
            "direct HTTPS is not supported by the built-in CLI client; terminate TLS at a local proxy or target the loopback http_listen address"
        );
    }
    let mut stream = TcpStream::connect(host_port)
        .with_context(|| format!("failed to connect to MPC node at {host_port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let req =
        format!("GET {path_and_query} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8(raw).context("non-UTF-8 HTTP response from MPC node")?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .context("malformed HTTP response from MPC node")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .context("missing HTTP status code in MPC node response")?;
    let val: serde_json::Value =
        serde_json::from_str(resp_body).unwrap_or_else(|_| serde_json::json!({ "raw": resp_body }));
    if status != 200 {
        bail!("MPC node returned HTTP {status}: {val}");
    }
    Ok(val)
}

fn load_reshare_plan(path: &str) -> Result<ResharePlan> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read reshare plan {path}"))?;
    if raw.trim_start().starts_with('{') {
        serde_json::from_str(&raw).with_context(|| format!("invalid reshare plan JSON {path}"))
    } else {
        toml::from_str(&raw).with_context(|| format!("invalid reshare plan TOML {path}"))
    }
}

fn resolve_cli_admin_token(flag: Option<String>) -> Result<String> {
    match flag {
        Some(t) if !t.is_empty() => Ok(t),
        _ => std::env::var(ADMIN_TOKEN_ENV).with_context(|| {
            format!("missing --admin-token and {ADMIN_TOKEN_ENV} environment variable is unset")
        }),
    }
}

fn post_admin_json<T: serde::Serialize>(
    node_url: &str,
    path: &str,
    admin_token: &str,
    body: &T,
) -> Result<serde_json::Value> {
    let host_port = node_url
        .strip_prefix("http://")
        .unwrap_or(node_url)
        .trim_end_matches('/');
    if host_port.starts_with("https://") {
        bail!(
            "direct HTTPS is not supported by the built-in CLI client; terminate TLS at a local proxy or target the loopback http_listen address"
        );
    }
    let payload = serde_json::to_string(body)?;
    let mut stream = TcpStream::connect(host_port)
        .with_context(|| format!("failed to connect to MPC node at {host_port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {admin_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8(raw).context("non-UTF-8 HTTP response from MPC node")?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .context("malformed HTTP response from MPC node")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .context("missing HTTP status code in MPC node response")?;
    let val: serde_json::Value =
        serde_json::from_str(resp_body).unwrap_or_else(|_| serde_json::json!({ "raw": resp_body }));
    if status != 200 {
        bail!("MPC node returned HTTP {status}: {val}");
    }
    Ok(val)
}

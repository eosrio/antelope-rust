//! Companion CLI for `antelope-mpc`: `keygen`, `dkg`, `sign-demo`, `serve`, `node`, and
//! `trust-anchor`.

use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::MeshIdentitySecret;
use antelope_mpc::ckd_bls::CkdEphemeralKeypair;
use antelope_mpc::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::dkg::{dealer_keygen, proactive_refresh, run_pedersen_dkg};
use antelope_mpc::net_node::{MpcNetNode, NetNodeConfig};
use antelope_mpc::observer::{ObserverConfig, SavannaMpcObserver, SignActionPayload, TrustAnchor};
use antelope_mpc::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, MpcCoordinator,
    MpcHttpServer,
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

            // Produce block #101 with all 3 domain requests, then #102 & #103 with real BLS Strong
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

            let resp_ecdsa = coord.observe_and_sign(&signers, &env0, None)?;
            let resp_ed = coord.observe_and_sign(&signers, &env1, None)?;
            let resp_ckd = coord.observe_and_sign(&signers, &env2, Some(&ckd_eph.public))?;

            let out = serde_json::json!({
                "observer": coord.status().observer,
                "ecdsa": resp_ecdsa,
                "frost_ed25519": resp_ed,
                "ckd_bls12381": resp_ckd,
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
    }
    Ok(())
}

//! Live differential test runner against our local Rust node (`http://127.0.0.1:18888`)
//! and Spring `v1.2.2` reference RPC (`https://api.acc.alcor.exchange`) + Hyperion.

use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_crypto::{PrivateKey, format_ecdsa_public_key};
use antelope_primitives::{
    Action, Checksum256, CompressionType, FcEncode, FcWriter, Name, PackedTransaction,
    PermissionLevel, SignedTransaction, Transaction, TransactionHeader, VarUint32, WireSignature,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::abi::{build_peer_abi, build_primary_abi};
use crate::invalid_wasm::build_invalid_wasm_corpus;
use crate::peer::build_peer_wasm;
use crate::primary::build_primary_wasm;

/// Configuration for running the live differential VM suite.
#[derive(Debug, Clone)]
pub struct LiveSuiteConfig {
    pub local_rpc: String,
    pub ref_rpc: String,
    pub hyperion_url: String,
    pub primary_account: String,
    pub peer_account: String,
    pub key_file: String,
    pub confirm_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
struct KeyFileJson {
    priv_hex: String,
}

#[derive(Debug, Clone)]
pub struct LiveTestRecord {
    pub phase: &'static str,
    pub name: String,
    pub trx_id: Option<String>,
    pub block_num: Option<u32>,
    pub producer: Option<String>,
    pub detail: String,
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Encodes `eosio::buyrambytes(payer, receiver, bytes)` FC payload.
fn pack_buyrambytes(payer: Name, receiver: Name, bytes: u32) -> Result<Vec<u8>> {
    let mut w = FcWriter::new();
    w.write_u64(payer.as_u64());
    w.write_u64(receiver.as_u64());
    w.write_u32(bytes);
    Ok(w.into_bytes())
}

/// Encodes `eosio::setcode(account, vmtype=0, vmversion=0, code)` FC payload.
fn pack_setcode(account: Name, wasm: &[u8]) -> Result<Vec<u8>> {
    let mut w = FcWriter::new();
    w.write_u64(account.as_u64());
    w.write_u8(0); // vmtype
    w.write_u8(0); // vmversion
    w.write_bytes(wasm)?;
    Ok(w.into_bytes())
}

/// Encodes `eosio::setabi(account, abi)` FC payload.
fn pack_setabi(account: Name, abi: &[u8]) -> Result<Vec<u8>> {
    let mut w = FcWriter::new();
    w.write_u64(account.as_u64());
    w.write_bytes(abi)?;
    Ok(w.into_bytes())
}

/// Encodes `eosio::updateauth` adding `{account, "eosio.code"}` with weight 1 to `active`.
fn pack_updateauth_add_code(account: Name, pub_key_bytes_fc: &[u8]) -> Result<Vec<u8>> {
    let active = Name::from_str("active")?;
    let owner = Name::from_str("owner")?;
    let eosio_code = Name::from_str("eosio.code")?;

    let mut w = FcWriter::new();
    w.write_u64(account.as_u64()); // account
    w.write_u64(active.as_u64()); // permission
    w.write_u64(owner.as_u64()); // parent
    // authority { threshold: 1, keys: [{key, 1}], accounts: [{ {account, eosio.code}, 1 }], waits: [] }
    w.write_u32(1); // threshold
    w.write_varuint32(1); // keys.len
    w.write_raw(pub_key_bytes_fc); // public_key (34 bytes FC)
    w.write_u16(1); // weight
    w.write_varuint32(1); // accounts.len
    w.write_u64(account.as_u64());
    w.write_u64(eosio_code.as_u64());
    w.write_u16(1); // weight
    w.write_varuint32(0); // waits.len
    Ok(w.into_bytes())
}

fn format_sig_k1(sig: &WireSignature) -> Result<String> {
    let WireSignature::K1(raw) = sig else {
        bail!("expected K1 signature");
    };
    let mut chk_in = Vec::with_capacity(67);
    chk_in.extend_from_slice(raw);
    chk_in.extend_from_slice(b"K1");
    let chk = ripemd160_4(&chk_in);
    let mut full = Vec::with_capacity(69);
    full.extend_from_slice(raw);
    full.extend_from_slice(&chk);
    Ok(format!("SIG_K1_{}", antelope_crypto::base58_encode(&full)))
}

/// Minimal pure-Rust RIPEMD-160 (4-byte checksum) for `SIG_K1_` Base58Check formatting.
fn ripemd160_4(data: &[u8]) -> [u8; 4] {
    const RL: [usize; 80] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9,
        5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8,
        12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ];
    const RR: [usize; 80] = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8,
        12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11,
        15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ];
    const SL: [u32; 80] = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12,
        15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14,
        15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11,
        8, 5, 6,
    ];
    const SR: [u32; 80] = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7,
        12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11,
        14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13,
        11, 11,
    ];
    const KL: [u32; 5] = [
        0x0000_0000,
        0x5A82_7999,
        0x6ED9_EBA1,
        0x8F1B_BCDC,
        0xA953_FD4E,
    ];
    const KR: [u32; 5] = [
        0x50A2_8BE6,
        0x5C4D_D124,
        0x6D70_3EF3,
        0x7A6D_76E9,
        0x0000_0000,
    ];

    #[inline]
    fn f(j: usize, x: u32, y: u32, z: u32) -> u32 {
        match j {
            0..=15 => x ^ y ^ z,
            16..=31 => (x & y) | (!x & z),
            32..=47 => (x | !y) ^ z,
            48..=63 => (x & z) | (y & !z),
            _ => x ^ (y | !z),
        }
    }

    let mut h = [
        0x6745_2301u32,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut pad = data.to_vec();
    pad.push(0x80);
    while pad.len() % 64 != 56 {
        pad.push(0);
    }
    pad.extend_from_slice(&bit_len.to_le_bytes());

    for blk in pad.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, ch) in blk.as_chunks::<4>().0.iter().enumerate() {
            x[i] = u32::from_le_bytes(*ch);
        }
        let (mut al, mut bl, mut cl, mut dl, mut el) = (h[0], h[1], h[2], h[3], h[4]);
        let (mut ar, mut br, mut cr, mut dr, mut er) = (h[0], h[1], h[2], h[3], h[4]);
        for j in 0..80 {
            let r = j / 16;
            let tl = al
                .wrapping_add(f(j, bl, cl, dl))
                .wrapping_add(x[RL[j]])
                .wrapping_add(KL[r])
                .rotate_left(SL[j])
                .wrapping_add(el);
            al = el;
            el = dl;
            dl = cl.rotate_left(10);
            cl = bl;
            bl = tl;

            let tr = ar
                .wrapping_add(f(79 - j, br, cr, dr))
                .wrapping_add(x[RR[j]])
                .wrapping_add(KR[r])
                .rotate_left(SR[j])
                .wrapping_add(er);
            ar = er;
            er = dr;
            dr = cr.rotate_left(10);
            cr = br;
            br = tr;
        }
        let t = h[1].wrapping_add(cl).wrapping_add(dr);
        h[1] = h[2].wrapping_add(dl).wrapping_add(er);
        h[2] = h[3].wrapping_add(el).wrapping_add(ar);
        h[3] = h[4].wrapping_add(al).wrapping_add(br);
        h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
        h[0] = t;
    }
    h[0].to_le_bytes()
}

fn parse_iso_utc_sec(s: &str) -> Result<u32> {
    // Format: "YYYY-MM-DDTHH:MM:SS.fff" (UTC)
    let core = s.trim_end_matches('Z');
    let date_time = core.split('.').next().unwrap_or(core);
    let (d, t) = date_time
        .split_once('T')
        .ok_or_else(|| anyhow!("bad ISO timestamp: {s}"))?;
    let mut dp = d.split('-');
    let y: i64 = dp.next().context("y")?.parse()?;
    let m: i64 = dp.next().context("m")?.parse()?;
    let day: i64 = dp.next().context("d")?.parse()?;
    let mut tp = t.split(':');
    let hh: i64 = tp.next().context("hh")?.parse()?;
    let mm: i64 = tp.next().context("mm")?.parse()?;
    let ss: i64 = tp.next().context("ss")?.parse()?;
    // Howard Hinnant civil-from-days inverse
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    let secs = days_since_epoch * 86_400 + hh * 3600 + mm * 60 + ss;
    Ok(secs as u32)
}

async fn rpc_get_json(client: &Client, base: &str, path: &str) -> Result<Value> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let val: Value = resp.json().await.with_context(|| format!("JSON {url}"))?;
    if !status.is_success() {
        bail!("GET {url} returned {status}: {val}");
    }
    Ok(val)
}

async fn rpc_post_raw(
    client: &Client,
    base: &str,
    path: &str,
    body: &Value,
) -> Result<(u16, Value)> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let resp = client
        .post(&url)
        .json(body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = resp.status().as_u16();
    let txt = resp.text().await.unwrap_or_default();
    let val = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "raw": txt }));
    Ok((status, val))
}

/// Builds and signs a canonical K1 Antelope `PackedTransaction` JSON body using our local node's
/// `get_info` + LIB `get_block`.
async fn build_signed_packed_tx_json(
    client: &Client,
    node_url: &str,
    sk: &PrivateKey,
    actions: Vec<Action>,
    context_free_actions: Vec<Action>,
    context_free_data: Vec<Vec<u8>>,
    exp_offset_secs: u32,
) -> Result<(String, Value)> {
    let info = rpc_get_json(client, node_url, "/v1/chain/get_info").await?;
    let chain_id_hex = info["chain_id"].as_str().context("chain_id")?;
    let chain_id: Checksum256 = chain_id_hex.parse()?;
    let lib_num = info["last_irreversible_block_num"]
        .as_u64()
        .context("lib")?;
    let head_time = info["head_block_time"]
        .as_str()
        .context("head_block_time")?;
    let exp_sec = parse_iso_utc_sec(head_time)? + exp_offset_secs;

    let (st, blk) = rpc_post_raw(
        client,
        node_url,
        "/v1/chain/get_block",
        &json!({ "block_num_or_id": lib_num }),
    )
    .await?;
    if st != 200 {
        bail!("get_block({lib_num}) failed: {st} {blk}");
    }
    let ref_block_num = (blk["block_num"].as_u64().context("block_num")? & 0xFFFF) as u16;
    let ref_block_prefix = blk["ref_block_prefix"]
        .as_u64()
        .context("ref_block_prefix")? as u32;

    let trx = Transaction {
        header: TransactionHeader {
            expiration: exp_sec,
            ref_block_num,
            ref_block_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions,
        actions,
        transaction_extensions: Vec::new(),
    };
    let raw_trx = trx.to_fc_bytes()?;
    let trx_id = hex::encode(sha256_bytes(&raw_trx));

    let cfd_hash = if context_free_data.is_empty() {
        [0u8; 32]
    } else {
        let mut w = FcWriter::new();
        w.write_varuint32(context_free_data.len() as u32);
        for item in &context_free_data {
            w.write_bytes(item)?;
        }
        sha256_bytes(&w.into_bytes())
    };
    let mut sig_preimage = Vec::with_capacity(32 + raw_trx.len() + 32);
    sig_preimage.extend_from_slice(chain_id.as_bytes());
    sig_preimage.extend_from_slice(&raw_trx);
    sig_preimage.extend_from_slice(&cfd_hash);
    let sig_digest = Checksum256(sha256_bytes(&sig_preimage));
    let wire_sig = sk.sign_digest(&sig_digest)?;
    let sig_str = format_sig_k1(&wire_sig)?;

    let stx = SignedTransaction {
        transaction: trx,
        signatures: vec![wire_sig],
        context_free_data,
    };
    let packed = PackedTransaction::from_signed_transaction(&stx, CompressionType::None)?;

    let body = json!({
        "signatures": [sig_str],
        "compression": "none",
        "packed_context_free_data": hex::encode(&packed.packed_context_free_data),
        "packed_trx": hex::encode(&packed.packed_trx),
    });
    Ok((trx_id, body))
}

/// Pushes a signed transaction strictly through our local Rust node, waits for on-chain Savanna
/// finality, and verifies bit-for-bit block (`id`, `transaction_mroot`, `action_mroot`) and
/// optional speculative `return_value` parity against Spring `v1.2.2` (`ref_rpc`) & Hyperion.
#[allow(clippy::too_many_arguments)]
async fn push_confirm_and_verify(
    client: &Client,
    cfg: &LiveSuiteConfig,
    sk: &PrivateKey,
    label: &str,
    actions: Vec<Action>,
    cf_actions: Vec<Action>,
    cfd: Vec<Vec<u8>>,
    check_speculative_ret: bool,
) -> Result<(String, u32, String, Option<String>)> {
    let (trx_id, body) =
        build_signed_packed_tx_json(client, &cfg.local_rpc, sk, actions, cf_actions, cfd, 120)
            .await?;

    let (st, push_res) =
        rpc_post_raw(client, &cfg.local_rpc, "/v1/chain/push_transaction", &body).await?;
    if st != 202 && st != 200 {
        bail!("[{label}] local push_transaction failed ({st}): {push_res}");
    }
    let spec_ret_hex = push_res["processed"]["action_traces"][0]["return_value_hex_data"]
        .as_str()
        .map(str::to_ascii_lowercase);

    // Poll Hyperion for tx inclusion, then wait until local node's LIB >= landed block_num.
    let deadline = Instant::now() + Duration::from_secs(cfg.confirm_timeout_secs);
    let (landed_blk, producer, hyperion_ret) = loop {
        if Instant::now() > deadline {
            bail!("[{label}] timed out waiting for tx {trx_id} to land on-chain");
        }
        let h_url = format!(
            "{}/v2/history/get_transaction?id={trx_id}",
            cfg.hyperion_url.trim_end_matches('/')
        );
        if let Ok(resp) = client.get(&h_url).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && val["executed"].as_bool() == Some(true)
            && let Some(act0) = val["actions"].as_array().and_then(|a| a.first())
            && let Some(bn) = act0["block_num"].as_u64()
        {
            let prod = act0["producer"].as_str().unwrap_or("unknown").to_owned();
            let h_ret = act0["return_value"].as_str().map(str::to_ascii_lowercase);
            break (bn as u32, prod, h_ret);
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    };

    // Wait for our local Rust node to reach LIB >= landed_blk
    loop {
        if Instant::now() > deadline {
            bail!("[{label}] timed out waiting for local LIB >= #{landed_blk}");
        }
        let info = rpc_get_json(client, &cfg.local_rpc, "/v1/chain/get_info").await?;
        let local_lib = info["last_irreversible_block_num"].as_u64().unwrap_or(0) as u32;
        if local_lib >= landed_blk {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Bit-for-bit block parity check: local Rust node vs Spring v1.2.2 reference API
    let (st_l, blk_l) = rpc_post_raw(
        client,
        &cfg.local_rpc,
        "/v1/chain/get_block",
        &json!({ "block_num_or_id": landed_blk }),
    )
    .await?;
    let (st_r, blk_r) = rpc_post_raw(
        client,
        &cfg.ref_rpc,
        "/v1/chain/get_block",
        &json!({ "block_num_or_id": landed_blk }),
    )
    .await?;
    if st_l != 200 || st_r != 200 {
        bail!("[{label}] get_block(#{landed_blk}) failed: local={st_l}, ref={st_r}");
    }
    for field in ["id", "transaction_mroot", "action_mroot"] {
        if blk_l[field] != blk_r[field] {
            bail!(
                "[{label}] CONSENSUS DIVERGENCE on block #{landed_blk} field `{field}`: local={} vs spring={}",
                blk_l[field],
                blk_r[field]
            );
        }
    }

    if check_speculative_ret
        && let (Some(sr), Some(hr)) = (&spec_ret_hex, &hyperion_ret)
        && sr != hr
    {
        bail!("[{label}] return_value mismatch! local speculative={sr} vs on-chain Spring={hr}");
    }

    Ok((trx_id, landed_blk, producer, hyperion_ret.or(spec_ret_hex)))
}

/// Runs the complete live differential VM test suite on Alcor Testnet.
pub async fn run_live_suite(cfg: &LiveSuiteConfig) -> Result<Vec<LiveTestRecord>> {
    let key_raw = std::fs::read_to_string(Path::new(&cfg.key_file))
        .with_context(|| format!("reading key file {}", cfg.key_file))?;
    let key_json: KeyFileJson = serde_json::from_str(&key_raw)?;
    let priv_bytes: [u8; 32] = hex::decode(key_json.priv_hex.trim())?
        .try_into()
        .map_err(|_| anyhow!("priv_hex must be 32 bytes"))?;
    let sk = PrivateKey::from_k1_bytes(priv_bytes)?;
    let pub_key = sk.public_key();
    let pub_key_fc = pub_key.to_fc_bytes()?;
    let pub_key_str = format_ecdsa_public_key(&pub_key)?;

    let client = Client::builder().timeout(Duration::from_secs(20)).build()?;
    let mut records = Vec::new();

    let acct1 = Name::from_str(&cfg.primary_account)?;
    let acct2 = Name::from_str(&cfg.peer_account)?;
    let eosio = Name::from_str("eosio")?;
    let active = Name::from_str("active")?;

    let prim_wasm = build_primary_wasm();
    let prim_abi = build_primary_abi();
    let peer_wasm = build_peer_wasm();
    let peer_abi = build_peer_abi();

    println!(
        "Built pure-Rust MVP contracts: vmtest_primary={} bytes (abi={} B), vmtest_peer={} bytes (abi={} B), key={}",
        prim_wasm.len(),
        prim_abi.len(),
        peer_wasm.len(),
        peer_abi.len(),
        pub_key_str
    );

    // =========================================================================
    // Phase A: RAM top-up (only what is actually needed), eosio.code auth, deploy
    // =========================================================================
    for (acct, wasm, abi) in [
        (acct1, &prim_wasm, &prim_abi),
        (acct2, &peer_wasm, &peer_abi),
    ] {
        let (st, info) = rpc_post_raw(
            &client,
            &cfg.local_rpc,
            "/v1/chain/get_account",
            &json!({ "account_name": acct.to_string() }),
        )
        .await?;
        if st != 200 {
            bail!("account {acct} not found on local node ({st}): {info}");
        }
        let (_, ch_resp) = rpc_post_raw(
            &client,
            &cfg.local_rpc,
            "/v1/chain/get_code_hash",
            &json!({ "account_name": acct.to_string() }),
        )
        .await?;
        let deployed_hash = ch_resp["code_hash"].as_str().unwrap_or_default();
        let is_empty_code = deployed_hash.is_empty()
            || deployed_hash == "0000000000000000000000000000000000000000000000000000000000000000";
        let min_free_ram = if is_empty_code {
            (wasm.len() * 10 + abi.len() + 32_768) as i64
        } else {
            32_768
        };
        let ram_quota = info["ram_quota"].as_i64().unwrap_or(0);
        let ram_usage = info["ram_usage"].as_i64().unwrap_or(0);
        let free_ram = ram_quota - ram_usage;
        if free_ram < min_free_ram {
            let buy_bytes = ((min_free_ram - free_ram) + 16_384) as u32;
            println!(
                "Buying {buy_bytes} bytes RAM for {acct} (currently {free_ram} free, need {min_free_ram})..."
            );
            let act = Action {
                account: eosio,
                name: Name::from_str("buyrambytes")?,
                authorization: vec![PermissionLevel {
                    actor: acct,
                    permission: active,
                }],
                data: pack_buyrambytes(acct, acct, buy_bytes)?,
            };
            let (tx, bn, prod, _) = push_confirm_and_verify(
                &client,
                cfg,
                &sk,
                &format!("buyram:{acct}"),
                vec![act],
                vec![],
                vec![],
                false,
            )
            .await?;
            records.push(LiveTestRecord {
                phase: "setup",
                name: format!("buyrambytes:{acct}"),
                trx_id: Some(tx),
                block_num: Some(bn),
                producer: Some(prod),
                detail: format!("+{buy_bytes} bytes RAM"),
            });
        }

        // Ensure eosio.code is present on active permission
        let has_code_perm = info["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["perm_name"] == "active")
            .flat_map(|p| {
                p["required_auth"]["accounts"]
                    .as_array()
                    .into_iter()
                    .flatten()
            })
            .any(|a| {
                a["permission"]["actor"] == acct.to_string()
                    && a["permission"]["permission"] == "eosio.code"
            });
        if !has_code_perm {
            println!("Adding {acct}@eosio.code to {acct}@active...");
            let act = Action {
                account: eosio,
                name: Name::from_str("updateauth")?,
                authorization: vec![PermissionLevel {
                    actor: acct,
                    permission: active,
                }],
                data: pack_updateauth_add_code(acct, &pub_key_fc)?,
            };
            let (tx, bn, prod, _) = push_confirm_and_verify(
                &client,
                cfg,
                &sk,
                &format!("updateauth:{acct}"),
                vec![act],
                vec![],
                vec![],
                false,
            )
            .await?;
            records.push(LiveTestRecord {
                phase: "setup",
                name: format!("updateauth_eosio_code:{acct}"),
                trx_id: Some(tx),
                block_num: Some(bn),
                producer: Some(prod),
                detail: "added eosio.code permission".into(),
            });
        }
    }

    // Deploy contracts + ABIs (skips setcode if exact code hash already deployed)
    for (acct, label, wasm, abi) in [
        (acct1, "vmtest_primary", &prim_wasm, &prim_abi),
        (acct2, "vmtest_peer", &peer_wasm, &peer_abi),
    ] {
        let want_hash = hex::encode(sha256_bytes(wasm));
        let (_, ch) = rpc_post_raw(
            &client,
            &cfg.ref_rpc,
            "/v1/chain/get_code_hash",
            &json!({ "account_name": acct.to_string() }),
        )
        .await?;
        let cur_hash = ch["code_hash"].as_str().unwrap_or("");
        if cur_hash.eq_ignore_ascii_case(&want_hash) {
            println!("{label} already deployed on {acct} (code_hash={want_hash})");
        } else {
            println!(
                "Deploying {label} ({} B wasm, {} B abi) to {acct}...",
                wasm.len(),
                abi.len()
            );
            let actions = vec![
                Action {
                    account: eosio,
                    name: Name::from_str("setcode")?,
                    authorization: vec![PermissionLevel {
                        actor: acct,
                        permission: active,
                    }],
                    data: pack_setcode(acct, wasm)?,
                },
                Action {
                    account: eosio,
                    name: Name::from_str("setabi")?,
                    authorization: vec![PermissionLevel {
                        actor: acct,
                        permission: active,
                    }],
                    data: pack_setabi(acct, abi)?,
                },
            ];
            let (tx, bn, prod, _) = push_confirm_and_verify(
                &client,
                cfg,
                &sk,
                &format!("deploy:{label}"),
                actions,
                vec![],
                vec![],
                false,
            )
            .await?;
            records.push(LiveTestRecord {
                phase: "deploy",
                name: format!("deploy:{label}@{acct}"),
                trx_id: Some(tx),
                block_num: Some(bn),
                producer: Some(prod),
                detail: format!("code_hash={}..", &want_hash[..12]),
            });
        }
    }

    // =========================================================================
    // Phase B: Positive VM & Host Intrinsic Actions (Live Differential Oracle!)
    // =========================================================================
    for (act_name, check_spec_ret) in [
        ("wcore", true),
        ("float", true),
        ("dbprim", true),
        ("dbidx", true),
        ("crypto1", true),
        ("crypto2", true),
        ("bls", true),
        ("sysinfo", false), // includes live block_num/current_time (verified via block action_mroot + table parity!)
        ("exitok", true),
    ] {
        println!("Running live VM test action {acct1}::{act_name}...");
        let act = Action {
            account: acct1,
            name: Name::from_str(act_name)?,
            authorization: vec![PermissionLevel {
                actor: acct1,
                permission: active,
            }],
            data: Vec::new(),
        };
        let (tx, bn, prod, ret) = push_confirm_and_verify(
            &client,
            cfg,
            &sk,
            act_name,
            vec![act],
            vec![],
            vec![],
            check_spec_ret,
        )
        .await?;
        let ret_short = ret
            .as_deref()
            .map(|r| r.chars().take(16).collect::<String>())
            .unwrap_or_default();
        println!("  PASS {act_name}: blk=#{bn} ({prod}) action_mroot==Spring ret={ret_short}..");
        records.push(LiveTestRecord {
            phase: "positive",
            name: act_name.to_owned(),
            trx_id: Some(tx),
            block_num: Some(bn),
            producer: Some(prod),
            detail: format!("action_mroot=MATCH ret={ret_short}.."),
        });
    }

    // Cross-contract xcall -> notify peer -> inline peer::ping -> inline acct1::pong
    println!("Running live cross-contract xcall ({acct1} <-> {acct2})...");
    let nonce = 0xDEAD_BEEF_CAFE_0001u64;
    let mut xcall_data = Vec::with_capacity(16);
    xcall_data.extend_from_slice(&acct2.as_u64().to_le_bytes());
    xcall_data.extend_from_slice(&nonce.to_le_bytes());
    let xcall_act = Action {
        account: acct1,
        name: Name::from_str("xcall")?,
        authorization: vec![PermissionLevel {
            actor: acct1,
            permission: active,
        }],
        data: xcall_data,
    };
    let (tx, bn, prod, ret) = push_confirm_and_verify(
        &client,
        cfg,
        &sk,
        "xcall",
        vec![xcall_act],
        vec![],
        vec![],
        true,
    )
    .await?;
    println!("  PASS xcall+notify+ping+pong: blk=#{bn} ({prod}) action_mroot==Spring");
    records.push(LiveTestRecord {
        phase: "positive",
        name: "xcall+notify+ping+pong".into(),
        trx_id: Some(tx),
        block_num: Some(bn),
        producer: Some(prod),
        detail: format!(
            "4-stage cross-contract OK ret={}..",
            ret.as_deref()
                .unwrap_or("")
                .chars()
                .take(16)
                .collect::<String>()
        ),
    });

    // Context-free action `cfa` paired with `exitok` + packed_context_free_data
    println!("Running live context-free action `cfa` with packed_context_free_data...");
    let cfd_bytes = b"antelope-rust-live-alcor-context-free-data".to_vec();
    let cfd_sha = sha256_bytes(&cfd_bytes);
    let cfa_act = Action {
        account: acct1,
        name: Name::from_str("cfa")?,
        authorization: Vec::new(), // context-free action MUST have empty authorization!
        data: cfd_sha.to_vec(),
    };
    let billing_act = Action {
        account: acct1,
        name: Name::from_str("exitok")?,
        authorization: vec![PermissionLevel {
            actor: acct1,
            permission: active,
        }],
        data: Vec::new(),
    };
    let (tx, bn, prod, _) = push_confirm_and_verify(
        &client,
        cfg,
        &sk,
        "cfa",
        vec![billing_act],
        vec![cfa_act],
        vec![cfd_bytes],
        true,
    )
    .await?;
    println!("  PASS cfa+cfd: blk=#{bn} ({prod}) action_mroot==Spring");
    records.push(LiveTestRecord {
        phase: "positive",
        name: "cfa+context_free_data".into(),
        trx_id: Some(tx),
        block_num: Some(bn),
        producer: Some(prod),
        detail: "CFA + get_context_free_data + assert_sha256 OK".into(),
    });

    // =========================================================================
    // Phase B2: Multi-Index Table Rows & Exact RAM Byte Parity (Local vs Spring)
    // =========================================================================
    fn normalize_json_row(v: &Value) -> Value {
        match v {
            Value::Number(n) => Value::String(n.to_string()),
            Value::String(s) => Value::String(s.to_ascii_lowercase()),
            Value::Array(arr) => Value::Array(arr.iter().map(normalize_json_row).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, val)| (k.clone(), normalize_json_row(val)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    for (acct, table) in [(acct1, "results"), (acct1, "tprim"), (acct2, "results")] {
        // 1. Exact raw binary row parity (`json: false`)
        let q_raw = json!({
            "code": acct.to_string(),
            "scope": acct.to_string(),
            "table": table,
            "limit": 100,
            "json": false,
        });
        let (sl_raw, rl_raw) =
            rpc_post_raw(&client, &cfg.local_rpc, "/v1/chain/get_table_rows", &q_raw).await?;
        let (sr_raw, rr_raw) =
            rpc_post_raw(&client, &cfg.ref_rpc, "/v1/chain/get_table_rows", &q_raw).await?;
        if sl_raw != 200 || sr_raw != 200 {
            bail!(
                "get_table_rows({acct}::{table}, json=false) failed: local={sl_raw}, ref={sr_raw}"
            );
        }
        if normalize_json_row(&rl_raw["rows"]) != normalize_json_row(&rr_raw["rows"]) {
            bail!(
                "RAW TABLE BYTE PARITY MISMATCH on {acct}::{table}!\nlocal={}\nref={}",
                rl_raw["rows"],
                rr_raw["rows"]
            );
        }

        // 2. ABI-decoded JSON row parity (`json: true`, normalizing abieos vs fc::variant uint64/hex case)
        let q = json!({
            "code": acct.to_string(),
            "scope": acct.to_string(),
            "table": table,
            "limit": 100,
            "json": true,
        });
        let (sl, rl) =
            rpc_post_raw(&client, &cfg.local_rpc, "/v1/chain/get_table_rows", &q).await?;
        let (sr, rr) = rpc_post_raw(&client, &cfg.ref_rpc, "/v1/chain/get_table_rows", &q).await?;
        if sl != 200 || sr != 200 {
            bail!("get_table_rows({acct}::{table}, json=true) failed: local={sl}, ref={sr}");
        }
        if normalize_json_row(&rl["rows"]) != normalize_json_row(&rr["rows"]) {
            bail!(
                "JSON TABLE PARITY MISMATCH on {acct}::{table}!\nlocal={}\nref={}",
                rl["rows"],
                rr["rows"]
            );
        }
        let n = rl["rows"].as_array().map_or(0, Vec::len);
        println!("  PASS table parity {acct}::{table}: {n} rows 100% RAW + ABI IDENTICAL!");
        records.push(LiveTestRecord {
            phase: "parity",
            name: format!("table:{acct}::{table}"),
            trx_id: None,
            block_num: None,
            producer: None,
            detail: format!("{n} rows byte-for-byte & ABI-decoded identical vs Spring v1.2.2"),
        });
    }

    for acct in [acct1, acct2] {
        let q = json!({ "account_name": acct.to_string() });
        let (_, al) = rpc_post_raw(&client, &cfg.local_rpc, "/v1/chain/get_account", &q).await?;
        let (_, ar) = rpc_post_raw(&client, &cfg.ref_rpc, "/v1/chain/get_account", &q).await?;
        let ram_l = al["ram_usage"].as_i64().unwrap_or(-1);
        let ram_r = ar["ram_usage"].as_i64().unwrap_or(-2);
        if ram_l != ram_r {
            bail!("RAM USAGE PARITY MISMATCH on {acct}: local={ram_l} vs spring={ram_r}");
        }
        println!("  PASS RAM parity {acct}: ram_usage={ram_l} bytes (EXACT match vs Spring!)");
        records.push(LiveTestRecord {
            phase: "parity",
            name: format!("ram_usage:{acct}"),
            trx_id: None,
            block_num: None,
            producer: None,
            detail: format!("{ram_l} bytes EXACT match vs Spring v1.2.2"),
        });
    }

    // =========================================================================
    // Phase C: 14 Negative Runtime Traps (Both Local Rust AND Spring MUST Reject!)
    // =========================================================================
    let trap_names = [
        "eosio_assert",
        "eosio_assert_code",
        "unreachable",
        "i32_div_zero",
        "i32_div_overflow",
        "i64_div_zero",
        "oob_load",
        "call_indirect_oob",
        "call_indirect_bad_sig",
        "f64_trunc_nan",
        "call_depth_overflow",
        "abort",
        "ram_payer_unauthorized",
        "db_idx_double_nan",
    ];
    for (mode, label) in trap_names.iter().enumerate() {
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&(mode as u32).to_le_bytes());
        data.extend_from_slice(&acct2.as_u64().to_le_bytes());
        let act = Action {
            account: acct1,
            name: Name::from_str("traps")?,
            authorization: vec![PermissionLevel {
                actor: acct1,
                permission: active,
            }],
            data,
        };
        let (_, body) = build_signed_packed_tx_json(
            &client,
            &cfg.local_rpc,
            &sk,
            vec![act],
            vec![],
            vec![],
            60,
        )
        .await?;
        let (sl, rl) =
            rpc_post_raw(&client, &cfg.local_rpc, "/v1/chain/push_transaction", &body).await?;
        let (sr, rr) =
            rpc_post_raw(&client, &cfg.ref_rpc, "/v1/chain/push_transaction", &body).await?;
        if sl < 400 || sr < 400 {
            bail!(
                "NEGATIVE TRAP {mode}:{label} NOT REJECTED BY BOTH! local={sl} ({rl}), spring={sr} ({rr})"
            );
        }
        let el = rl["error"]["name"].as_str().unwrap_or("err");
        let er = rr["error"]["name"].as_str().unwrap_or("err");
        println!("  PASS trap {mode}:{label}: local={sl}({el}) vs spring={sr}({er})");
        records.push(LiveTestRecord {
            phase: "trap",
            name: format!("trap:{mode}:{label}"),
            trx_id: None,
            block_num: None,
            producer: None,
            detail: format!("both rejected: local={sl}({el}) spring={sr}({er})"),
        });
    }

    // =========================================================================
    // Phase D: 6 Invalid-WASM setcode Validation Rejections (Local vs Spring!)
    // =========================================================================
    for bad in build_invalid_wasm_corpus() {
        let act = Action {
            account: eosio,
            name: Name::from_str("setcode")?,
            authorization: vec![PermissionLevel {
                actor: acct1,
                permission: active,
            }],
            data: pack_setcode(acct1, &bad.wasm)?,
        };
        let (_, body) = build_signed_packed_tx_json(
            &client,
            &cfg.local_rpc,
            &sk,
            vec![act],
            vec![],
            vec![],
            60,
        )
        .await?;
        let (sl, rl) =
            rpc_post_raw(&client, &cfg.local_rpc, "/v1/chain/push_transaction", &body).await?;
        let (sr, rr) =
            rpc_post_raw(&client, &cfg.ref_rpc, "/v1/chain/push_transaction", &body).await?;
        if sl < 400 || sr < 400 {
            bail!(
                "INVALID WASM '{}' NOT REJECTED BY BOTH! local={sl} ({rl}), spring={sr} ({rr})",
                bad.name
            );
        }
        let el = rl["error"]["name"].as_str().unwrap_or("err");
        let er = rr["error"]["name"].as_str().unwrap_or("err");
        println!(
            "  PASS invalid_wasm {}: local={sl}({el}) vs spring={sr}({er})",
            bad.name
        );
        records.push(LiveTestRecord {
            phase: "invalid_wasm",
            name: format!("setcode_reject:{}", bad.name),
            trx_id: None,
            block_num: None,
            producer: None,
            detail: format!("both rejected: local={sl}({el}) spring={sr}({er})"),
        });
    }

    Ok(records)
}

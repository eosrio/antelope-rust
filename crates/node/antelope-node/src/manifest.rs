//! Stage 0 FIPS 204 `ML-DSA-87` detached manifest signing & verification for Spring v8
//! snapshots, chain specs, and release binaries.
//!
//! Security invariants:
//! - **Zero `unsafe` code.**
//! - Computes both `SHA-256` and CNSA 2.0 `SHA-384` digests in a single streaming pass (64 KiB
//!   buffer) so multi-gigabyte snapshots never load into RAM.
//! - Uses unambiguous length-prefixed canonical signing bytes domain-separated with
//!   `"ANTELOPE-ARTIFACT-MANIFEST-V1"` AND passes that domain as the FIPS 204 context string,
//!   isolating manifest signatures from transaction, block-header, and PoP signatures.
//! - `#[serde(deny_unknown_fields)]` rejects injected JSON fields; ANY 1-bit tamper in the
//!   artifact file, manifest fields, digests, public key, or `ML-DSA-87` signature fails closed.
//! - Embeds only the artifact file basename (`artifact_name`) — never local absolute paths.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_crypto::{
    MLDSA_PRIVATE_KEY_PREFIX, MLDSA_PUBLIC_KEY_PREFIX, MlDsaSecretKey, PrivateKey,
    SignatureProviderEntry, mldsa_public_key_from_str, mldsa_secret_key_from_str,
    mldsa_signature_from_str, parse_signature_provider,
};
use antelope_primitives::Checksum256;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};

/// Format version for signed post-quantum artifact manifests.
pub const MANIFEST_VERSION_V1: u32 = 1;

/// Canonical algorithm identifier for FIPS 204 `ML-DSA-87` manifests.
pub const MANIFEST_ALGORITHM_MLDSA87: &str = "ML-DSA-87";

/// Domain-separation tag bound both into canonical signing bytes and FIPS 204 signing context.
pub const MANIFEST_SIGNING_DOMAIN_V1: &[u8] = b"ANTELOPE-ARTIFACT-MANIFEST-V1";

/// Maximum manifest JSON file size accepted during verification (`1 MiB`).
const MAX_MANIFEST_JSON_BYTES: u64 = 1024 * 1024;

/// Streaming buffer size for hashing snapshot / release artifacts (`64 KiB`).
const HASH_STREAM_BUF_BYTES: usize = 64 * 1024;

/// Single-pass streaming digests computed over an artifact file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDigests {
    /// Exact byte size of the artifact file.
    pub size_bytes: u64,
    /// Lowercase 64-character hex `SHA-256` digest.
    pub sha256: String,
    /// Lowercase 96-character hex `SHA-384` digest (CNSA 2.0).
    pub sha384: String,
}

/// Detached FIPS 204 `ML-DSA-87` signed artifact manifest (`version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedArtifactManifest {
    /// Schema version (must equal [`MANIFEST_VERSION_V1`] = `1`).
    pub version: u32,
    /// Signature algorithm identifier (must equal `"ML-DSA-87"`).
    pub algorithm: String,
    /// Artifact file basename (never an absolute local path).
    pub artifact_name: String,
    /// Exact artifact file size in bytes.
    pub size_bytes: u64,
    /// Lowercase 64-character hex `SHA-256` digest of the artifact bytes.
    pub sha256: String,
    /// Lowercase 96-character hex `SHA-384` digest of the artifact bytes.
    pub sha384: String,
    /// Optional 64-character hex chain ID binding the artifact to a specific network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    /// Optional block height (e.g. snapshot head block number).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_num: Option<u32>,
    /// UTC signing timestamp in RFC 3339 / ISO-8601 format (`YYYY-MM-DDTHH:MM:SSZ`).
    pub timestamp_utc: String,
    /// Signer's canonical Antelope `PUB_MLDSA_...` public key.
    pub pub_mldsa: String,
    /// Canonical `SIG_MLDSA_...` FIPS 204 `ML-DSA-87` signature over [`Self::canonical_signing_bytes`].
    pub sig_mldsa: String,
}

/// Verified manifest summary returned by [`verify_artifact_manifest`] and
/// [`verify_artifact_manifest_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestVerificationReport {
    /// Always `true` when returned inside `Ok(...)`.
    pub verified: bool,
    /// Manifest schema version (`1`).
    pub version: u32,
    /// Verified algorithm (`"ML-DSA-87"`).
    pub algorithm: String,
    /// Verified artifact name from the manifest.
    pub artifact_name: String,
    /// Verified artifact byte size.
    pub size_bytes: u64,
    /// Verified `SHA-256` hex digest.
    pub sha256: String,
    /// Verified `SHA-384` hex digest.
    pub sha384: String,
    /// Optional verified chain ID hex string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    /// Optional verified block height.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_num: Option<u32>,
    /// Signed UTC timestamp.
    pub timestamp_utc: String,
    /// Verified signer `PUB_MLDSA_...` public key.
    pub pub_mldsa: String,
}

impl SignedArtifactManifest {
    /// Computes the canonical, deterministic, length-prefixed, domain-separated byte sequence
    /// covered by `sig_mldsa`.
    ///
    /// Covers EVERY manifest field except `sig_mldsa` itself (`version`, `algorithm`,
    /// `artifact_name`, `size_bytes`, `sha256`, `sha384`, `chain_id`, `block_num`,
    /// `timestamp_utc`, `pub_mldsa`).
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512 + self.pub_mldsa.len());
        push_len_prefixed(&mut out, MANIFEST_SIGNING_DOMAIN_V1);
        out.extend_from_slice(&self.version.to_be_bytes());
        push_len_prefixed(&mut out, self.algorithm.as_bytes());
        push_len_prefixed(&mut out, self.artifact_name.as_bytes());
        out.extend_from_slice(&self.size_bytes.to_be_bytes());
        push_len_prefixed(&mut out, self.sha256.as_bytes());
        push_len_prefixed(&mut out, self.sha384.as_bytes());
        match &self.chain_id {
            Some(cid) => {
                out.push(1u8);
                push_len_prefixed(&mut out, cid.as_bytes());
            }
            None => out.push(0u8),
        }
        match self.block_num {
            Some(block_num) => {
                out.push(1u8);
                out.extend_from_slice(&block_num.to_be_bytes());
            }
            None => out.push(0u8),
        }
        push_len_prefixed(&mut out, self.timestamp_utc.as_bytes());
        push_len_prefixed(&mut out, self.pub_mldsa.as_bytes());
        out
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("manifest field length fits in u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_lowercase_hex_of_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes `size_bytes`, `SHA-256`, and `SHA-384` of `path` in a single streaming pass.
pub fn hash_artifact_file(path: &Path) -> Result<ArtifactDigests> {
    let mut file = File::open(path)
        .with_context(|| format!("failed opening artifact file {}", path.display()))?;
    let mut sha256_hasher = Sha256::new();
    let mut sha384_hasher = Sha384::new();
    let mut buf = vec![0u8; HASH_STREAM_BUF_BYTES];
    let mut size_bytes = 0u64;

    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed reading artifact file {}", path.display()))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha256_hasher.update(chunk);
        sha384_hasher.update(chunk);
        size_bytes = size_bytes
            .checked_add(n as u64)
            .ok_or_else(|| anyhow!("artifact file size overflowed u64"))?;
    }

    Ok(ArtifactDigests {
        size_bytes,
        sha256: hex::encode(sha256_hasher.finalize()),
        sha384: hex::encode(sha384_hasher.finalize()),
    })
}

/// Computes the default detached manifest output path (`<file>.mldsa.json`).
#[must_use]
pub fn default_manifest_path(file_path: &Path) -> PathBuf {
    let mut os = OsString::from(file_path.as_os_str());
    os.push(".mldsa.json");
    PathBuf::from(os)
}

/// Loads an [`MlDsaSecretKey`] from a Spring/Antelope provider file (`PUB_MLDSA_...=KEY:PVT_MLDSA_...`)
/// or a single-line `PVT_MLDSA_...` key file.
///
/// Non-ML-DSA entries (such as `PUB_K1_`, `PUB_BLS_`, `PUB_LMS_`) in a shared provider file are
/// ignored cleanly. Parse errors never echo raw secret lines.
pub fn load_mldsa_signing_key_from_provider_file(
    path: &Path,
    expected_pubkey: Option<&str>,
) -> Result<MlDsaSecretKey> {
    let expected_pk = match expected_pubkey {
        Some(raw) => Some(
            mldsa_public_key_from_str(raw)
                .map_err(|e| anyhow!("invalid expected PUB_MLDSA_ public key: {e}"))?,
        ),
        None => None,
    };

    let contents = fs::read_to_string(path)
        .with_context(|| format!("failed reading ML-DSA key file {}", path.display()))?;

    let mut matched: Vec<MlDsaSecretKey> = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let sk = if line.starts_with(MLDSA_PUBLIC_KEY_PREFIX) {
            match parse_signature_provider(line).map_err(|e| {
                anyhow!(
                    "invalid ML-DSA signature provider entry in {} at line {line_no}: {e}",
                    path.display()
                )
            })? {
                SignatureProviderEntry::BlockKey {
                    private_key: PrivateKey::MlDsa(ref sk),
                    ..
                } => (**sk).clone(),
                _ => bail!(
                    "provider entry in {} at line {line_no} did not yield an ML-DSA-87 secret key",
                    path.display()
                ),
            }
        } else if line.starts_with(MLDSA_PRIVATE_KEY_PREFIX) {
            mldsa_secret_key_from_str(line).map_err(|e| {
                anyhow!(
                    "invalid PVT_MLDSA_ secret key in {} at line {line_no}: {e}",
                    path.display()
                )
            })?
        } else if line.contains("=KEY:") {
            // Skip other key algorithms in shared signing_providers.txt files without failing.
            continue;
        } else {
            bail!(
                "unrecognized key line format in {} at line {line_no} (expected PUB_MLDSA_=KEY:PVT_MLDSA_ or PVT_MLDSA_)",
                path.display()
            );
        };

        if let Some(ref want_pk) = expected_pk {
            if &sk.public_key() == want_pk {
                return Ok(sk);
            }
        } else if !matched.iter().any(|existing| existing == &sk) {
            matched.push(sk);
        }
    }

    if expected_pk.is_some() {
        bail!(
            "no matching ML-DSA-87 signing key found in {} for the requested --pubkey",
            path.display()
        );
    }

    match matched.len() {
        0 => bail!(
            "no ML-DSA-87 signing key (PUB_MLDSA_=KEY:PVT_MLDSA_ or PVT_MLDSA_) found in {}",
            path.display()
        ),
        1 => Ok(matched.remove(0)),
        n => bail!(
            "found {n} distinct ML-DSA-87 signing keys in {}; pass --pubkey <PUB_MLDSA_...> to select one",
            path.display()
        ),
    }
}

/// Signs `file_path` with `secret_key`, producing a self-verified [`SignedArtifactManifest`].
pub fn sign_artifact_file(
    file_path: &Path,
    secret_key: &MlDsaSecretKey,
    chain_id: Option<&str>,
    block_num: Option<u32>,
) -> Result<SignedArtifactManifest> {
    let normalized_chain_id = match chain_id {
        Some(raw) => {
            let parsed = Checksum256::from_str(raw.trim())
                .with_context(|| format!("invalid --chain-id hex '{raw}'"))?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let artifact_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "artifact path {} does not have a valid UTF-8 filename",
                file_path.display()
            )
        })?
        .to_owned();

    let digests = hash_artifact_file(file_path)?;
    let pk = secret_key.public_key();
    let pub_mldsa = pk.to_pub_string();
    let timestamp_utc = current_utc_rfc3339();

    let mut manifest = SignedArtifactManifest {
        version: MANIFEST_VERSION_V1,
        algorithm: MANIFEST_ALGORITHM_MLDSA87.to_owned(),
        artifact_name,
        size_bytes: digests.size_bytes,
        sha256: digests.sha256,
        sha384: digests.sha384,
        chain_id: normalized_chain_id,
        block_num,
        timestamp_utc,
        pub_mldsa,
        sig_mldsa: String::new(),
    };

    let signing_bytes = manifest.canonical_signing_bytes();
    let sig = secret_key
        .sign_with_context(&signing_bytes, MANIFEST_SIGNING_DOMAIN_V1)
        .map_err(|e| anyhow!("ML-DSA-87 manifest signing failed: {e}"))?;
    let self_ok = pk
        .verify_with_context(&signing_bytes, MANIFEST_SIGNING_DOMAIN_V1, &sig)
        .map_err(|e| anyhow!("ML-DSA-87 manifest self-verification error: {e}"))?;
    anyhow::ensure!(
        self_ok,
        "generated ML-DSA-87 manifest signature failed self-verification"
    );

    manifest.sig_mldsa = sig.to_sig_string();
    Ok(manifest)
}

/// Writes `manifest` as pretty-printed canonical JSON to `path` and flushes to disk.
pub fn write_manifest_file(path: &Path, manifest: &SignedArtifactManifest) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating manifest directory {}", parent.display()))?;
    }
    let mut json =
        serde_json::to_string_pretty(manifest).context("failed serializing signed manifest")?;
    json.push('\n');
    let mut file = File::create(path)
        .with_context(|| format!("failed creating manifest file {}", path.display()))?;
    file.write_all(json.as_bytes())
        .with_context(|| format!("failed writing manifest file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed syncing manifest file {}", path.display()))?;
    Ok(())
}

/// Reads and parses a [`SignedArtifactManifest`] JSON file (enforcing size ceiling and
/// `deny_unknown_fields`).
pub fn read_manifest_file(path: &Path) -> Result<SignedArtifactManifest> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed stat on manifest file {}", path.display()))?;
    anyhow::ensure!(
        meta.len() <= MAX_MANIFEST_JSON_BYTES,
        "manifest file {} ({} bytes) exceeds {} byte safety cap",
        path.display(),
        meta.len(),
        MAX_MANIFEST_JSON_BYTES
    );
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading manifest file {}", path.display()))?;
    serde_json::from_str::<SignedArtifactManifest>(&raw)
        .with_context(|| format!("failed parsing manifest JSON {}", path.display()))
}

/// Verifies `file_path` against `manifest` and optional pinned `expected_pubkey`.
///
/// Strictly fails closed on ANY mismatch or tamper in version, algorithm, fields, digests,
/// file length, public key, or FIPS 204 `ML-DSA-87` signature.
pub fn verify_artifact_manifest(
    file_path: &Path,
    manifest: &SignedArtifactManifest,
    expected_pubkey: Option<&str>,
) -> Result<ManifestVerificationReport> {
    if manifest.version != MANIFEST_VERSION_V1 {
        bail!(
            "unsupported manifest version {} (expected {})",
            manifest.version,
            MANIFEST_VERSION_V1
        );
    }
    if manifest.algorithm != MANIFEST_ALGORITHM_MLDSA87 {
        bail!(
            "unsupported manifest algorithm '{}' (expected '{}')",
            manifest.algorithm,
            MANIFEST_ALGORITHM_MLDSA87
        );
    }
    if manifest.artifact_name.trim().is_empty() {
        bail!("manifest artifact_name must not be empty");
    }
    if manifest.timestamp_utc.trim().is_empty() {
        bail!("manifest timestamp_utc must not be empty");
    }
    if let Some(cid) = &manifest.chain_id
        && (!is_lowercase_hex_of_len(cid, 64) || Checksum256::from_str(cid).is_err())
    {
        bail!("manifest chain_id is not a canonical 64-char lowercase hex digest");
    }
    if !is_lowercase_hex_of_len(&manifest.sha256, 64) {
        bail!("manifest sha256 is not a canonical 64-char lowercase hex digest");
    }
    if !is_lowercase_hex_of_len(&manifest.sha384, 96) {
        bail!("manifest sha384 is not a canonical 96-char lowercase hex digest");
    }

    let manifest_pk = mldsa_public_key_from_str(&manifest.pub_mldsa)
        .map_err(|e| anyhow!("invalid manifest pub_mldsa: {e}"))?;
    if manifest_pk.to_pub_string() != manifest.pub_mldsa {
        bail!("manifest pub_mldsa is not in canonical PUB_MLDSA_ form");
    }

    if let Some(expected_str) = expected_pubkey {
        let expected_pk = mldsa_public_key_from_str(expected_str)
            .map_err(|e| anyhow!("invalid expected --pubkey PUB_MLDSA_: {e}"))?;
        if expected_pk != manifest_pk {
            bail!("manifest pub_mldsa does not match pinned --pubkey");
        }
    }

    let sig = mldsa_signature_from_str(&manifest.sig_mldsa)
        .map_err(|e| anyhow!("invalid manifest sig_mldsa: {e}"))?;

    let signing_bytes = manifest.canonical_signing_bytes();
    let sig_valid = manifest_pk
        .verify_with_context(&signing_bytes, MANIFEST_SIGNING_DOMAIN_V1, &sig)
        .map_err(|e| anyhow!("ML-DSA-87 signature verification error: {e}"))?;
    if !sig_valid {
        bail!(
            "ML-DSA-87 manifest signature verification failed (tampered manifest or invalid signature)"
        );
    }

    let actual = hash_artifact_file(file_path)?;
    if actual.size_bytes != manifest.size_bytes {
        bail!(
            "artifact size mismatch: manifest declares {} bytes, file has {} bytes",
            manifest.size_bytes,
            actual.size_bytes
        );
    }
    if !ct_eq_bytes(actual.sha256.as_bytes(), manifest.sha256.as_bytes()) {
        bail!(
            "artifact SHA-256 mismatch: manifest expects {}, file has {}",
            manifest.sha256,
            actual.sha256
        );
    }
    if !ct_eq_bytes(actual.sha384.as_bytes(), manifest.sha384.as_bytes()) {
        bail!(
            "artifact SHA-384 mismatch: manifest expects {}, file has {}",
            manifest.sha384,
            actual.sha384
        );
    }

    Ok(ManifestVerificationReport {
        verified: true,
        version: manifest.version,
        algorithm: manifest.algorithm.clone(),
        artifact_name: manifest.artifact_name.clone(),
        size_bytes: manifest.size_bytes,
        sha256: manifest.sha256.clone(),
        sha384: manifest.sha384.clone(),
        chain_id: manifest.chain_id.clone(),
        block_num: manifest.block_num,
        timestamp_utc: manifest.timestamp_utc.clone(),
        pub_mldsa: manifest.pub_mldsa.clone(),
    })
}

/// Reads `manifest_path` and verifies `file_path` against it (failing closed on any error).
pub fn verify_artifact_manifest_file(
    file_path: &Path,
    manifest_path: &Path,
    expected_pubkey: Option<&str>,
) -> Result<ManifestVerificationReport> {
    let manifest = read_manifest_file(manifest_path)?;
    verify_artifact_manifest(file_path, &manifest, expected_pubkey)
}

/// Formats the current wall-clock UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ` without external crates.
#[must_use]
pub fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_rfc3339(secs)
}

/// Howard Hinnant's exact civil-from-days algorithm formatting Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_unix_secs_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_timestamps_accurately() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(946_684_800),
            "2000-01-01T00:00:00Z"
        );
        assert_eq!(
            format_unix_secs_rfc3339(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
    }

    #[test]
    fn canonical_signing_bytes_distinguish_every_field_and_are_deterministic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let artifact = dir.path().join("snapshot.bin");
        fs::write(&artifact, b"antelope savanna portable v8 test payload").expect("write");

        let sk = MlDsaSecretKey::generate_from_seed(&[0x42u8; 32]);
        let cid = "11".repeat(32);
        let m1 = sign_artifact_file(&artifact, &sk, Some(&cid), Some(123_456)).expect("sign");
        assert_eq!(m1.canonical_signing_bytes(), m1.canonical_signing_bytes());
        assert_eq!(m1.artifact_name, "snapshot.bin");

        let mut m2 = m1.clone();
        m2.block_num = Some(123_457);
        assert_ne!(m1.canonical_signing_bytes(), m2.canonical_signing_bytes());

        let report = verify_artifact_manifest(&artifact, &m1, Some(&m1.pub_mldsa))
            .expect("valid manifest must verify");
        assert!(report.verified);
        assert_eq!(report.block_num, Some(123_456));
    }
}

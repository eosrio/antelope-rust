//! Cryptographic order-independent multiset hashing (`LtHash256`) and canonical
//! logical key/value formatting for all 25 Spring v8 snapshot sections.

use antelope_primitives::Name;
use sha2::{Digest, Sha256};

use crate::SnapshotSection;

/// Number of deterministic key-hash buckets tracked per section for bounded-RAM
/// Pass 2 mismatch pinpointing (256 buckets => Pass 2 only buffers ~1/256th of
/// a mismatched section per selected bucket).
pub const NUM_BUCKETS: usize = 256;

const ROW_DOMAIN_TAG: &[u8] = b"antelope-snapshot-row-v1";
const ROOT_DOMAIN_TAG: &[u8] = b"antelope-snapshot-root-v1";

/// 256-bit additive multiset hash (`mod 2^256`, little-endian 4 x `u64`).
///
/// Forms an abelian group under addition modulo `2^256`:
/// - Completely independent of row insertion / iteration order (`A + B == B + A`).
/// - Preserves row multiplicities (`A + A = 2A != 0`), unlike XOR-only hashes.
/// - Combining full `SHA-256` per-row digests provides 256-bit collision resistance
///   against any 1-bit flip, row insertion, row deletion, or row duplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LtHash256([u64; 4]);

impl LtHash256 {
    /// Zero identity element.
    pub const ZERO: Self = Self([0; 4]);

    /// Adds a 32-byte digest into the accumulator modulo `2^256`.
    #[inline]
    pub fn add_digest(&mut self, digest: [u8; 32]) {
        let mut carry = 0u128;
        let (chunks, _) = digest.as_chunks::<8>();
        for (slot, chunk) in self.0.iter_mut().zip(chunks) {
            let lane = u64::from_le_bytes(*chunk);
            let sum = u128::from(*slot) + u128::from(lane) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
    }

    /// Serializes the accumulator to 32 little-endian bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<8>();
        for (chunk, &lane) in chunks.iter_mut().zip(self.0.iter()) {
            *chunk = lane.to_le_bytes();
        }
        out
    }
}

/// Deterministic 256-way bucket selector over canonical key bytes.
///
/// Security does not rely on this hash (each row commitment is full `SHA-256`);
/// it strictly partitions keys into 256 buckets so Pass 2 pinpoint diffing only
/// loads a small fraction of any mismatched large table.
#[inline]
#[must_use]
pub fn key_bucket(key: &[u8]) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ((hash ^ (hash >> 32)) as usize) & (NUM_BUCKETS - 1)
}

/// Stable 1-byte domain tag per [`SnapshotSection`].
#[inline]
#[must_use]
pub const fn section_tag(section: SnapshotSection) -> u8 {
    match section {
        SnapshotSection::ChainSnapshotHeader => 0,
        SnapshotSection::BlockState => 1,
        SnapshotSection::Account => 2,
        SnapshotSection::AccountMetadata => 3,
        SnapshotSection::AccountRamCorrection => 4,
        SnapshotSection::GlobalProperty => 5,
        SnapshotSection::ProtocolState => 6,
        SnapshotSection::DynamicGlobalProperty => 7,
        SnapshotSection::BlockSummary => 8,
        SnapshotSection::Transaction => 9,
        SnapshotSection::GeneratedTransaction => 10,
        SnapshotSection::TableId => 11,
        SnapshotSection::Code => 12,
        SnapshotSection::KeyValue => 13,
        SnapshotSection::Index64 => 14,
        SnapshotSection::Index128 => 15,
        SnapshotSection::Index256 => 16,
        SnapshotSection::IndexDouble => 17,
        SnapshotSection::IndexLongDouble => 18,
        SnapshotSection::Permission => 19,
        SnapshotSection::PermissionLink => 20,
        SnapshotSection::ResourceLimits => 21,
        SnapshotSection::ResourceUsage => 22,
        SnapshotSection::ResourceLimitsState => 23,
        SnapshotSection::ResourceLimitsConfig => 24,
    }
}

/// Computes the canonical `SHA-256` commitment for one logical `(key, value)` row.
#[inline]
#[must_use]
pub fn row_digest(section: SnapshotSection, key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ROW_DOMAIN_TAG);
    hasher.update([section_tag(section)]);
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key);
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
    hasher.finalize().into()
}

/// Computes the canonical `SHA-256` commitment for one row whose value is streamed
/// directly into the hasher (avoids copying multi-megabyte WASM blobs).
#[inline]
#[must_use]
pub fn row_digest_streaming(
    section: SnapshotSection,
    key: &[u8],
    value_len: u64,
    feed_value: impl FnOnce(&mut Sha256),
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ROW_DOMAIN_TAG);
    hasher.update([section_tag(section)]);
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key);
    hasher.update(value_len.to_le_bytes());
    feed_value(&mut hasher);
    hasher.finalize().into()
}

/// Constant-memory (~10.3 KiB) streaming accumulator for one snapshot section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionAccumulator {
    /// Logical data row count (excludes chunk-framing headers on contract tables).
    pub row_count: u64,
    /// Uninitialized all-zero slot count (used for `block_summary_object` normalization).
    pub zero_rows: u64,
    /// Order-independent 256-bit additive multiset hash across all rows in this section.
    pub total_hash: LtHash256,
    /// Per-bucket row counts.
    pub bucket_counts: [u64; NUM_BUCKETS],
    /// Per-bucket additive multiset hashes.
    pub bucket_hashes: [LtHash256; NUM_BUCKETS],
    /// Count of trailing extension bytes (e.g. fork-specific singleton extension fields).
    pub trailing_bytes_len: u64,
    /// `SHA-256` of trailing extension bytes when `trailing_bytes_len > 0`.
    pub trailing_bytes_sha256: Option<[u8; 32]>,
}

impl Default for SectionAccumulator {
    fn default() -> Self {
        Self {
            row_count: 0,
            zero_rows: 0,
            total_hash: LtHash256::ZERO,
            bucket_counts: [0u64; NUM_BUCKETS],
            bucket_hashes: [LtHash256::ZERO; NUM_BUCKETS],
            trailing_bytes_len: 0,
            trailing_bytes_sha256: None,
        }
    }
}

impl SectionAccumulator {
    /// Records one logical row into both the global accumulator and its key bucket.
    #[inline]
    pub fn record_row(&mut self, section: SnapshotSection, key: &[u8], value: &[u8]) {
        let digest = row_digest(section, key, value);
        self.record_digest(key, digest);
    }

    /// Records a pre-hashed row digest into both the global accumulator and its key bucket.
    #[inline]
    pub fn record_digest(&mut self, key: &[u8], digest: [u8; 32]) {
        let b = key_bucket(key);
        self.row_count += 1;
        self.total_hash.add_digest(digest);
        self.bucket_counts[b] += 1;
        self.bucket_hashes[b].add_digest(digest);
    }

    /// Records an all-zero uninitialized `block_summary_object` slot.
    #[inline]
    pub fn record_zero_row(&mut self) {
        self.row_count += 1;
        self.zero_rows += 1;
    }

    /// Records trailing fork-extension bytes captured at the end of this section.
    pub fn record_trailing_bytes(&mut self, len: u64, sha256: [u8; 32]) {
        self.trailing_bytes_len = len;
        self.trailing_bytes_sha256 = Some(sha256);
    }

    /// Returns `true` if `self` and `other` have identical counts, hashes, buckets,
    /// and trailing extension digests.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.row_count == other.row_count
            && self.zero_rows == other.zero_rows
            && self.total_hash == other.total_hash
            && self.trailing_bytes_len == other.trailing_bytes_len
            && self.trailing_bytes_sha256 == other.trailing_bytes_sha256
            && self.bucket_counts == other.bucket_counts
            && self.bucket_hashes == other.bucket_hashes
    }

    /// Returns `true` if trailing extension bytes differ between `self` and `other`.
    #[must_use]
    pub fn trailing_bytes_differ(&self, other: &Self) -> bool {
        self.trailing_bytes_len != other.trailing_bytes_len
            || self.trailing_bytes_sha256 != other.trailing_bytes_sha256
    }

    /// Returns every bucket index `0..NUM_BUCKETS` whose count or hash differs.
    #[must_use]
    pub fn differing_buckets(&self, other: &Self) -> Vec<usize> {
        let mut out = Vec::new();
        for b in 0..NUM_BUCKETS {
            if self.bucket_counts[b] != other.bucket_counts[b]
                || self.bucket_hashes[b] != other.bucket_hashes[b]
            {
                out.push(b);
            }
        }
        out
    }

    /// Produces a deterministic 32-byte commitment for this entire section
    /// (combining row count, zero rows, multiset hash, and trailing bytes digest).
    #[must_use]
    pub fn section_commitment(&self, section: SnapshotSection) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"antelope-snapshot-section-v1");
        h.update([section_tag(section)]);
        h.update(self.row_count.to_le_bytes());
        h.update(self.zero_rows.to_le_bytes());
        h.update(self.total_hash.to_bytes());
        h.update(self.trailing_bytes_len.to_le_bytes());
        if let Some(t) = self.trailing_bytes_sha256 {
            h.update([1u8]);
            h.update(t);
        } else {
            h.update([0u8]);
        }
        h.finalize().into()
    }
}

/// Computes the canonical snapshot root hash across all present standard sections
/// (in canonical [`SnapshotSection::ALL`] order) and all sorted unknown sections.
#[must_use]
pub fn compute_canonical_root_hash(
    version: u32,
    sections: &[(SnapshotSection, [u8; 32])],
    unknowns: &[(String, u64, u64, [u8; 32])],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ROOT_DOMAIN_TAG);
    h.update(version.to_le_bytes());
    h.update((sections.len() as u32).to_le_bytes());
    for (sec, commitment) in sections {
        h.update([section_tag(*sec)]);
        h.update(commitment);
    }
    h.update((unknowns.len() as u32).to_le_bytes());
    for (name, rows, payload_len, digest) in unknowns {
        h.update((name.len() as u32).to_le_bytes());
        h.update(name.as_bytes());
        h.update(rows.to_le_bytes());
        h.update(payload_len.to_le_bytes());
        h.update(digest);
    }
    h.finalize().into()
}

/// Formats an Antelope `u64` name cleanly (`"eosio.token"`, or `"<empty>"` for 0).
#[must_use]
pub fn format_name(raw: u64) -> String {
    if raw == 0 {
        "<empty>".to_owned()
    } else {
        Name::from_raw(raw).to_string()
    }
}

/// Formats a contract table `scope` (`u64`): uses EOSIO name display if it is
/// a clean base32 name, or includes raw hex when arbitrary numeric/symbol bits are set.
#[must_use]
pub fn format_scope(raw: u64) -> String {
    if raw == 0 {
        return "<empty>".to_owned();
    }
    let name = Name::from_raw(raw);
    let s = name.to_string();
    if Name::from_str_raw_eq(&s, raw) {
        s
    } else {
        format!("{s} (0x{raw:016x})")
    }
}

trait NameRoundTripExt {
    fn from_str_raw_eq(s: &str, raw: u64) -> bool;
}

impl NameRoundTripExt for Name {
    fn from_str_raw_eq(s: &str, raw: u64) -> bool {
        s.parse::<Name>().is_ok_and(|n| n.as_u64() == raw)
    }
}

fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Formats a canonical encoded key back into a human-readable logical identifier
/// for diff reporting.
#[must_use]
pub fn format_logical_key(
    section: SnapshotSection,
    key: &[u8],
    normalize_by_id_order: bool,
) -> String {
    let (prefix, inner) = if !normalize_by_id_order
        && !matches!(
            section,
            SnapshotSection::ChainSnapshotHeader
                | SnapshotSection::BlockState
                | SnapshotSection::GlobalProperty
                | SnapshotSection::ProtocolState
                | SnapshotSection::DynamicGlobalProperty
                | SnapshotSection::ResourceLimitsState
                | SnapshotSection::ResourceLimitsConfig
        )
        && key.len() >= 8
    {
        let ord = u64::from_be_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        (format!("[row#{ord}] "), &key[8..])
    } else {
        (String::new(), key)
    };

    let body = match section {
        SnapshotSection::ChainSnapshotHeader
        | SnapshotSection::BlockState
        | SnapshotSection::GlobalProperty
        | SnapshotSection::ProtocolState
        | SnapshotSection::DynamicGlobalProperty
        | SnapshotSection::ResourceLimitsState
        | SnapshotSection::ResourceLimitsConfig => "singleton".to_owned(),

        SnapshotSection::Account
        | SnapshotSection::AccountMetadata
        | SnapshotSection::AccountRamCorrection
        | SnapshotSection::ResourceLimits
        | SnapshotSection::ResourceUsage => {
            if inner.len() == 8 {
                format!("account={}", format_name(read_u64_le(inner)))
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::BlockSummary => {
            if inner.len() == 2 {
                let slot = u16::from_be_bytes([inner[0], inner[1]]);
                format!("slot={slot}")
            } else if inner.len() == 8 {
                let idx = u64::from_be_bytes([
                    inner[0], inner[1], inner[2], inner[3], inner[4], inner[5], inner[6], inner[7],
                ]);
                format!("slot={idx}")
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::Transaction | SnapshotSection::GeneratedTransaction => {
            format!("trx_id={}", hex::encode(inner))
        }

        SnapshotSection::TableId => {
            if inner.len() == 24 {
                let code = read_u64_le(&inner[0..8]);
                let scope = read_u64_le(&inner[8..16]);
                let table = read_u64_le(&inner[16..24]);
                format!(
                    "table(code={}, scope={}, table={})",
                    format_name(code),
                    format_scope(scope),
                    format_name(table)
                )
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::Code => {
            if inner.len() == 34 {
                format!(
                    "code(hash={}, vm={}.{})",
                    hex::encode(&inner[0..32]),
                    inner[32],
                    inner[33]
                )
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::KeyValue
        | SnapshotSection::Index64
        | SnapshotSection::Index128
        | SnapshotSection::Index256
        | SnapshotSection::IndexDouble
        | SnapshotSection::IndexLongDouble => {
            if inner.len() == 32 {
                let code = read_u64_le(&inner[0..8]);
                let scope = read_u64_le(&inner[8..16]);
                let table = read_u64_le(&inner[16..24]);
                let pk = read_u64_le(&inner[24..32]);
                format!(
                    "table(code={}, scope={}, table={}) pk={pk}",
                    format_name(code),
                    format_scope(scope),
                    format_name(table)
                )
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::Permission => {
            if inner.len() == 16 {
                let owner = read_u64_le(&inner[0..8]);
                let name = read_u64_le(&inner[8..16]);
                if owner == 0 && name == 0 {
                    "<reserved:0>".to_owned()
                } else {
                    format!("{}@{}", format_name(owner), format_name(name))
                }
            } else {
                hex::encode(inner)
            }
        }

        SnapshotSection::PermissionLink => {
            if inner.len() == 24 {
                let account = read_u64_le(&inner[0..8]);
                let code = read_u64_le(&inner[8..16]);
                let action = read_u64_le(&inner[16..24]);
                format!(
                    "link(account={}, code={}, action={})",
                    format_name(account),
                    format_name(code),
                    format_name(action)
                )
            } else {
                hex::encode(inner)
            }
        }
    };

    format!("{prefix}{body}")
}

/// Finds the first byte offset where two slices diverge, or `None` if equal.
#[must_use]
pub fn first_diff_offset(a: &[u8], b: &[u8]) -> Option<usize> {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            return Some(i);
        }
    }
    if a.len() != b.len() {
        Some(min_len)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lthash256_is_commutative_associative_and_does_not_cancel_duplicates() {
        let a = [0xffu8; 32];
        let mut b = [0u8; 32];
        b[0] = 0x05;
        b[7] = 0x80;
        b[16] = 0xfe;
        let c = [0x42u8; 32];

        let mut ab_c = LtHash256::ZERO;
        ab_c.add_digest(a);
        ab_c.add_digest(b);
        ab_c.add_digest(c);

        let mut c_ba = LtHash256::ZERO;
        c_ba.add_digest(c);
        c_ba.add_digest(b);
        c_ba.add_digest(a);

        assert_eq!(ab_c, c_ba);

        let mut dup = LtHash256::ZERO;
        dup.add_digest(c);
        dup.add_digest(c);
        assert_ne!(dup, LtHash256::ZERO);
    }
}

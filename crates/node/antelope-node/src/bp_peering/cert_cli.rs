//! Offline certificate issuance. Only public certificate bytes leave the signing process.
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use antelope_primitives::{Checksum256, FcEncode, Name};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};

use super::auth::{DAY_MS, SentryPeeringCert, SigningKey, parse_sentry_public};

#[derive(Debug, Subcommand)]
pub enum BpPeeringCommand {
    /// Sign a disposable peering public key with this producer's offline authority keys.
    SignCert(SignCertArgs),
}

#[derive(Debug, Args)]
pub struct SignCertArgs {
    /// Full 32-byte chain ID, in hexadecimal.
    #[arg(long)]
    chain_id: Checksum256,
    /// Active producer account that delegates its peering identity.
    #[arg(long)]
    producer: Name,
    /// Disposable PUB_K1_, PUB_R1_ or PUB_ED_ key generated on the sentry.
    #[arg(long)]
    sentry_pubkey: String,
    /// Monotonic nonzero sequence for this producer's new certificate.
    #[arg(long)]
    cert_seq: u64,
    /// Reject this producer's certificates with sequence numbers below this floor.
    #[arg(long, default_value_t = 0)]
    revoked_before_seq: u64,
    /// Validity in UTC days, measured from issuance.
    #[arg(long,default_value_t=90,value_parser=clap::value_parser!(u16).range(1..=365))]
    valid_days: u16,
    /// Offline key file, repeat once per distinct key needed to satisfy the active threshold.
    /// Accepts one private key or one keygen provider entry per file.
    #[arg(long, required = true, value_name = "PATH")]
    issuer_key_file: Vec<PathBuf>,
    /// Destination for the binary FC certificate; must be a new file.
    #[arg(long)]
    out: PathBuf,
}

impl BpPeeringCommand {
    pub fn run(self) -> Result<()> {
        let Self::SignCert(args) = self;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_millis()
            .try_into()?;
        args.write_cert(now)
    }
}

impl SignCertArgs {
    fn write_cert(self, now: u64) -> Result<()> {
        ensure!(
            !self.issuer_key_file.is_empty() && self.issuer_key_file.len() <= 8,
            "certificate requires one to eight signing keys"
        );
        let pk = parse_sentry_public(&self.sentry_pubkey)?;
        let mut keys = BTreeMap::new();
        for path in &self.issuer_key_file {
            let key = SigningKey::load(path)?;
            ensure!(
                keys.insert(key.public_key(), key).is_none(),
                "duplicate issuer key"
            );
        }
        let mut cert = SentryPeeringCert {
            version: 1,
            chain_id_prefix: self.chain_id.as_bytes()[..8].try_into()?,
            producer: self.producer,
            sentry_peering_pubkey: pk,
            not_before_ms: now,
            not_after_ms: now
                .checked_add(u64::from(self.valid_days) * DAY_MS)
                .context("certificate expiration overflow")?,
            cert_seq: self.cert_seq,
            revoked_before_seq: self.revoked_before_seq,
            issuer_kind: if keys.len() == 1 { 0 } else { 3 },
            signatures: vec![],
        };
        let digest = cert.digest(&self.chain_id)?;
        cert.signatures = keys
            .values()
            .map(|key| key.sign(&digest))
            .collect::<Result<_>>()?;
        let bytes = cert.to_fc_bytes()?;
        let dir = self
            .out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&self.out)
            .with_context(|| format!("writing new certificate {}", self.out.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bp_peering::auth::SentryIdentity;
    use antelope_crypto::{PrivateKey, format_public_key};
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
        ProducerAuthoritySchedule,
    };

    #[test]
    fn offline_cert_and_provider_file_round_trip_without_overwriting_output() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = PrivateKey::from_k1_bytes([0x24; 32]).unwrap();
        let sentry = PrivateKey::from_r1_bytes([0x41; 32]).unwrap();
        let issuer_file = dir.path().join("issuer");
        let key_file = dir.path().join("sentry");
        let out = dir.path().join("cert");
        let public = format_public_key(&sentry.public_key()).unwrap();
        std::fs::write(&issuer_file, issuer.to_pvt_string()).unwrap();
        std::fs::write(
            &key_file,
            format!("# test provider\n{public}=KEY:{}\n", sentry.to_pvt_string()),
        )
        .unwrap();
        let chain = Checksum256([2; 32]);
        let args = || SignCertArgs {
            chain_id: chain,
            producer: Name(7),
            sentry_pubkey: public.clone(),
            cert_seq: 1,
            revoked_before_seq: 0,
            valid_days: 2,
            issuer_key_file: vec![issuer_file.clone()],
            out: out.clone(),
        };
        args().write_cert(1000).unwrap();
        assert!(args().write_cert(2000).is_err());
        let id = SentryIdentity::load(&out, &key_file).unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: Name(7),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: issuer.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        };
        id.sign(&chain)
            .unwrap()
            .verify(Name(7), &chain, &chain, &active, 1000, 0)
            .unwrap();
        assert_eq!(id.cert().not_before_ms, 1000);
        assert_eq!(id.cert().issuer_kind, 0);
        assert!(!format!("{id:?}").contains(&sentry.to_pvt_string()));
        assert!(SentryIdentity::load(&out, &issuer_file).is_err());
        std::fs::write(&key_file, "synthetic-sensitive-parser-input").unwrap();
        let err = SentryIdentity::load(&out, &key_file)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("synthetic-sensitive-parser-input"));
    }
}

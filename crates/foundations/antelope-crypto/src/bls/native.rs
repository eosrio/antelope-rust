use std::sync::LazyLock;

use bls12_381::{G1Affine, G2Affine};
use blst::blst_fp12;
use blst::min_pk::{PublicKey, Signature};

static GENERATOR: LazyLock<PublicKey> = LazyLock::new(|| {
    PublicKey::deserialize(&G1Affine::generator().to_uncompressed())
        .expect("BLS12-381 G1 generator")
});

#[derive(Debug, Clone)]
pub(super) struct PreparedG2(Signature);

impl From<G2Affine> for PreparedG2 {
    fn from(point: G2Affine) -> Self {
        let hashed = Signature::deserialize(&point.to_uncompressed())
            .expect("BLS12-381 hash-to-curve output");
        Self(hashed)
    }
}

pub(super) fn verify_prepared_points(
    pk: &G1Affine,
    sig: &G2Affine,
    message: Option<&PreparedG2>,
) -> bool {
    // The caller already applied the Spring wire decoder. blst takes IETF affine bytes;
    // its validation checks subgroup membership without altering wire error semantics.
    let sig_is_identity = bool::from(sig.is_identity());
    if bool::from(pk.is_identity()) {
        // Spring skips the key/message pair, so only the identity signature can verify.
        return sig_is_identity;
    }
    let Ok(pk) = PublicKey::key_validate(&pk.to_uncompressed()) else {
        return false;
    };
    let Some(message) = message else {
        return sig_is_identity;
    };
    let Ok(sig) = Signature::sig_validate(&sig.to_uncompressed(), true) else {
        return false;
    };

    // e(G1, sig) == e(pk, H(message)), with one final exponentiation and no thread pool.
    let lhs = blst_fp12::miller_loop((&sig).into(), (&*GENERATOR).into());
    let rhs = blst_fp12::miller_loop((&message.0).into(), (&pk).into());
    blst_fp12::finalverify(&lhs, &rhs)
}

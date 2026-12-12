//! Deterministic Ed25519 batch verification over the ModernCryptoV2 wire buffers.
//! All inputs are public. No randomness, native backend or platform byte order
//! enters the transcript.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::{IsIdentity, VartimeMultiscalarMul},
};
use sha2::{Digest, Sha512};

use crate::verify_ed25519;

pub const MAX_BATCH_ITEMS: usize = 128;
pub const MAX_BATCH_BYTES: usize = 256 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

fn transcript(n: u32, pubs: &[u8], sigs: &[u8], lens: &[u8], msgs: &[u8]) -> [u8; 64] {
    Sha512::new()
        .chain_update(b"antelope:ed25519_verify_batch:v1")
        .chain_update(n.to_le_bytes())
        .chain_update(pubs)
        .chain_update(sigs)
        .chain_update(lens)
        .chain_update(msgs)
        .finalize()
        .into()
}

fn weight(seed: &[u8; 64], i: u32) -> Scalar {
    let digest = Sha512::new()
        .chain_update(seed)
        .chain_update(i.to_le_bytes())
        .finalize();
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    Scalar::from(u128::from_le_bytes(low) | 1)
}

// Require canonical encodings before a mixed-order item can reach the
// single verifier. The deployed single verifier's public-key parser is looser.
fn signature_point(bytes: [u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(bytes)
        .decompress_rfc8032()
        .filter(|p| !p.is_small_order())
}

/// Verify a concatenated batch with LE u32 message lengths. Invalid batches
/// return false. A deadline failure propagates distinctly from signature failure.
pub fn verify_ed25519_batch<E>(
    msgs: &[u8],
    lens: &[u8],
    sigs: &[u8],
    pubs: &[u8],
    mut checktime: impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    let (lengths, tail) = lens.as_chunks::<4>();
    let n = lengths.len();
    if !tail.is_empty()
        || !(1..=MAX_BATCH_ITEMS).contains(&n)
        || msgs.len() > MAX_BATCH_BYTES
        || sigs.len() != 64 * n
        || pubs.len() != 32 * n
    {
        return Ok(false);
    }
    // Validate the entire framing before hashing or doing curve work. The
    // bounded running sum cannot overflow even on wasm32.
    let mut total = 0;
    for len in lengths {
        let size = u32::from_le_bytes(*len) as usize;
        if size > MAX_MESSAGE_BYTES {
            return Ok(false);
        }
        total += size;
    }
    if total != msgs.len() {
        return Ok(false);
    }

    let seed = transcript(n as u32, pubs, sigs, lens, msgs);
    let mut points = Vec::with_capacity(2 * n + 1);
    let mut scalars = Vec::with_capacity(2 * n + 1);
    let mut base = Scalar::ZERO;
    let mut remaining = msgs;
    for (i, ((len, pk), sig)) in lengths
        .iter()
        .zip(pubs.as_chunks::<32>().0.iter())
        .zip(sigs.as_chunks::<64>().0.iter())
        .enumerate()
    {
        checktime()?;
        let (msg, rest) = remaining.split_at(u32::from_le_bytes(*len) as usize);
        remaining = rest;
        let (r_bytes, s_bytes) = sig.split_at(32);
        let Some(s) =
            Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes.try_into().unwrap()))
        else {
            return Ok(false);
        };
        let Some(r) = signature_point(r_bytes.try_into().unwrap()) else {
            return Ok(false);
        };
        let Some(a) = signature_point(*pk) else {
            return Ok(false);
        };
        // Strict single verification compares the compressed R and hashes
        // the original public key bytes. Mixed-order points cannot safely be
        // combined with coefficients reduced modulo L. Check those items
        // separately with the *same* strict verifier as env.ed25519_verify.
        if !a.is_torsion_free() || !r.is_torsion_free() {
            if !verify_ed25519(pk, msg, sig).unwrap_or(false) {
                return Ok(false);
            }
            continue;
        }
        let hash: [u8; 64] = Sha512::new()
            .chain_update(r_bytes)
            .chain_update(pk)
            .chain_update(msg)
            .finalize()
            .into();
        let k = Scalar::from_bytes_mod_order_wide(&hash);
        let z = weight(&seed, i as u32);
        base += z * s;
        scalars.extend([-z, -(z * k)]);
        points.extend([r, a]);
    }
    checktime()?;
    // Sum_i z_i (s_i B - R_i - H(R_i || A_i || M_i) A_i) == 0.
    scalars.push(base);
    points.push(ED25519_BASEPOINT_POINT);
    Ok(EdwardsPoint::vartime_multiscalar_mul(scalars, points).is_identity())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 §7.1, vectors 1 and 2 (empty message followed by 0x72).
    const PUBS: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const SIGS: &str = concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    const LENS: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

    fn verify(msgs: &[u8], lens: &[u8], sigs: &[u8], pubs: &[u8]) -> bool {
        verify_ed25519_batch(msgs, lens, sigs, pubs, || Ok::<_, ()>(())).unwrap()
    }

    #[test]
    fn rfc8032_transcript_and_counter_weights() {
        let pubs = hex::decode(PUBS).unwrap();
        let sigs = hex::decode(SIGS).unwrap();
        // Fixed with an independent hashlib.sha512 implementation.
        let seed = transcript(2, &pubs, &sigs, &LENS, b"r");
        assert_eq!(
            hex::encode(seed),
            "6f3a1051ac7be7330668b349a4a544eb3375a9be3a1f17584e1e28e9cea5fd99265054f9f06651ae44bb8af11612c2282e6b11b6a7ecbab3d1cdf59fe19fcf34"
        );
        assert_eq!(
            weight(&seed, 0),
            Scalar::from(0x783922a1becc54e1c87f22b1b2004099_u128)
        );
        assert_eq!(
            weight(&seed, 1),
            Scalar::from(0xe28a7a15cb527d95dd0f3a37db8c8b35_u128)
        );
        assert!(verify(b"r", &LENS, &sigs, &pubs));
        assert!(!verify(b"s", &LENS, &sigs, &pubs));
        assert!(!verify(b"r", &[1, 0, 0, 0, 0, 0, 0, 0], &sigs, &pubs));
        let mut calls = 0;
        assert_eq!(
            verify_ed25519_batch(b"r", &LENS, &sigs, &pubs, || {
                calls += 1;
                if calls == 2 { Err("deadline") } else { Ok(()) }
            }),
            Err("deadline")
        );
    }

    #[test]
    fn noncanonical_public_key_is_rejected_before_single_verifier_fallback() {
        // y = p + 3 decodes to y = 3 with permissive field reduction. This
        // point is not small-order, so that check alone cannot distinguish it.
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xf0;
        noncanonical[31] = 0x7f;
        let point = CompressedEdwardsY(noncanonical).decompress().unwrap();
        assert!(!point.is_small_order());
        assert!(signature_point(point.compress().to_bytes()).is_some());
        assert!(signature_point(noncanonical).is_none());
        assert!(!verify(
            &[],
            &[0; 4],
            &hex::decode(&SIGS[..128]).unwrap(),
            &noncanonical
        ));
    }

    #[test]
    fn strict_parity_includes_each_batch_position() {
        let pubs = hex::decode(PUBS).unwrap();
        let sigs = hex::decode(SIGS).unwrap();
        for (i, msg) in [b"".as_slice(), b"r"].into_iter().enumerate() {
            for case in 0..7 {
                let (mut keys, mut signatures) = (pubs.clone(), sigs.clone());
                let pk = &mut keys[32 * i..32 * i + 32];
                let sig = &mut signatures[64 * i..64 * i + 64];
                match case {
                    0 => pk.fill(0),
                    1 => sig[..32].fill(0),
                    2 => sig[32..].fill(255),
                    3 => sig[32] ^= 1,
                    4 => sig[..32].fill(255),
                    5 => pk.fill(255),
                    _ => {
                        let point = CompressedEdwardsY(pk[..].try_into().unwrap())
                            .decompress()
                            .unwrap();
                        pk.copy_from_slice(
                            &(point + curve25519_dalek::constants::EIGHT_TORSION[1])
                                .compress()
                                .to_bytes(),
                        );
                    }
                }
                let single = verify_ed25519(pk, msg, sig).unwrap_or(false);
                assert!(!single);
                assert_eq!(
                    verify(b"r", &LENS, &signatures, &keys),
                    single,
                    "item {i} case {case}"
                );
            }
        }
    }

    #[test]
    fn exact_count_and_message_limits() {
        use ed25519_dalek::{Signer, SigningKey};
        let pk = hex::decode(&PUBS[..64]).unwrap();
        let sig = hex::decode(&SIGS[..128]).unwrap();
        assert!(!verify(&[], &[], &[], &[]));
        for n in [1, 128, 129] {
            assert_eq!(
                verify(&[], &vec![0; n * 4], &sig.repeat(n), &pk.repeat(n)),
                n <= 128
            );
        }
        for lens in [&[0; 3][..], &[0; 5], &[255; 4], &[1, 0, 0, 0]] {
            assert!(!verify(&[], lens, &sig, &pk));
        }
        assert!(!verify(&[42], &[0; 4], &sig, &pk));
        assert!(!verify(&[], &[0; 4], &sig[..63], &pk));
        assert!(!verify(&[], &[0; 4], &sig, &pk[..31]));
        let key = SigningKey::from_bytes(&[7; 32]);
        let pk = key.verifying_key().to_bytes();
        // All signatures here are valid, including the over-limit cases.
        for (len, n, ok) in [(65536usize, 4, true), (65537, 1, false), (65536, 5, false)] {
            let msg = vec![42; len];
            let sig = key.sign(&msg).to_bytes();
            assert!(verify_ed25519(&pk, &msg, &sig).unwrap());
            assert_eq!(
                verify(
                    &msg.repeat(n),
                    &(len as u32).to_le_bytes().repeat(n),
                    &sig.repeat(n),
                    &pk.repeat(n)
                ),
                ok
            );
        }
    }
}

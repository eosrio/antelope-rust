//! Track P1 Wave 1 CNSA 2.0 Post-Quantum Cryptography & Wire Types Verification Suite.
//!
//! Covers:
//! 1. FIPS 204 `ML-DSA-87`: deterministic/random keygen, sign/verify, tampering, context-isolated
//!    Proof-of-Possession, Base58+SHA-256 `PUB_MLDSA_`/`PVT_MLDSA_`/`SIG_MLDSA_` codecs, redacted
//!    `Debug`, `DefaultCryptoBackend`, `LocalKeyStore` + WTMsig hybrid `K1 + ML-DSA-87` & 2-of-3 PQ.
//! 2. RFC 8554 / SP 800-208 `LMS` (`W4` & `W8`, `H5..=H25`) & 2-level `HSS`: exact domain
//!    separation, sign/verify, tampering, fail-closed monotonic leaf reuse rejection, crash-jump
//!    stride, full exhaustion (`CryptoError::LmsExhausted`), RFC 8554 PoP, `PUB_LMS_`/`PVT_LMS_`/
//!    `SIG_LMS_` codecs, 2-level HSS automatic bottom-tree rollover, `DefaultCryptoBackend`, and
//!    `LocalKeyStore` monotonic `BlockSigner`.
//! 3. FIPS 203 `ML-KEM-768` / `ML-KEM-1024`, IETF `X25519MLKEM768` (`0x11ec`, exact 1216/1120/64 B),
//!    and CNSA 2.0 `X25519MLKEM1024` (1600/1600/64 B): round-trip, independent component tamper,
//!    non-contributory X25519 zero-key rejection, length guards, and redacted `Debug`.
//! 4. Wire types (`WirePublicKey` tags 5/6, `WireSignature` tags 5/6, `WireFinalizerPublicKey`,
//!    `PqQc` with dual-policy shared voter deduplication, `BlockExtension::PqQuorumCertificate` ID 4)
//!    and Non-Goal #2 bit-identical preservation of legacy tags `0..=4` and extension IDs `2..=3`.
//! 5. `specs/pq-devnet.toml` parsing and strict Non-Goal #2 isolation against `specs/vaulta.toml`
//!    and all other existing public chain specs.
//! 6. Real measured 15-of-21 Savanna `PqQc` wire sizes & verification timings for `ML-DSA-87`,
//!    `LMS_SHA256_M32_H25` (`W4` & `W8`), and 2-level `HSS`.

use std::path::PathBuf;
use std::time::Instant;

use antelope_crypto::{
    ANTELOPE_FNDSA512_POP_CTX, ANTELOPE_FNDSA1024_POP_CTX, ANTELOPE_MLDSA65_POP_CTX,
    ANTELOPE_MLDSA87_POP_CTX, BlockSigner, CanonicalCheckMode, CryptoBackend, CryptoError, D_INTR,
    D_LEAF, D_MESG, D_PBLC, DefaultCryptoBackend, FNDSA512_PUBLIC_KEY_LEN, FNDSA512_SECRET_KEY_LEN,
    FNDSA512_SIGNATURE_LEN, FNDSA1024_PUBLIC_KEY_LEN, FNDSA1024_SECRET_KEY_LEN,
    FNDSA1024_SIGNATURE_LEN, FnDsa512PublicKey, FnDsa512SecretKey, FnDsa512Signature,
    FnDsa1024PublicKey, FnDsa1024SecretKey, FnDsa1024Signature, HSS_PUBLIC_KEY_LEN, HssPublicKey,
    HssSecretState, HssSignature, KeyType, LMS_PUBLIC_KEY_LEN, LmotsParam, LmsParamSet,
    LmsPublicKey, LmsSecretState, LmsSignature, LmsTreeParam, LocalKeyStore,
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN, MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN,
    MLKEM_SHARED_SECRET_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
    MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, MlDsaPublicKey, MlDsaSecretKey,
    MlDsaSignature, MlKem768KeyPair, MlKem1024KeyPair, PrivateKey, PublicKey, Signature,
    TLS_NAMED_GROUP_X25519MLKEM768, X25519_MLKEM768_CLIENT_SHARE_LEN,
    X25519_MLKEM768_SERVER_SHARE_LEN, X25519_MLKEM768_SHARED_SECRET_LEN,
    X25519_MLKEM1024_CLIENT_SHARE_LEN, X25519_MLKEM1024_SERVER_SHARE_LEN,
    X25519_MLKEM1024_SHARED_SECRET_LEN, X25519MlKem768KeyPair, X25519MlKem1024KeyPair,
    build_single_leaf_lms_proof, fndsa_verify_bytes, fndsa512_public_key_from_str,
    fndsa512_secret_key_from_str, fndsa512_signature_from_str, fndsa512_verify,
    fndsa512_verify_pop, fndsa512_wire_signature_from_str, fndsa512_wire_signature_to_str,
    fndsa1024_public_key_from_str, fndsa1024_secret_key_from_str, fndsa1024_signature_from_str,
    fndsa1024_verify, fndsa1024_verify_pop, fndsa1024_wire_signature_from_str,
    fndsa1024_wire_signature_to_str, format_ecdsa_public_key, format_public_key, hss_verify,
    lms_verify, lms_verify_pop, lms_wire_signature_from_str, lms_wire_signature_to_str,
    mldsa_any_verify_bytes, mldsa_public_key_from_str, mldsa_secret_key_from_str,
    mldsa_signature_from_str, mldsa_verify, mldsa_verify_pop, mldsa_wire_signature_from_str,
    mldsa_wire_signature_to_str, mldsa65_public_key_from_str, mldsa65_secret_key_from_str,
    mldsa65_signature_from_str, mldsa65_verify, mldsa65_verify_pop,
    mldsa65_wire_signature_from_str, mldsa65_wire_signature_to_str, mlkem768_encapsulate,
    mlkem1024_encapsulate, parse_public_key_str, parse_signature_provider,
    parse_signature_provider_lines, sha256, x25519_mlkem768_encapsulate,
    x25519_mlkem1024_encapsulate,
};
use antelope_primitives::{
    BlockExtension, BlockSigningAuthority, BlockSigningAuthorityV0, ChainSpec, DynamicBitset,
    FcDecode, FcEncode, ForkExtensions, KeyWeight, MAX_PQ_QC_BYTES, MAX_WIRE_LMS_SIGNATURE_LEN,
    PqQc, PqQcPolicySig, PqQcSignatureEntry, PqQcVoteSignature, PqQuorumCertificateExtension,
    QcClaim, WIRE_FNDSA512_PUBLIC_KEY_LEN, WIRE_FNDSA512_SIGNATURE_LEN,
    WIRE_FNDSA1024_PUBLIC_KEY_LEN, WIRE_FNDSA1024_SIGNATURE_LEN, WIRE_LMS_PUBLIC_KEY_LEN,
    WIRE_MLDSA65_PUBLIC_KEY_LEN, WIRE_MLDSA65_SIGNATURE_LEN, WIRE_MLDSA87_PUBLIC_KEY_LEN,
    WIRE_MLDSA87_SIGNATURE_LEN, WireBlsSignature, WireFinalizerPublicKey, WirePublicKey,
    WireSignature,
};

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("specs")
}

fn corrupt_last_base58_char(s: &str) -> String {
    let mut out = s.to_owned();
    let last = out.pop().expect("non-empty base58 string");
    out.push(if last == '1' { '2' } else { '1' });
    out
}

#[test]
fn mldsa87_sign_verify_tamper_pop_codecs_and_backend() {
    // Deterministic seed derivation must match exactly across calls.
    let seed = [0x42u8; 32];
    let sk1 = MlDsaSecretKey::generate_from_seed(&seed);
    let sk2 = MlDsaSecretKey::generate_from_seed(&seed);
    assert_eq!(sk1, sk2);
    assert_eq!(sk1.public_key(), sk2.public_key());

    // Random key generation must produce distinct keys.
    let rand_a = MlDsaSecretKey::generate_random();
    let rand_b = MlDsaSecretKey::generate_random();
    assert_ne!(rand_a.public_key(), rand_b.public_key());

    let pk = sk1.public_key();
    assert_eq!(pk.as_bytes().len(), MLDSA87_PUBLIC_KEY_LEN);
    assert_eq!(pk.as_bytes().len(), 2592);
    assert_eq!(pk.key_hint(), *sha256(pk.as_bytes()).as_bytes());

    let msg = b"antelope-cnsa2-mldsa87-transaction-digest";
    let sig = sk1.sign(msg).expect("ml-dsa-87 sign");
    assert_eq!(sig.as_bytes().len(), MLDSA87_SIGNATURE_LEN);
    assert_eq!(sig.as_bytes().len(), 4627);
    assert!(mldsa_verify(&pk, msg, &sig).expect("verify valid"));

    // Tamper message -> must fail.
    assert!(!mldsa_verify(&pk, b"antelope-cnsa2-mldsa87-tampered", &sig).expect("wrong msg"));

    // Tamper signature bytes (challenge c_tilde, response z, and hint tail) -> must fail.
    for pos in [0usize, 32, 1024, MLDSA87_SIGNATURE_LEN - 1] {
        let mut bad_bytes = *sig.as_bytes();
        bad_bytes[pos] ^= 0x01;
        let bad_sig = MlDsaSignature::from_bytes(bad_bytes);
        assert!(
            !mldsa_verify(&pk, msg, &bad_sig).expect("tampered sig must not error"),
            "tampered byte at offset {pos} must not verify"
        );
    }

    // Wrong public key -> must fail.
    let other_pk = MlDsaSecretKey::generate_from_seed(&[0x99u8; 32]).public_key();
    assert!(!mldsa_verify(&other_pk, msg, &sig).expect("wrong pk"));

    // Proof-of-Possession: valid passes, wrong key fails, and strictly domain-separated from
    // normal empty-context signatures over the public key bytes.
    let pop = sk1.sign_pop().expect("sign pop");
    assert!(mldsa_verify_pop(&pk, &pop).expect("verify pop"));
    assert!(pk.verify_pop(&pop).expect("pk verify_pop"));
    assert!(!mldsa_verify_pop(&other_pk, &pop).expect("pop wrong key"));
    assert!(
        !mldsa_verify(&pk, pk.as_bytes(), &pop).expect("pop must not verify as empty-ctx sig"),
        "PoP signature MUST NOT replay as a normal empty-context signature"
    );
    let normal_sig_over_pk = sk1.sign(pk.as_bytes()).expect("normal sign pk");
    assert!(
        !mldsa_verify_pop(&pk, &normal_sig_over_pk).expect("normal sig must not verify as PoP"),
        "normal signature MUST NOT pass PoP verification"
    );
    assert!(!ANTELOPE_MLDSA87_POP_CTX.is_empty());

    // Canonical Antelope Base58 + SHA-256 domain-checksummed codecs (`PUB_MLDSA_`, `PVT_MLDSA_`, `SIG_MLDSA_`).
    let pub_str = pk.to_pub_string();
    let pvt_str = sk1.to_pvt_string();
    let raw_sig_str = sig.to_sig_string();
    let wire_sig_str = mldsa_wire_signature_to_str(&pk.key_hint(), &sig);
    assert!(pub_str.starts_with("PUB_MLDSA_"));
    assert!(pvt_str.starts_with("PVT_MLDSA_"));
    assert!(raw_sig_str.starts_with("SIG_MLDSA_"));
    assert!(wire_sig_str.starts_with("SIG_MLDSA_"));

    assert_eq!(
        mldsa_public_key_from_str(&pub_str).expect("parse PUB_MLDSA_"),
        pk
    );
    assert_eq!(
        mldsa_secret_key_from_str(&pvt_str).expect("parse PVT_MLDSA_"),
        sk1
    );
    assert_eq!(
        mldsa_signature_from_str(&raw_sig_str).expect("parse raw SIG_MLDSA_"),
        sig
    );
    let (decoded_hint, decoded_wire_sig) =
        mldsa_wire_signature_from_str(&wire_sig_str).expect("parse wire SIG_MLDSA_");
    assert_eq!(decoded_hint, pk.key_hint());
    assert_eq!(decoded_wire_sig, sig);

    // Corrupted checksums and wrong prefixes must fail closed.
    assert!(mldsa_public_key_from_str(&corrupt_last_base58_char(&pub_str)).is_err());
    assert!(mldsa_secret_key_from_str(&corrupt_last_base58_char(&pvt_str)).is_err());
    assert!(mldsa_signature_from_str(&corrupt_last_base58_char(&raw_sig_str)).is_err());
    assert!(mldsa_wire_signature_from_str(&corrupt_last_base58_char(&wire_sig_str)).is_err());
    assert!(mldsa_public_key_from_str("PUB_K1_1111").is_err());

    // Redacted Debug MUST never expose PVT string or raw seed hex.
    let dbg = format!("{sk1:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains(&pvt_str));
    assert!(!dbg.contains("42424242"));

    // DefaultCryptoBackend non-recoverable verification (raw & wire `key_hint || sig`).
    let backend = DefaultCryptoBackend;
    let wire_pk = pk.to_wire();
    let wire_sig = sk1.sign_wire(msg).expect("sign_wire");
    let crypto_pk = PublicKey::try_from(&wire_pk).expect("PublicKey::try_from");
    let crypto_sig = Signature::try_from(&wire_sig).expect("Signature::try_from");
    assert_eq!(crypto_pk.key_type(), KeyType::MlDsa);
    assert_eq!(crypto_sig.key_type(), KeyType::MlDsa);
    assert!(KeyType::MlDsa.is_post_quantum());
    assert!(!KeyType::MlDsa.is_core_antelope());
    assert!(
        backend
            .verify_signature(&crypto_pk, msg, &crypto_sig)
            .expect("backend verify wire mldsa")
    );
    // Raw 4,627-byte signature variant also verifies cleanly.
    let raw_crypto_sig = Signature::MlDsa(sig.as_bytes().to_vec());
    assert!(
        backend
            .verify_signature(&crypto_pk, msg, &raw_crypto_sig)
            .expect("backend verify raw mldsa")
    );
    // Tampered key_hint inside wire payload MUST fail verification even with valid inner sig.
    let mut bad_hint_wire = wire_sig.clone();
    if let WireSignature::MlDsa {
        ref mut key_hint, ..
    } = bad_hint_wire
    {
        key_hint[0] ^= 0xff;
    }
    let bad_hint_crypto_sig = Signature::try_from(&bad_hint_wire).expect("try_from");
    assert!(
        !backend
            .verify_signature(&crypto_pk, msg, &bad_hint_crypto_sig)
            .expect("bad hint must return Ok(false)")
    );
    // Non-recoverable recover_key must cleanly return UnsupportedKeyType(MlDsa).
    let digest = sha256(msg);
    assert!(matches!(
        backend.recover_key(&digest, &crypto_sig, CanonicalCheckMode::EnforceCanonical),
        Err(CryptoError::UnsupportedKeyType(KeyType::MlDsa))
    ));
}

#[test]
fn mldsa65_sign_verify_tamper_pop_codecs_and_backend() {
    let seed = [0x45u8; 32];
    let sk1 = MlDsa65SecretKey::generate_from_seed(&seed);
    let sk2 = MlDsa65SecretKey::generate_from_seed(&seed);
    assert_eq!(sk1, sk2);
    assert_eq!(sk1.public_key(), sk2.public_key());

    let rand_a = MlDsa65SecretKey::generate_random();
    let rand_b = MlDsa65SecretKey::generate_random();
    assert_ne!(rand_a.public_key(), rand_b.public_key());

    let pk = sk1.public_key();
    assert_eq!(pk.as_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
    assert_eq!(pk.as_bytes().len(), 1952);
    assert_eq!(pk.key_hint(), *sha256(pk.as_bytes()).as_bytes());

    let msg = b"antelope-pq-mldsa65-transaction-digest";
    let sig = sk1.sign(msg).expect("ml-dsa-65 sign");
    assert_eq!(sig.as_bytes().len(), MLDSA65_SIGNATURE_LEN);
    assert_eq!(sig.as_bytes().len(), 3309);
    assert!(mldsa65_verify(&pk, msg, &sig).expect("verify valid"));
    assert!(mldsa_any_verify_bytes(pk.as_bytes(), msg, sig.as_bytes()).expect("unified verify"));
    assert!(!mldsa65_verify(&pk, b"antelope-pq-mldsa65-tampered", &sig).expect("wrong msg"));

    for pos in [0usize, 32, 1024, MLDSA65_SIGNATURE_LEN - 1] {
        let mut bad_bytes = *sig.as_bytes();
        bad_bytes[pos] ^= 0x01;
        let bad_sig = MlDsa65Signature::from_bytes(bad_bytes);
        assert!(
            !mldsa65_verify(&pk, msg, &bad_sig).expect("tampered sig must not error"),
            "tampered ML-DSA-65 byte at offset {pos} must not verify"
        );
    }

    let other_pk = MlDsa65SecretKey::generate_from_seed(&[0x98u8; 32]).public_key();
    assert!(!mldsa65_verify(&other_pk, msg, &sig).expect("wrong pk"));

    // PoP domain isolation.
    let pop = sk1.sign_pop().expect("sign pop");
    assert!(mldsa65_verify_pop(&pk, &pop).expect("verify pop"));
    assert!(pk.verify_pop(&pop).expect("pk verify_pop"));
    assert!(!mldsa65_verify_pop(&other_pk, &pop).expect("pop wrong key"));
    assert!(!mldsa65_verify(&pk, pk.as_bytes(), &pop).expect("pop must not replay"));
    let normal_sig_over_pk = sk1.sign(pk.as_bytes()).expect("normal sign pk");
    assert!(!mldsa65_verify_pop(&pk, &normal_sig_over_pk).expect("normal sig must not pass pop"));
    assert!(!ANTELOPE_MLDSA65_POP_CTX.is_empty());
    assert_ne!(ANTELOPE_MLDSA65_POP_CTX, ANTELOPE_MLDSA87_POP_CTX);

    // Codecs.
    let pub_str = pk.to_pub_string();
    let pvt_str = sk1.to_pvt_string();
    let raw_sig_str = sig.to_sig_string();
    let wire_sig_str = mldsa65_wire_signature_to_str(&pk.key_hint(), &sig);
    assert!(pub_str.starts_with("PUB_MLDSA65_"));
    assert!(pvt_str.starts_with("PVT_MLDSA65_"));
    assert!(raw_sig_str.starts_with("SIG_MLDSA65_"));
    assert!(wire_sig_str.starts_with("SIG_MLDSA65_"));
    assert_eq!(mldsa65_public_key_from_str(&pub_str).unwrap(), pk);
    assert_eq!(mldsa65_secret_key_from_str(&pvt_str).unwrap(), sk1);
    assert_eq!(mldsa65_signature_from_str(&raw_sig_str).unwrap(), sig);
    let (decoded_hint, decoded_wire_sig) = mldsa65_wire_signature_from_str(&wire_sig_str).unwrap();
    assert_eq!(decoded_hint, pk.key_hint());
    assert_eq!(decoded_wire_sig, sig);
    assert!(mldsa65_public_key_from_str(&corrupt_last_base58_char(&pub_str)).is_err());
    assert!(mldsa65_secret_key_from_str(&corrupt_last_base58_char(&pvt_str)).is_err());

    // Redacted Debug.
    let dbg = format!("{sk1:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains(&pvt_str));

    // DefaultCryptoBackend & Wire round-trip (tag 7).
    let backend = DefaultCryptoBackend;
    let wire_pk = pk.to_wire();
    let wire_sig = sk1.sign_wire(msg).expect("sign_wire");
    assert_eq!(wire_pk.key_type_tag(), 7);
    assert_eq!(wire_sig.key_type_tag(), 7);
    assert_eq!(
        WirePublicKey::from_fc_bytes_exact(&wire_pk.to_fc_bytes().unwrap(), "mldsa65_pk").unwrap(),
        wire_pk
    );
    assert_eq!(
        WireSignature::from_fc_bytes_exact(&wire_sig.to_fc_bytes().unwrap(), "mldsa65_sig")
            .unwrap(),
        wire_sig
    );
    let crypto_pk = PublicKey::try_from(&wire_pk).unwrap();
    let crypto_sig = Signature::try_from(&wire_sig).unwrap();
    assert_eq!(crypto_pk.key_type(), KeyType::MlDsa65);
    assert_eq!(crypto_sig.key_type(), KeyType::MlDsa65);
    assert!(KeyType::MlDsa65.is_post_quantum());
    assert!(
        backend
            .verify_signature(&crypto_pk, msg, &crypto_sig)
            .unwrap()
    );
    let mut bad_hint = wire_sig.clone();
    if let WireSignature::MlDsa65 {
        ref mut key_hint, ..
    } = bad_hint
    {
        key_hint[0] ^= 0xff;
    }
    assert!(
        !backend
            .verify_signature(&crypto_pk, msg, &Signature::try_from(&bad_hint).unwrap())
            .unwrap()
    );
    assert!(matches!(
        backend.recover_key(
            &sha256(msg),
            &crypto_sig,
            CanonicalCheckMode::EnforceCanonical
        ),
        Err(CryptoError::UnsupportedKeyType(KeyType::MlDsa65))
    ));
}

#[test]
fn fndsa512_and_fndsa1024_sign_verify_tamper_pop_codecs_and_backend() {
    let backend = DefaultCryptoBackend;

    // 1. FN-DSA-512 (Falcon-512, draft FIPS 206): 897 B pk, 666 B sig, 1,345 B sk.
    let seed512 = [0x52u8; 32];
    let sk512_a = FnDsa512SecretKey::generate_from_seed(&seed512);
    let sk512_b = FnDsa512SecretKey::generate_from_seed(&seed512);
    assert_eq!(sk512_a, sk512_b);
    assert_eq!(sk512_a.public_key(), sk512_b.public_key());
    assert_eq!(sk512_a.secret_bytes().len(), FNDSA512_SECRET_KEY_LEN);
    assert_eq!(FNDSA512_SECRET_KEY_LEN, 1345);
    assert_eq!(FNDSA512_PUBLIC_KEY_LEN, 897);
    assert_eq!(FNDSA512_SIGNATURE_LEN, 666);

    let rand512_a = FnDsa512SecretKey::generate_random();
    let rand512_b = FnDsa512SecretKey::generate_random();
    assert_ne!(rand512_a.public_key(), rand512_b.public_key());

    let pk512 = sk512_a.public_key();
    assert_eq!(pk512.key_hint(), *sha256(pk512.as_bytes()).as_bytes());
    let msg512 = b"antelope-savanna-fndsa512-vote";
    let sig512 = sk512_a.sign(msg512).expect("fn-dsa-512 sign");
    assert_eq!(sig512.as_bytes().len(), 666);
    assert!(fndsa512_verify(&pk512, msg512, &sig512).unwrap());
    assert!(fndsa_verify_bytes(pk512.as_bytes(), msg512, sig512.as_bytes()).unwrap());
    assert!(!fndsa512_verify(&pk512, b"wrong-msg", &sig512).unwrap());
    assert!(!fndsa512_verify(&rand512_a.public_key(), msg512, &sig512).unwrap());

    // Deterministic signing seed yields exact reproducible signature.
    let det1 = sk512_a
        .sign_deterministic(msg512, &[], &[0xabu8; 32])
        .unwrap();
    let det2 = sk512_a
        .sign_deterministic(msg512, &[], &[0xabu8; 32])
        .unwrap();
    assert_eq!(det1, det2);
    assert!(fndsa512_verify(&pk512, msg512, &det1).unwrap());

    for pos in [0usize, 1, 40, 200, FNDSA512_SIGNATURE_LEN - 1] {
        let mut bad = *sig512.as_bytes();
        bad[pos] ^= 0x01;
        let bad_sig = FnDsa512Signature::from_bytes(bad);
        assert!(
            !fndsa512_verify(&pk512, msg512, &bad_sig).unwrap(),
            "tampered FN-DSA-512 byte at {pos} must not verify"
        );
    }

    // PoP domain isolation.
    let pop512 = sk512_a.sign_pop().expect("fndsa512 pop");
    assert!(fndsa512_verify_pop(&pk512, &pop512).unwrap());
    assert!(pk512.verify_pop(&pop512).unwrap());
    assert!(!fndsa512_verify_pop(&rand512_a.public_key(), &pop512).unwrap());
    assert!(!fndsa512_verify(&pk512, pk512.as_bytes(), &pop512).unwrap());
    let normal_pk_sig512 = sk512_a.sign(pk512.as_bytes()).unwrap();
    assert!(!fndsa512_verify_pop(&pk512, &normal_pk_sig512).unwrap());
    assert!(!ANTELOPE_FNDSA512_POP_CTX.is_empty());

    // Base58+SHA256 codecs & redacted Debug.
    let pub512 = pk512.to_pub_string();
    let pvt512 = sk512_a.to_pvt_string();
    let raw_sig512 = sig512.to_sig_string();
    let wire_sig512_str = fndsa512_wire_signature_to_str(&pk512.key_hint(), &sig512);
    assert!(pub512.starts_with("PUB_FNDSA512_"));
    assert!(pvt512.starts_with("PVT_FNDSA512_"));
    assert!(raw_sig512.starts_with("SIG_FNDSA512_"));
    assert!(wire_sig512_str.starts_with("SIG_FNDSA512_"));
    assert_eq!(fndsa512_public_key_from_str(&pub512).unwrap(), pk512);
    assert_eq!(fndsa512_secret_key_from_str(&pvt512).unwrap(), sk512_a);
    assert_eq!(fndsa512_signature_from_str(&raw_sig512).unwrap(), sig512);
    assert_eq!(
        fndsa512_wire_signature_from_str(&wire_sig512_str).unwrap(),
        (pk512.key_hint(), sig512.clone())
    );
    assert!(fndsa512_public_key_from_str(&corrupt_last_base58_char(&pub512)).is_err());
    assert!(fndsa512_secret_key_from_str(&corrupt_last_base58_char(&pvt512)).is_err());
    assert!(format!("{sk512_a:?}").contains("redacted"));
    assert!(!format!("{sk512_a:?}").contains(&pvt512));

    // Wire (tag 8) & DefaultCryptoBackend.
    let wire_pk512 = pk512.to_wire();
    let wire_sig512 = sk512_a.sign_wire(msg512).unwrap();
    assert_eq!(wire_pk512.key_type_tag(), 8);
    assert_eq!(wire_sig512.key_type_tag(), 8);
    assert_eq!(
        WirePublicKey::from_fc_bytes_exact(&wire_pk512.to_fc_bytes().unwrap(), "fndsa512_pk")
            .unwrap(),
        wire_pk512
    );
    assert_eq!(
        WireSignature::from_fc_bytes_exact(&wire_sig512.to_fc_bytes().unwrap(), "fndsa512_sig")
            .unwrap(),
        wire_sig512
    );
    let crypto_pk512 = PublicKey::try_from(&wire_pk512).unwrap();
    let crypto_sig512 = Signature::try_from(&wire_sig512).unwrap();
    assert_eq!(crypto_pk512.key_type(), KeyType::FnDsa512);
    assert!(KeyType::FnDsa512.is_post_quantum());
    assert!(
        backend
            .verify_signature(&crypto_pk512, msg512, &crypto_sig512)
            .unwrap()
    );
    let mut bad_hint512 = wire_sig512.clone();
    if let WireSignature::FnDsa512 {
        ref mut key_hint, ..
    } = bad_hint512
    {
        key_hint[31] ^= 0x55;
    }
    assert!(
        !backend
            .verify_signature(
                &crypto_pk512,
                msg512,
                &Signature::try_from(&bad_hint512).unwrap()
            )
            .unwrap()
    );

    // 2. FN-DSA-1024 (Falcon-1024, draft FIPS 206): 1,793 B pk, 1,280 B sig, 2,369 B sk.
    let seed1024 = [0x64u8; 32];
    let sk1024_a = FnDsa1024SecretKey::generate_from_seed(&seed1024);
    let sk1024_b = FnDsa1024SecretKey::generate_from_seed(&seed1024);
    assert_eq!(sk1024_a, sk1024_b);
    assert_eq!(sk1024_a.secret_bytes().len(), FNDSA1024_SECRET_KEY_LEN);
    assert_eq!(FNDSA1024_SECRET_KEY_LEN, 2369);
    assert_eq!(FNDSA1024_PUBLIC_KEY_LEN, 1793);
    assert_eq!(FNDSA1024_SIGNATURE_LEN, 1280);

    let pk1024 = sk1024_a.public_key();
    let msg1024 = b"antelope-savanna-fndsa1024-vote";
    let sig1024 = sk1024_a.sign(msg1024).expect("fn-dsa-1024 sign");
    assert_eq!(sig1024.as_bytes().len(), 1280);
    assert!(fndsa1024_verify(&pk1024, msg1024, &sig1024).unwrap());
    assert!(fndsa_verify_bytes(pk1024.as_bytes(), msg1024, sig1024.as_bytes()).unwrap());
    assert!(!fndsa1024_verify(&pk1024, b"wrong-1024", &sig1024).unwrap());

    // Cross-size rejection: FN-DSA-512 sig must fail closed under FN-DSA-1024 pk and vice versa.
    assert!(fndsa_verify_bytes(pk1024.as_bytes(), msg512, sig512.as_bytes()).is_err());
    assert!(fndsa_verify_bytes(pk512.as_bytes(), msg1024, sig1024.as_bytes()).is_err());

    let mut bad1024 = *sig1024.as_bytes();
    bad1024[640] ^= 0x01;
    assert!(!fndsa1024_verify(&pk1024, msg1024, &FnDsa1024Signature::from_bytes(bad1024)).unwrap());

    let pop1024 = sk1024_a.sign_pop().unwrap();
    assert!(fndsa1024_verify_pop(&pk1024, &pop1024).unwrap());
    assert!(!fndsa1024_verify(&pk1024, pk1024.as_bytes(), &pop1024).unwrap());
    assert!(!ANTELOPE_FNDSA1024_POP_CTX.is_empty());
    assert_ne!(ANTELOPE_FNDSA512_POP_CTX, ANTELOPE_FNDSA1024_POP_CTX);

    let pub1024 = pk1024.to_pub_string();
    let pvt1024 = sk1024_a.to_pvt_string();
    let raw_sig1024 = sig1024.to_sig_string();
    let wire_sig1024_str = fndsa1024_wire_signature_to_str(&pk1024.key_hint(), &sig1024);
    assert!(pub1024.starts_with("PUB_FNDSA1024_"));
    assert!(pvt1024.starts_with("PVT_FNDSA1024_"));
    assert_eq!(fndsa1024_public_key_from_str(&pub1024).unwrap(), pk1024);
    assert_eq!(fndsa1024_secret_key_from_str(&pvt1024).unwrap(), sk1024_a);
    assert_eq!(fndsa1024_signature_from_str(&raw_sig1024).unwrap(), sig1024);
    assert_eq!(
        fndsa1024_wire_signature_from_str(&wire_sig1024_str).unwrap(),
        (pk1024.key_hint(), sig1024)
    );
    assert!(format!("{sk1024_a:?}").contains("redacted"));

    let wire_pk1024 = pk1024.to_wire();
    let wire_sig1024 = sk1024_a.sign_wire(msg1024).unwrap();
    assert_eq!(wire_pk1024.key_type_tag(), 9);
    assert_eq!(wire_sig1024.key_type_tag(), 9);
    assert_eq!(
        WirePublicKey::from_fc_bytes_exact(&wire_pk1024.to_fc_bytes().unwrap(), "fndsa1024_pk")
            .unwrap(),
        wire_pk1024
    );
    assert_eq!(
        WireSignature::from_fc_bytes_exact(&wire_sig1024.to_fc_bytes().unwrap(), "fndsa1024_sig")
            .unwrap(),
        wire_sig1024
    );
    assert!(
        backend
            .verify_signature(
                &PublicKey::try_from(&wire_pk1024).unwrap(),
                msg1024,
                &Signature::try_from(&wire_sig1024).unwrap(),
            )
            .unwrap()
    );
}

#[test]
fn lms_w4_and_w8_sign_verify_tamper_monotonic_exhaustion_pop_codecs_and_hss() {
    // Verify exact RFC 8554 domain separators and exact signature sizes across all 10 parameter sets.
    assert_eq!(D_PBLC, [0x80, 0x80]);
    assert_eq!(D_MESG, [0x81, 0x81]);
    assert_eq!(D_LEAF, [0x82, 0x82]);
    assert_eq!(D_INTR, [0x83, 0x83]);

    assert_eq!(LmotsParam::Sha256N32W4.p(), 67);
    assert_eq!(LmotsParam::Sha256N32W4.ls(), 4);
    assert_eq!(LmotsParam::Sha256N32W8.p(), 34);
    assert_eq!(LmotsParam::Sha256N32W8.ls(), 0);
    assert_eq!(LmsParamSet::H5_W4.signature_len(), 2348);
    assert_eq!(LmsParamSet::H5_W8.signature_len(), 1292);
    assert_eq!(LmsParamSet::H10_W4.signature_len(), 2508);
    assert_eq!(LmsParamSet::H10_W8.signature_len(), 1452);
    assert_eq!(LmsParamSet::H15_W4.signature_len(), 2668);
    assert_eq!(LmsParamSet::H15_W8.signature_len(), 1612);
    assert_eq!(LmsParamSet::H20_W4.signature_len(), 2828);
    assert_eq!(LmsParamSet::H20_W8.signature_len(), 1772);
    assert_eq!(LmsParamSet::H25_W4.signature_len(), 2988);
    assert_eq!(LmsParamSet::H25_W8.signature_len(), 1932);
    assert_eq!(LmsTreeParam::H25.max_leaves(), 1u64 << 25);

    // Random LMS keygen produces distinct roots/IDs and verifies cleanly.
    let mut rand_lms_a = LmsSecretState::generate_random(LmsParamSet::H5_W8).expect("rand lms a");
    let rand_lms_b = LmsSecretState::generate_random(LmsParamSet::H5_W8).expect("rand lms b");
    assert_ne!(rand_lms_a.public_key(), rand_lms_b.public_key());
    let rand_sig = rand_lms_a.sign_next(b"random-lms").expect("sign rand lms");
    assert!(lms_verify(&rand_lms_a.public_key(), b"random-lms", &rand_sig).expect("verify rand"));

    // Test both W4 and W8 on H5 (32 leaves) end-to-end.
    for (param_set, seed_byte) in [(LmsParamSet::H5_W4, 0x11u8), (LmsParamSet::H5_W8, 0x22u8)] {
        let seed = [seed_byte; 32];
        let id = [seed_byte.wrapping_add(1); 16];
        let mut state = LmsSecretState::from_seed(&seed, id, param_set).expect("build H5 tree");
        let pk = state.public_key();
        assert_eq!(pk.to_bytes().len(), LMS_PUBLIC_KEY_LEN);
        assert_eq!(pk.to_bytes().len(), 56);
        assert_eq!(state.next_leaf_index(), 0);
        assert_eq!(state.max_leaves(), 32);

        // Redacted Debug never prints seed.
        let dbg = format!("{state:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains(&hex::encode(seed)));

        // Proof-of-Possession consumes leaf 0 monotonically and is domain-separated.
        let pop = state.sign_pop().expect("lms pop");
        assert_eq!(pop.leaf_index, 0);
        assert_eq!(state.next_leaf_index(), 1);
        assert!(lms_verify_pop(&pk, &pop).expect("verify lms pop"));
        assert!(!lms_verify(&pk, &pk.to_bytes(), &pop).expect("pop domain isolation"));

        // Attempting to reuse leaf 0 via sign_at_leaf(0) MUST fail closed!
        assert!(matches!(
            state.sign_at_leaf(0, b"replay-attempt"),
            Err(CryptoError::LmsLeafReuse {
                requested: 0,
                next_leaf_index: 1
            })
        ));
        assert_eq!(state.next_leaf_index(), 1);

        // Sign normal message at leaf 1 via sign_next.
        let msg = b"savanna-pq-finality-vote-block-100";
        let sig1 = state.sign_next(msg).expect("sign leaf 1");
        assert_eq!(sig1.leaf_index, 1);
        assert_eq!(state.next_leaf_index(), 2);
        let sig1_bytes = sig1.to_bytes();
        assert_eq!(sig1_bytes.len(), param_set.signature_len());
        assert_eq!(
            LmsSignature::from_bytes(&sig1_bytes).expect("parse sig"),
            sig1
        );
        assert!(lms_verify(&pk, msg, &sig1).expect("verify leaf 1"));

        // Tamper message, randomizer C, chain value y[0], Merkle path[0], and leaf_index -> all fail!
        assert!(!lms_verify(&pk, b"wrong-vote-msg", &sig1).expect("wrong msg"));

        let mut bad_c = sig1.clone();
        bad_c.randomizer[0] ^= 0x80;
        assert!(!lms_verify(&pk, msg, &bad_c).expect("bad C"));

        let mut bad_y = sig1.clone();
        bad_y.y[0][15] ^= 0x01;
        assert!(!lms_verify(&pk, msg, &bad_y).expect("bad y[0]"));

        let mut bad_path = sig1.clone();
        bad_path.path[0][3] ^= 0x04;
        assert!(!lms_verify(&pk, msg, &bad_path).expect("bad path"));

        let mut bad_q = sig1.clone();
        bad_q.leaf_index = 2;
        assert!(!lms_verify(&pk, msg, &bad_q).expect("bad leaf index"));

        // Crash-jump stride via explicit sign_at_leaf(5) advances next_leaf_index to 6 and
        // permanently blocks leaves 2..=5.
        let sig5 = state
            .sign_at_leaf(5, b"post-crash-vote")
            .expect("sign leaf 5");
        assert_eq!(sig5.leaf_index, 5);
        assert_eq!(state.next_leaf_index(), 6);
        assert!(lms_verify(&pk, b"post-crash-vote", &sig5).expect("verify leaf 5"));
        for skipped in 0..=5 {
            assert!(matches!(
                state.sign_at_leaf(skipped, b"reuse"),
                Err(CryptoError::LmsLeafReuse { .. })
            ));
        }

        // Base58 + SHA-256 codecs (`PUB_LMS_`, `PVT_LMS_`, `SIG_LMS_`) preserve persisted `next_leaf_index`.
        let pub_str = pk.to_pub_string();
        let pvt_str = state.to_pvt_string();
        let sig_str = sig1.to_sig_string();
        let wire_sig_str = lms_wire_signature_to_str(&pk.key_hint(), &sig1);
        assert!(pub_str.starts_with("PUB_LMS_"));
        assert!(pvt_str.starts_with("PVT_LMS_"));
        assert!(sig_str.starts_with("SIG_LMS_"));
        assert!(wire_sig_str.starts_with("SIG_LMS_"));
        assert_eq!(LmsPublicKey::from_pub_str(&pub_str).expect("PUB_LMS_"), pk);
        let restored = LmsSecretState::from_pvt_str(&pvt_str).expect("PVT_LMS_");
        assert_eq!(restored.public_key(), pk);
        assert_eq!(restored.next_leaf_index(), 6);
        assert_eq!(
            LmsSignature::from_sig_str(&sig_str).expect("SIG_LMS_"),
            sig1
        );
        let (wh, ws) = lms_wire_signature_from_str(&wire_sig_str).expect("wire SIG_LMS_");
        assert_eq!(wh, pk.key_hint());
        assert_eq!(ws, sig1);
        assert!(LmsPublicKey::from_pub_str(&corrupt_last_base58_char(&pub_str)).is_err());
        assert!(LmsSecretState::from_pvt_str(&corrupt_last_base58_char(&pvt_str)).is_err());
        assert!(LmsSignature::from_sig_str(&corrupt_last_base58_char(&sig_str)).is_err());

        // Exhaust all remaining leaves 6..32, then verify next call returns CryptoError::LmsExhausted.
        for expected_q in 6..32u64 {
            let s = state.sign_next(b"drain").expect("sign remaining leaf");
            assert_eq!(u64::from(s.leaf_index), expected_q);
        }
        assert_eq!(state.leaves_remaining(), 0);
        assert!(matches!(
            state.sign_next(b"overflow"),
            Err(CryptoError::LmsExhausted)
        ));
        assert!(matches!(
            state.sign_at_leaf(32, b"overflow"),
            Err(CryptoError::LmsExhausted)
        ));

        // DefaultCryptoBackend integration for LMS.
        let backend = DefaultCryptoBackend;
        let wire_pk = pk.to_wire();
        let wire_sig = sig1.to_wire(pk.key_hint());
        let crypto_pk = PublicKey::try_from(&wire_pk).expect("lms pk");
        let crypto_sig = Signature::try_from(&wire_sig).expect("lms sig");
        assert!(
            backend
                .verify_signature(&crypto_pk, msg, &crypto_sig)
                .expect("backend verify lms wire")
        );
        assert!(matches!(
            backend.recover_key(
                &sha256(msg),
                &crypto_sig,
                CanonicalCheckMode::EnforceCanonical
            ),
            Err(CryptoError::UnsupportedKeyType(KeyType::Lms))
        ));
    }

    // 2-level HSS (H5 x H5, W8): 32 * 32 = 1,024 capacity; sign 35 messages to prove automatic
    // bottom-tree rollover across leaf boundary 31 -> 32!
    let mut hss = HssSecretState::from_seed(
        &[0x7au8; 32],
        [0x3bu8; 16],
        LmsParamSet::H5_W8,
        LmsParamSet::H5_W8,
    )
    .expect("build 2-level HSS");
    let hss_pk = hss.public_key();
    assert_eq!(hss_pk.to_bytes().len(), HSS_PUBLIC_KEY_LEN);
    assert_eq!(hss_pk.to_bytes().len(), 60);
    assert_eq!(
        HssPublicKey::from_slice(&hss_pk.to_bytes()).expect("parse hss pk"),
        hss_pk
    );
    assert_eq!(hss.max_signatures(), 1024);
    assert!(format!("{hss:?}").contains("redacted"));

    let mut first_bottom_pk = None;
    let mut rolled_bottom_pk = None;
    for idx in 0..35u32 {
        let m = format!("hss-savanna-vote-{idx}");
        let sig = hss.sign_next(m.as_bytes()).expect("hss sign_next");
        if idx == 0 {
            first_bottom_pk = Some(sig.bottom_public_key);
        }
        if idx == 32 {
            rolled_bottom_pk = Some(sig.bottom_public_key);
            assert_eq!(sig.top_sig.leaf_index, 1);
            assert_eq!(sig.bottom_sig.leaf_index, 0);
        }
        let wire = sig.to_bytes();
        let parsed = HssSignature::from_bytes(&wire).expect("parse hss sig");
        assert_eq!(parsed, sig);
        assert!(hss_verify(&hss_pk, m.as_bytes(), &parsed).expect("verify hss"));
        if idx == 34 {
            // Tamper top_sig, bottom_public_key, bottom_sig, and msg -> all rejected.
            assert!(!hss_verify(&hss_pk, b"wrong-hss-msg", &parsed).expect("wrong msg"));
            let mut bad_top = parsed.clone();
            bad_top.top_sig.randomizer[0] ^= 1;
            assert!(!hss_verify(&hss_pk, m.as_bytes(), &bad_top).expect("bad top sig"));
            let mut bad_mid = parsed.clone();
            bad_mid.bottom_public_key.root[0] ^= 1;
            assert!(!hss_verify(&hss_pk, m.as_bytes(), &bad_mid).expect("bad bottom pk"));
            let mut bad_bot = parsed.clone();
            bad_bot.bottom_sig.path[0][0] ^= 1;
            assert!(!hss_verify(&hss_pk, m.as_bytes(), &bad_bot).expect("bad bottom sig"));
        }
    }
    assert_ne!(
        first_bottom_pk, rolled_bottom_pk,
        "HSS must roll over to a fresh signed level-1 tree after 32 signatures"
    );
    assert_eq!(hss.total_signed(), 35);
    assert_eq!(hss.signatures_remaining(), 1024 - 35);
}

#[test]
fn hybrid_kems_x25519mlkem768_and_x25519mlkem1024_round_trip_and_tamper() {
    // Standalone FIPS 203 ML-KEM-768 and ML-KEM-1024 checks.
    let kp768 = MlKem768KeyPair::generate();
    assert_eq!(kp768.encapsulation_key_bytes().len(), MLKEM768_EK_LEN);
    assert_eq!(MLKEM768_EK_LEN, 1184);
    assert_eq!(MLKEM768_CT_LEN, 1088);
    let (ct768, ss_send768) =
        mlkem768_encapsulate(kp768.encapsulation_key_bytes()).expect("mlkem768 encap");
    assert_eq!(ct768.len(), 1088);
    assert_eq!(ss_send768.as_bytes().len(), MLKEM_SHARED_SECRET_LEN);
    let ss_recv768 = kp768.decapsulate(ct768.as_slice()).expect("mlkem768 decap");
    assert_eq!(ss_send768, ss_recv768);
    let mut bad_ct768 = *ct768;
    bad_ct768[17] ^= 0xff;
    let ss_bad768 = kp768.decapsulate(&bad_ct768).expect("implicit rejection");
    assert_ne!(ss_send768, ss_bad768);

    let kp1024 = MlKem1024KeyPair::generate();
    assert_eq!(kp1024.encapsulation_key_bytes().len(), MLKEM1024_EK_LEN);
    assert_eq!(MLKEM1024_EK_LEN, 1568);
    assert_eq!(MLKEM1024_CT_LEN, 1568);
    let (ct1024, ss_send1024) =
        mlkem1024_encapsulate(kp1024.encapsulation_key_bytes()).expect("mlkem1024 encap");
    let ss_recv1024 = kp1024
        .decapsulate(ct1024.as_slice())
        .expect("mlkem1024 decap");
    assert_eq!(ss_send1024, ss_recv1024);

    // IETF X25519MLKEM768 (0x11ec): exact 1216 / 1120 / 64 byte sizes & component order!
    assert_eq!(TLS_NAMED_GROUP_X25519MLKEM768, 0x11ec);
    assert_eq!(X25519_MLKEM768_CLIENT_SHARE_LEN, 1216);
    assert_eq!(X25519_MLKEM768_SERVER_SHARE_LEN, 1120);
    assert_eq!(X25519_MLKEM768_SHARED_SECRET_LEN, 64);

    let client768 = X25519MlKem768KeyPair::generate();
    assert_eq!(client768.client_share().len(), 1216);
    assert!(format!("{client768:?}").contains("redacted"));

    let (server_share768, server_ss768) =
        x25519_mlkem768_encapsulate(client768.client_share()).expect("x25519mlkem768 encap");
    assert_eq!(server_share768.len(), 1120);
    assert_eq!(server_ss768.as_bytes().len(), 64);
    assert!(format!("{server_ss768:?}").contains("redacted"));

    let client_ss768 = client768
        .decapsulate(server_share768.as_slice())
        .expect("x25519mlkem768 decap");
    assert_eq!(client_ss768, server_ss768);
    assert_eq!(client_ss768.mlkem_part(), server_ss768.mlkem_part());
    assert_eq!(client_ss768.x25519_part(), server_ss768.x25519_part());

    // Tamper ML-KEM-768 ciphertext half -> mlkem_part diverges, x25519_part stays identical.
    let mut bad_mlkem_share = *server_share768;
    bad_mlkem_share[0] ^= 0x01;
    let ss_bad_mlkem = client768.decapsulate(&bad_mlkem_share).expect("decap");
    assert_ne!(ss_bad_mlkem, server_ss768);
    assert_ne!(ss_bad_mlkem.mlkem_part(), server_ss768.mlkem_part());
    assert_eq!(ss_bad_mlkem.x25519_part(), server_ss768.x25519_part());

    // Tamper X25519 public key half -> x25519_part diverges, mlkem_part stays identical.
    let mut bad_x25519_share = *server_share768;
    bad_x25519_share[MLKEM768_CT_LEN + 5] ^= 0x40;
    let ss_bad_x = client768.decapsulate(&bad_x25519_share).expect("decap");
    assert_ne!(ss_bad_x, server_ss768);
    assert_eq!(ss_bad_x.mlkem_part(), server_ss768.mlkem_part());
    assert_ne!(ss_bad_x.x25519_part(), server_ss768.x25519_part());

    // Adversarial non-contributory (all-zero) X25519 key MUST be rejected on both client & server!
    let mut zero_x_client = *client768.client_share();
    zero_x_client[MLKEM768_EK_LEN..].fill(0);
    assert!(x25519_mlkem768_encapsulate(&zero_x_client).is_err());

    let mut zero_x_server = *server_share768;
    zero_x_server[MLKEM768_CT_LEN..].fill(0);
    assert!(client768.decapsulate(&zero_x_server).is_err());

    // Length guards reject truncated shares.
    assert!(x25519_mlkem768_encapsulate(&client768.client_share()[..1215]).is_err());
    assert!(client768.decapsulate(&server_share768[..1119]).is_err());

    // CNSA 2.0 X25519MLKEM1024: exact 1600 / 1600 / 64 byte sizes + tamper + zero-key guard.
    assert_eq!(X25519_MLKEM1024_CLIENT_SHARE_LEN, 1600);
    assert_eq!(X25519_MLKEM1024_SERVER_SHARE_LEN, 1600);
    assert_eq!(X25519_MLKEM1024_SHARED_SECRET_LEN, 64);

    let client1024 = X25519MlKem1024KeyPair::generate();
    assert_eq!(client1024.client_share().len(), 1600);
    let (server_share1024, server_ss1024) =
        x25519_mlkem1024_encapsulate(client1024.client_share()).expect("x25519mlkem1024 encap");
    assert_eq!(server_share1024.len(), 1600);
    assert_eq!(server_ss1024.as_bytes().len(), 64);
    let client_ss1024 = client1024
        .decapsulate(server_share1024.as_slice())
        .expect("x25519mlkem1024 decap");
    assert_eq!(client_ss1024, server_ss1024);

    let mut bad_1024 = *server_share1024;
    bad_1024[10] ^= 0x08;
    assert_ne!(
        client1024.decapsulate(&bad_1024).expect("decap"),
        server_ss1024
    );

    let mut zero_1024 = *server_share1024;
    zero_1024[MLKEM1024_CT_LEN..].fill(0);
    assert!(client1024.decapsulate(&zero_1024).is_err());
}

#[test]
fn local_key_store_parses_pq_providers_and_signs_hybrid_and_pq_wtmsig_blocks() {
    let k1 = PrivateKey::from_k1_bytes([0x11u8; 32]).expect("k1");
    let mldsa_sk = MlDsaSecretKey::generate_from_seed(&[0x22u8; 32]);
    let lms_state =
        LmsSecretState::from_seed(&[0x33u8; 32], [0x44u8; 16], LmsParamSet::H5_W8).expect("lms");

    let k1_pub = format_ecdsa_public_key(&k1.public_key()).expect("k1 pub");
    let mldsa_pub = mldsa_sk.public_key().to_pub_string();
    let lms_pub = lms_state.public_key().to_pub_string();

    assert_eq!(
        parse_public_key_str(&mldsa_pub).expect("parse PUB_MLDSA_"),
        mldsa_sk.public_key().to_wire()
    );
    assert_eq!(
        parse_public_key_str(&lms_pub).expect("parse PUB_LMS_"),
        lms_state.public_key().to_wire()
    );
    assert_eq!(
        format_public_key(&mldsa_sk.public_key().to_wire()).expect("format PUB_MLDSA_"),
        mldsa_pub
    );
    assert_eq!(
        format_public_key(&lms_state.public_key().to_wire()).expect("format PUB_LMS_"),
        lms_pub
    );

    let provider_file = format!(
        "# Hybrid K1 + ML-DSA-87 + LMS block signer providers\n\
         {k1_pub}=KEY:{}\n\
         {mldsa_pub}=KEY:{}\n\
         {lms_pub}=KEY:{}\n",
        k1.to_pvt_string(),
        mldsa_sk.to_pvt_string(),
        lms_state.to_pvt_string(),
    );
    let entries = parse_signature_provider_lines(&provider_file).expect("parse provider lines");
    assert_eq!(entries.len(), 3);

    // Mismatched PUB_MLDSA_ with wrong PVT_MLDSA_ or mismatched PUB_LMS_ MUST fail closed!
    let other_mldsa = MlDsaSecretKey::generate_from_seed(&[0x99u8; 32]);
    let bad_mldsa_spec = format!("{mldsa_pub}=KEY:{}", other_mldsa.to_pvt_string());
    assert!(parse_signature_provider(&bad_mldsa_spec).is_err());

    let mut store = LocalKeyStore::new();
    for entry in entries {
        store.insert_provider_entry(entry);
    }
    assert_eq!(store.block_key_count(), 3);
    // Debug must NEVER print PVT strings.
    let store_dbg = format!("{store:?}");
    assert!(!store_dbg.contains("PVT_"));

    // Hybrid WTMsig authority: threshold = 2, K1(1) + ML-DSA-87(1).
    let hybrid_auth = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
        threshold: 2,
        keys: vec![
            KeyWeight {
                key: k1.public_key(),
                weight: 1,
            },
            KeyWeight {
                key: mldsa_sk.public_key().to_wire(),
                weight: 1,
            },
        ],
    });
    assert!(store.can_satisfy(&hybrid_auth));
    let block_id_1 = sha256(b"pq-devnet-block-1");
    let hybrid_sigs = store
        .sign_block_id(&block_id_1, &hybrid_auth)
        .expect("sign hybrid block");
    assert_eq!(hybrid_sigs.len(), 2);

    let backend = DefaultCryptoBackend;
    assert!(
        backend
            .verify_signature(
                &PublicKey::try_from(&k1.public_key()).unwrap(),
                block_id_1.as_bytes(),
                &Signature::try_from(&hybrid_sigs[0]).unwrap(),
            )
            .expect("verify k1 leg")
    );
    assert!(
        backend
            .verify_signature(
                &PublicKey::MlDsa(mldsa_sk.public_key()),
                block_id_1.as_bytes(),
                &Signature::try_from(&hybrid_sigs[1]).unwrap(),
            )
            .expect("verify mldsa leg")
    );

    // Stateful LMS WTMsig authority: consecutive blocks must use strictly increasing leaf indices!
    let lms_auth = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
        threshold: 1,
        keys: vec![KeyWeight {
            key: lms_state.public_key().to_wire(),
            weight: 1,
        }],
    });
    let sig_blk_1 = store
        .sign_block_id(&sha256(b"lms-block-1"), &lms_auth)
        .expect("lms sign block 1");
    let sig_blk_2 = store
        .sign_block_id(&sha256(b"lms-block-2"), &lms_auth)
        .expect("lms sign block 2");
    let (WireSignature::Lms { sig: s1_bytes, .. }, WireSignature::Lms { sig: s2_bytes, .. }) =
        (&sig_blk_1[0], &sig_blk_2[0])
    else {
        panic!("expected WireSignature::Lms");
    };
    let parsed_1 = LmsSignature::from_bytes(s1_bytes).expect("parse s1");
    let parsed_2 = LmsSignature::from_bytes(s2_bytes).expect("parse s2");
    assert_eq!(parsed_1.leaf_index, 0);
    assert_eq!(parsed_2.leaf_index, 1);
    assert!(
        lms_verify(
            &lms_state.public_key(),
            sha256(b"lms-block-1").as_bytes(),
            &parsed_1
        )
        .expect("verify lms block 1")
    );
    assert!(
        lms_verify(
            &lms_state.public_key(),
            sha256(b"lms-block-2").as_bytes(),
            &parsed_2
        )
        .expect("verify lms block 2")
    );

    // Also verify ML-DSA-65, FN-DSA-512, and FN-DSA-1024 providers & WTMsig signing in LocalKeyStore!
    let m65_sk = MlDsa65SecretKey::generate_from_seed(&[0x55u8; 32]);
    let f512_sk = FnDsa512SecretKey::generate_from_seed(&[0x66u8; 32]);
    let f1024_sk = FnDsa1024SecretKey::generate_from_seed(&[0x77u8; 32]);

    for (pub_s, pvt_s, wire_pk) in [
        (
            m65_sk.public_key().to_pub_string(),
            m65_sk.to_pvt_string(),
            m65_sk.public_key().to_wire(),
        ),
        (
            f512_sk.public_key().to_pub_string(),
            f512_sk.to_pvt_string(),
            f512_sk.public_key().to_wire(),
        ),
        (
            f1024_sk.public_key().to_pub_string(),
            f1024_sk.to_pvt_string(),
            f1024_sk.public_key().to_wire(),
        ),
    ] {
        assert_eq!(parse_public_key_str(&pub_s).unwrap(), wire_pk);
        assert_eq!(format_public_key(&wire_pk).unwrap(), pub_s);
        let entry = parse_signature_provider(&format!("{pub_s}=KEY:{pvt_s}")).unwrap();
        store.insert_provider_entry(entry);
    }

    let pq3_auth = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
        threshold: 3,
        keys: vec![
            KeyWeight {
                key: m65_sk.public_key().to_wire(),
                weight: 1,
            },
            KeyWeight {
                key: f512_sk.public_key().to_wire(),
                weight: 1,
            },
            KeyWeight {
                key: f1024_sk.public_key().to_wire(),
                weight: 1,
            },
        ],
    });
    assert!(store.can_satisfy(&pq3_auth));
    let block_id_pq3 = sha256(b"pq-devnet-block-m65-f512-f1024");
    let sigs_pq3 = store.sign_block_id(&block_id_pq3, &pq3_auth).unwrap();
    assert_eq!(sigs_pq3.len(), 3);
    for (wire_pk, wire_sig) in [
        (m65_sk.public_key().to_wire(), &sigs_pq3[0]),
        (f512_sk.public_key().to_wire(), &sigs_pq3[1]),
        (f1024_sk.public_key().to_wire(), &sigs_pq3[2]),
    ] {
        assert!(
            backend
                .verify_signature(
                    &PublicKey::try_from(&wire_pk).unwrap(),
                    block_id_pq3.as_bytes(),
                    &Signature::try_from(wire_sig).unwrap(),
                )
                .unwrap()
        );
    }
}

#[test]
fn wire_types_and_dual_policy_dedup_pq_qc_fc_round_trip() {
    // Verify real ML-DSA & LMS wire keys/signatures round-trip with exact tags 5 & 6.
    let mldsa_sk = MlDsaSecretKey::generate_from_seed(&[0x51u8; 32]);
    let mut lms_state =
        LmsSecretState::from_seed(&[0x61u8; 32], [0x71u8; 16], LmsParamSet::H5_W8).expect("lms");

    let msg = b"wire-roundtrip-check";
    let wire_mldsa_pk = mldsa_sk.public_key().to_wire();
    let wire_lms_pk = lms_state.public_key().to_wire();
    let wire_mldsa_sig = mldsa_sk.sign_wire(msg).expect("mldsa wire");
    let wire_lms_sig = lms_state.sign_next_wire(msg).expect("lms wire");

    assert_eq!(wire_mldsa_pk.key_type_tag(), 5);
    assert_eq!(wire_lms_pk.key_type_tag(), 6);
    assert_eq!(wire_mldsa_sig.key_type_tag(), 5);
    assert_eq!(wire_lms_sig.key_type_tag(), 6);

    assert_eq!(
        WirePublicKey::from_fc_bytes_exact(&wire_mldsa_pk.to_fc_bytes().unwrap(), "mldsa_pk")
            .unwrap(),
        wire_mldsa_pk
    );
    assert_eq!(
        WirePublicKey::from_fc_bytes_exact(&wire_lms_pk.to_fc_bytes().unwrap(), "lms_pk").unwrap(),
        wire_lms_pk
    );
    assert_eq!(
        WireSignature::from_fc_bytes_exact(&wire_mldsa_sig.to_fc_bytes().unwrap(), "mldsa_sig")
            .unwrap(),
        wire_mldsa_sig
    );
    assert_eq!(
        WireSignature::from_fc_bytes_exact(&wire_lms_sig.to_fc_bytes().unwrap(), "lms_sig")
            .unwrap(),
        wire_lms_sig
    );

    // Build a real dual-policy PQ->PQ transition PqQc:
    // Active policy: voters 0..15; Pending policy: voters 3..18 (12 overlapping voters!).
    // Deduplication table stores only 18 unique ML-DSA-87 signatures instead of 30!
    let vote_digest = sha256(b"savanna-dual-policy-pq-block-500");
    let keys: Vec<MlDsaSecretKey> = (0u8..18)
        .map(|i| MlDsaSecretKey::generate_from_seed(&[i.wrapping_add(1); 32]))
        .collect();
    let fin_pks: Vec<WireFinalizerPublicKey> = keys
        .iter()
        .map(|sk| WireFinalizerPublicKey::MlDsa87(sk.public_key().into_boxed()))
        .collect();

    let sig_entries: Vec<PqQcSignatureEntry> = keys
        .iter()
        .zip(fin_pks.iter())
        .map(|(sk, fpk)| {
            let sig = sk.sign(vote_digest.as_bytes()).expect("sign vote");
            PqQcSignatureEntry {
                key_hint: fpk.key_hint(),
                signature: PqQcVoteSignature::MlDsa87(sig.into_boxed()),
            }
        })
        .collect();

    let mut active_bits = DynamicBitset::new(21);
    for i in 0..15 {
        active_bits.set(i, true);
    }
    let mut pending_bits = DynamicBitset::new(21);
    for i in 3..18 {
        pending_bits.set(i, true);
    }

    let dual_qc = PqQc {
        block_num: 500,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(active_bits),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0u16..15).collect(),
        },
        pending_policy_sig: Some(PqQcPolicySig {
            strong_votes: Some(pending_bits),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (3u16..18).collect(),
        }),
        signatures: sig_entries,
    };
    assert_eq!(dual_qc.unique_signature_count(), 18);
    assert!(dual_qc.is_strong());
    assert_eq!(
        dual_qc.to_qc_claim(),
        QcClaim {
            block_num: 500,
            is_strong_qc: true
        }
    );

    let ext = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: dual_qc.clone(),
    }))
    .to_extension()
    .expect("encode dual PqQc");
    assert_eq!(ext.kind, 4);
    assert!(ext.data.len() < MAX_PQ_QC_BYTES);
    // 18 unique sigs (~84 KiB) instead of 30 un-deduplicated sigs (~140 KiB)!
    assert!(ext.data.len() < 90 * 1024);

    let decoded = BlockExtension::from_extension(&ext).expect("decode dual PqQc");
    let BlockExtension::PqQuorumCertificate(decoded_ext) = decoded else {
        panic!("expected PqQuorumCertificate");
    };
    assert_eq!(decoded_ext.qc, dual_qc);

    // Cryptographically verify every single deduplicated entry in the decoded PqQc!
    for (idx, entry) in decoded_ext.qc.signatures.iter().enumerate() {
        let WireFinalizerPublicKey::MlDsa87(ref pk_bytes) = fin_pks[idx] else {
            unreachable!()
        };
        let PqQcVoteSignature::MlDsa87(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        assert_eq!(entry.key_hint, fin_pks[idx].key_hint());
        let pk = MlDsaPublicKey::from_boxed(pk_bytes.clone());
        let sig = MlDsaSignature::from_boxed(sig_bytes.clone());
        assert!(mldsa_verify(&pk, vote_digest.as_bytes(), &sig).expect("verify entry"));
    }

    // BLS -> PQ Stage 3 hot-swap transition PqQc also round-trips cleanly.
    let mut bls_bits = DynamicBitset::new(21);
    for i in 0..15 {
        bls_bits.set(i, true);
    }
    let hotswap_qc = PqQc {
        block_num: 501,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(bls_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: Some(WireBlsSignature([0u8; 192])),
            signature_indices: Vec::new(),
        },
        pending_policy_sig: Some(PqQcPolicySig {
            strong_votes: Some(bls_bits),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0u16..15).collect(),
        }),
        signatures: dual_qc.signatures[..15].to_vec(),
    };
    let hotswap_bytes = hotswap_qc.to_fc_bytes().expect("encode hotswap");
    assert_eq!(
        PqQc::from_fc_bytes_exact(&hotswap_bytes, "hotswap_qc").expect("decode hotswap"),
        hotswap_qc
    );

    // Confirm constant guards are sane.
    assert_eq!(WIRE_MLDSA87_PUBLIC_KEY_LEN, 2592);
    assert_eq!(WIRE_MLDSA87_SIGNATURE_LEN, 4627);
    assert_eq!(WIRE_MLDSA65_PUBLIC_KEY_LEN, 1952);
    assert_eq!(WIRE_MLDSA65_SIGNATURE_LEN, 3309);
    assert_eq!(WIRE_FNDSA512_PUBLIC_KEY_LEN, 897);
    assert_eq!(WIRE_FNDSA512_SIGNATURE_LEN, 666);
    assert_eq!(WIRE_FNDSA1024_PUBLIC_KEY_LEN, 1793);
    assert_eq!(WIRE_FNDSA1024_SIGNATURE_LEN, 1280);
    assert_eq!(WIRE_LMS_PUBLIC_KEY_LEN, 56);
    const {
        assert!(MAX_WIRE_LMS_SIGNATURE_LEN >= 16 * 1024);
    }

    // Also verify new WireFinalizerPublicKey tags (3=MlDsa65, 4=FnDsa512, 5=FnDsa1024) round-trip.
    let m65_sk = MlDsa65SecretKey::generate_from_seed(&[0x65u8; 32]);
    let f512_sk = FnDsa512SecretKey::generate_from_seed(&[0x51u8; 32]);
    let f1024_sk = FnDsa1024SecretKey::generate_from_seed(&[0x10u8; 32]);
    for (fpk, expected_tag) in [
        (
            WireFinalizerPublicKey::MlDsa65(m65_sk.public_key().into_boxed()),
            3u32,
        ),
        (
            WireFinalizerPublicKey::FnDsa512(f512_sk.public_key().into_boxed()),
            4u32,
        ),
        (
            WireFinalizerPublicKey::FnDsa1024(f1024_sk.public_key().into_boxed()),
            5u32,
        ),
    ] {
        assert_eq!(fpk.key_type_tag(), expected_tag);
        let bytes = fpk.to_fc_bytes().unwrap();
        assert_eq!(
            WireFinalizerPublicKey::from_fc_bytes_exact(&bytes, "fpk").unwrap(),
            fpk
        );
    }
}

#[test]
fn pq_devnet_spec_parses_and_stays_strictly_isolated_from_vaulta_and_existing_specs() {
    let dir = specs_dir();
    let pq_spec = ChainSpec::from_toml_file(dir.join("pq-devnet.toml")).expect("parse pq-devnet");
    assert_eq!(pq_spec.network.name, "pq-devnet");
    assert_eq!(
        pq_spec.network.chain_id.to_string(),
        "0000000000000000000000000000000000000000000000000000000000000001"
    );
    assert_eq!(pq_spec.timing.block_interval_ms, 500);
    assert_eq!(pq_spec.timing.blocks_per_round, 12);
    assert_eq!(pq_spec.identity.system_account.to_string(), "eosio");
    assert_eq!(pq_spec.identity.default_key_prefix, "PUB_");

    // PQ devnet enables K1/R1/WA/BLS + MLDSA/ML-DSA-87 + MLDSA65/ML-DSA-65 + LMS/HSS + FNDSA512/1024.
    for kt in [
        "K1",
        "R1",
        "WA",
        "BLS",
        "MLDSA",
        "ML-DSA-87",
        "MLDSA65",
        "ML-DSA-65",
        "LMS",
        "HSS",
        "FNDSA512",
        "FN-DSA-512",
        "FALCON-512",
        "FNDSA1024",
        "FN-DSA-1024",
        "FALCON-1024",
    ] {
        assert!(
            pq_spec.supports_key_type(kt),
            "pq-devnet should support {kt}"
        );
    }
    assert!(!pq_spec.supports_key_type("EM"));
    assert!(!pq_spec.supports_key_type("ED"));
    for intrinsic in ["mldsa_verify", "lms_verify", "fndsa_verify"] {
        assert!(
            pq_spec
                .extensions
                .custom_intrinsics
                .iter()
                .any(|s| s == intrinsic),
            "pq-devnet should enable {intrinsic}"
        );
    }
    assert!(
        pq_spec
            .extensions
            .custom_features
            .iter()
            .any(|s| s == "pq_signatures")
    );
    assert!(
        pq_spec
            .extensions
            .custom_features
            .iter()
            .any(|s| s == "pq_savanna_finality")
    );

    // Non-Goal #2 isolation: vaulta.toml and ALL existing public chain specs strictly reject ALL PQ keys!
    for existing in [
        "vaulta.toml",
        "telos.toml",
        "jungle4.toml",
        "alcor-testnet.toml",
    ] {
        let spec = ChainSpec::from_toml_file(dir.join(existing))
            .unwrap_or_else(|e| panic!("failed to parse {existing}: {e}"));
        for pq_kt in [
            "MLDSA",
            "ML-DSA-87",
            "MLDSA65",
            "ML-DSA-65",
            "LMS",
            "HSS",
            "FNDSA512",
            "FN-DSA-512",
            "FNDSA1024",
            "FN-DSA-1024",
        ] {
            assert!(
                !spec.supports_key_type(pq_kt),
                "Non-Goal #2 violation: existing spec {existing} must NOT enable {pq_kt}"
            );
        }
    }

    // Empty default ForkExtensions must remain strictly K1/R1/WA/BLS.
    let empty_ext = ForkExtensions::default();
    assert!(empty_ext.supports_key_type("K1"));
    assert!(empty_ext.supports_key_type("R1"));
    assert!(empty_ext.supports_key_type("WA"));
    assert!(empty_ext.supports_key_type("BLS"));
    for disallowed in [
        "EM",
        "ED",
        "MLDSA",
        "ML-DSA-87",
        "MLDSA65",
        "ML-DSA-65",
        "LMS",
        "HSS",
        "FNDSA512",
        "FNDSA1024",
    ] {
        assert!(!empty_ext.supports_key_type(disallowed));
    }
}

#[test]
fn measure_15_of_21_savanna_pq_qc_wire_sizes_and_verify_timings() {
    const QUORUM: usize = 15;
    const COMMITTEE: usize = 21;
    const BLOCK_BUDGET_BYTES: f64 = 1_048_576.0;

    let finality_digest = sha256(b"savanna-15-of-21-pq-qc-benchmark-block-1000");
    let mut strong_bits = DynamicBitset::new(COMMITTEE);
    for i in 0..QUORUM {
        strong_bits.set(i, true);
    }

    // 1. ML-DSA-87 (15-of-21)
    let mldsa_keys: Vec<MlDsaSecretKey> = (0u8..QUORUM as u8)
        .map(|i| MlDsaSecretKey::generate_from_seed(&[i.wrapping_add(0x10); 32]))
        .collect();
    let mldsa_pks: Vec<MlDsaPublicKey> =
        mldsa_keys.iter().map(MlDsaSecretKey::public_key).collect();
    let mldsa_entries: Vec<PqQcSignatureEntry> = mldsa_keys
        .iter()
        .zip(mldsa_pks.iter())
        .map(|(sk, pk)| {
            let sig = sk.sign(finality_digest.as_bytes()).expect("mldsa sign");
            PqQcSignatureEntry {
                key_hint: pk.key_hint(),
                signature: PqQcVoteSignature::MlDsa87(sig.into_boxed()),
            }
        })
        .collect();
    let mldsa_qc = PqQc {
        block_num: 1000,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(strong_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0..QUORUM as u16).collect(),
        },
        pending_policy_sig: None,
        signatures: mldsa_entries,
    };
    let mldsa_wire = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: mldsa_qc.clone(),
    }))
    .to_extension()
    .expect("encode mldsa qc");

    let t0 = Instant::now();
    for (pk, entry) in mldsa_pks.iter().zip(mldsa_qc.signatures.iter()) {
        let PqQcVoteSignature::MlDsa87(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        let sig = MlDsaSignature::from_boxed(sig_bytes.clone());
        assert!(mldsa_verify(pk, finality_digest.as_bytes(), &sig).expect("mldsa verify"));
    }
    let mldsa_verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. ML-DSA-65 (15-of-21)
    let m65_keys: Vec<MlDsa65SecretKey> = (0u8..QUORUM as u8)
        .map(|i| MlDsa65SecretKey::generate_from_seed(&[i.wrapping_add(0x20); 32]))
        .collect();
    let m65_pks: Vec<MlDsa65PublicKey> =
        m65_keys.iter().map(MlDsa65SecretKey::public_key).collect();
    let m65_entries: Vec<PqQcSignatureEntry> = m65_keys
        .iter()
        .zip(m65_pks.iter())
        .map(|(sk, pk)| {
            let sig = sk.sign(finality_digest.as_bytes()).expect("mldsa65 sign");
            PqQcSignatureEntry {
                key_hint: pk.key_hint(),
                signature: PqQcVoteSignature::MlDsa65(sig.into_boxed()),
            }
        })
        .collect();
    let m65_qc = PqQc {
        block_num: 1000,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(strong_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0..QUORUM as u16).collect(),
        },
        pending_policy_sig: None,
        signatures: m65_entries,
    };
    let m65_wire = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: m65_qc.clone(),
    }))
    .to_extension()
    .expect("encode mldsa65 qc");

    let t0 = Instant::now();
    for (pk, entry) in m65_pks.iter().zip(m65_qc.signatures.iter()) {
        let PqQcVoteSignature::MlDsa65(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        let sig = MlDsa65Signature::from_boxed(sig_bytes.clone());
        assert!(mldsa65_verify(pk, finality_digest.as_bytes(), &sig).expect("mldsa65 verify"));
    }
    let m65_verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 3. FN-DSA-512 (Falcon-512, 15-of-21)
    let f512_keys: Vec<FnDsa512SecretKey> = (0u8..QUORUM as u8)
        .map(|i| FnDsa512SecretKey::generate_from_seed(&[i.wrapping_add(0x30); 32]))
        .collect();
    let f512_pks: Vec<FnDsa512PublicKey> = f512_keys
        .iter()
        .map(FnDsa512SecretKey::public_key)
        .collect();
    let f512_entries: Vec<PqQcSignatureEntry> = f512_keys
        .iter()
        .zip(f512_pks.iter())
        .map(|(sk, pk)| {
            let sig = sk.sign(finality_digest.as_bytes()).expect("fndsa512 sign");
            PqQcSignatureEntry {
                key_hint: pk.key_hint(),
                signature: PqQcVoteSignature::FnDsa512(sig.into_boxed()),
            }
        })
        .collect();
    let f512_qc = PqQc {
        block_num: 1000,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(strong_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0..QUORUM as u16).collect(),
        },
        pending_policy_sig: None,
        signatures: f512_entries,
    };
    let f512_wire = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: f512_qc.clone(),
    }))
    .to_extension()
    .expect("encode fndsa512 qc");

    let t0 = Instant::now();
    for (pk, entry) in f512_pks.iter().zip(f512_qc.signatures.iter()) {
        let PqQcVoteSignature::FnDsa512(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        let sig = FnDsa512Signature::from_boxed(sig_bytes.clone());
        assert!(fndsa512_verify(pk, finality_digest.as_bytes(), &sig).expect("fndsa512 verify"));
    }
    let f512_verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 4. FN-DSA-1024 (Falcon-1024, 15-of-21)
    let f1024_keys: Vec<FnDsa1024SecretKey> = (0u8..QUORUM as u8)
        .map(|i| FnDsa1024SecretKey::generate_from_seed(&[i.wrapping_add(0x50); 32]))
        .collect();
    let f1024_pks: Vec<FnDsa1024PublicKey> = f1024_keys
        .iter()
        .map(FnDsa1024SecretKey::public_key)
        .collect();
    let f1024_entries: Vec<PqQcSignatureEntry> = f1024_keys
        .iter()
        .zip(f1024_pks.iter())
        .map(|(sk, pk)| {
            let sig = sk.sign(finality_digest.as_bytes()).expect("fndsa1024 sign");
            PqQcSignatureEntry {
                key_hint: pk.key_hint(),
                signature: PqQcVoteSignature::FnDsa1024(sig.into_boxed()),
            }
        })
        .collect();
    let f1024_qc = PqQc {
        block_num: 1000,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(strong_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0..QUORUM as u16).collect(),
        },
        pending_policy_sig: None,
        signatures: f1024_entries,
    };
    let f1024_wire = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: f1024_qc.clone(),
    }))
    .to_extension()
    .expect("encode fndsa1024 qc");

    let t0 = Instant::now();
    for (pk, entry) in f1024_pks.iter().zip(f1024_qc.signatures.iter()) {
        let PqQcVoteSignature::FnDsa1024(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        let sig = FnDsa1024Signature::from_boxed(sig_bytes.clone());
        assert!(fndsa1024_verify(pk, finality_digest.as_bytes(), &sig).expect("fndsa1024 verify"));
    }
    let f1024_verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 5. LMS_SHA256_M32_H25 W4 (15-of-21 real RFC 8554 2,988 B signatures)
    let (lms_w4_pks, lms_w4_qc, lms_w4_wire, lms_w4_verify_ms) = benchmark_lms_15_of_21(
        LmsParamSet::H25_W4,
        &strong_bits,
        finality_digest.as_bytes(),
    );
    assert_eq!(lms_w4_pks.len(), QUORUM);
    assert_eq!(lms_w4_qc.unique_signature_count(), QUORUM);

    // 6. LMS_SHA256_M32_H25 W8 (15-of-21 real RFC 8554 1,932 B signatures)
    let (lms_w8_pks, lms_w8_qc, lms_w8_wire, lms_w8_verify_ms) = benchmark_lms_15_of_21(
        LmsParamSet::H25_W8,
        &strong_bits,
        finality_digest.as_bytes(),
    );
    assert_eq!(lms_w8_pks.len(), QUORUM);
    assert_eq!(lms_w8_qc.unique_signature_count(), QUORUM);

    println!(
        "\n=== Measured 15-of-21 Savanna PQ QC Benchmarks (1 MiB block budget) ===\n\
         FN-DSA-512  (666 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms\n\
         FN-DSA-1024(1280 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms\n\
         LMS H25 W8 (1932 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms\n\
         LMS H25 W4 (2988 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms\n\
         ML-DSA-65  (3309 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms\n\
         ML-DSA-87  (4627 B) : {:>6} B ({:>5.2} KiB, {:>4.2}% of 1 MiB) | 15-sig verify (1c): {:>7.3} ms",
        f512_wire.data.len(),
        f512_wire.data.len() as f64 / 1024.0,
        (f512_wire.data.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        f512_verify_ms,
        f1024_wire.data.len(),
        f1024_wire.data.len() as f64 / 1024.0,
        (f1024_wire.data.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        f1024_verify_ms,
        lms_w8_wire.len(),
        lms_w8_wire.len() as f64 / 1024.0,
        (lms_w8_wire.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        lms_w8_verify_ms,
        lms_w4_wire.len(),
        lms_w4_wire.len() as f64 / 1024.0,
        (lms_w4_wire.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        lms_w4_verify_ms,
        m65_wire.data.len(),
        m65_wire.data.len() as f64 / 1024.0,
        (m65_wire.data.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        m65_verify_ms,
        mldsa_wire.data.len(),
        mldsa_wire.data.len() as f64 / 1024.0,
        (mldsa_wire.data.len() as f64 / BLOCK_BUDGET_BYTES) * 100.0,
        mldsa_verify_ms,
    );

    // Sanity bounds for all 6 schemes:
    assert!((10_000..=11_000).contains(&f512_wire.data.len()));
    assert!((19_000..=20_500).contains(&f1024_wire.data.len()));
    assert!((29_000..=31_000).contains(&lms_w8_wire.len()));
    assert!((44_500..=46_500).contains(&lms_w4_wire.len()));
    assert!((49_500..=51_000).contains(&m65_wire.data.len()));
    assert!((69_000..=71_000).contains(&mldsa_wire.data.len()));
}

fn benchmark_lms_15_of_21(
    param_set: LmsParamSet,
    strong_bits: &DynamicBitset,
    msg: &[u8],
) -> (Vec<LmsPublicKey>, PqQc, Vec<u8>, f64) {
    const QUORUM: usize = 15;
    let mut pks = Vec::with_capacity(QUORUM);
    let mut entries = Vec::with_capacity(QUORUM);
    for i in 0..QUORUM as u8 {
        let seed = [i.wrapping_add(0x40); 32];
        let id = [i.wrapping_add(0x80); 16];
        let (pk, sig) = build_single_leaf_lms_proof(&seed, id, param_set, msg);
        entries.push(PqQcSignatureEntry {
            key_hint: pk.key_hint(),
            signature: PqQcVoteSignature::LmsHss(sig.to_bytes()),
        });
        pks.push(pk);
    }
    let qc = PqQc {
        block_num: 1000,
        active_policy_sig: PqQcPolicySig {
            strong_votes: Some(strong_bits.clone()),
            weak_votes: None,
            bls_aggregate_sig: None,
            signature_indices: (0..QUORUM as u16).collect(),
        },
        pending_policy_sig: None,
        signatures: entries,
    };
    let wire = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
        qc: qc.clone(),
    }))
    .to_extension()
    .expect("encode lms qc")
    .data;

    let t0 = Instant::now();
    for (pk, entry) in pks.iter().zip(qc.signatures.iter()) {
        let PqQcVoteSignature::LmsHss(ref sig_bytes) = entry.signature else {
            unreachable!()
        };
        let sig = LmsSignature::from_bytes(sig_bytes).expect("parse lms sig");
        assert!(lms_verify(pk, msg, &sig).expect("lms verify"));
    }
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (pks, qc, wire, verify_ms)
}

#[test]
fn mldsa_fips204_matches_noble_post_quantum_60_case_oracle_corpus() {
    use antelope_crypto::{
        MLDSA_MAX_CONTEXT_LEN, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN,
        MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN, MLDSA87_PUBLIC_KEY_LEN,
        MLDSA87_SIGNATURE_LEN, mldsa_fips204_verify_bytes,
    };

    let raw: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/mldsa_oracle_corpus.json"))
            .expect("parse mldsa_oracle_corpus.json");
    let max_message_size = raw["max_message_size"].as_u64().expect("max_message_size") as usize;
    assert_eq!(max_message_size, 65_536);

    let keys_obj = raw["keys"].as_object().expect("keys object");
    let mut keys: std::collections::BTreeMap<u32, Vec<u8>> = std::collections::BTreeMap::new();
    for (k, v) in keys_obj {
        let lvl: u32 = k.parse().expect("level key");
        keys.insert(lvl, hex::decode(v.as_str().expect("key hex")).expect("hex"));
    }
    assert_eq!(keys[&44].len(), MLDSA44_PUBLIC_KEY_LEN);
    assert_eq!(keys[&65].len(), MLDSA65_PUBLIC_KEY_LEN);
    assert_eq!(keys[&87].len(), MLDSA87_PUBLIC_KEY_LEN);

    let cases = raw["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 60);

    type ValidCaseBytes = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    let mut first_valid_by_level: std::collections::BTreeMap<u32, ValidCaseBytes> =
        std::collections::BTreeMap::new();

    for c in cases {
        let level = c["level"].as_u64().expect("level") as u32;
        let name = c["case"].as_str().expect("case");
        let expect = c["expect"].as_i64().expect("expect") as i32;
        let noble_valid = c["noble_valid"].as_bool().expect("noble_valid");
        let ctx = hex::decode(c["ctx"].as_str().expect("ctx")).expect("ctx hex");
        let sig = hex::decode(c["sig"].as_str().expect("sig")).expect("sig hex");
        let pk = match c.get("pub").and_then(|v| v.as_str()) {
            Some(h) => hex::decode(h).expect("pub hex"),
            None => keys[&level].clone(),
        };
        let msg = if let Some(rep) = c.get("msg_repeat").and_then(|v| v.as_array()) {
            let b = hex::decode(rep[0].as_str().expect("rep hex")).expect("rep byte")[0];
            let n = rep[1].as_u64().expect("rep count") as usize;
            vec![b; n]
        } else {
            hex::decode(c["msg"].as_str().expect("msg")).expect("msg hex")
        };

        let ok = mldsa_fips204_verify_bytes(&pk, &msg, &ctx, &sig)
            .unwrap_or_else(|e| panic!("unexpected error on ML-DSA-{level}/{name}: {e}"));
        assert_eq!(
            ok, noble_valid,
            "FIPS 204 mismatch vs @noble/post-quantum on ML-DSA-{level} / {name}"
        );
        let host_rc = if msg.len() <= max_message_size && ok {
            0
        } else {
            -1
        };
        assert_eq!(
            host_rc, expect,
            "host return code mismatch on ML-DSA-{level} / {name}"
        );
        if ok {
            valid_count += 1;
            first_valid_by_level
                .entry(level)
                .or_insert_with(|| (pk, msg, ctx, sig));
        } else {
            invalid_count += 1;
        }
    }
    assert_eq!(valid_count, 21); // 7 valid per level (including 64 KiB + 1 valid in crypto layer)
    assert_eq!(invalid_count, 39);

    // Negative size / context / key_hint-prefix rejections:
    let (pk44, msg44, ctx44, sig44) = &first_valid_by_level[&44];
    let (pk65, _, _, sig65) = &first_valid_by_level[&65];
    let (pk87, _, _, sig87) = &first_valid_by_level[&87];
    assert_eq!(sig44.len(), MLDSA44_SIGNATURE_LEN);
    assert_eq!(sig65.len(), MLDSA65_SIGNATURE_LEN);
    assert_eq!(sig87.len(), MLDSA87_SIGNATURE_LEN);

    // 256-byte context rejected cleanly (Ok(false)).
    let ctx256 = vec![0xAAu8; MLDSA_MAX_CONTEXT_LEN + 1];
    assert!(!mldsa_fips204_verify_bytes(pk44, msg44, &ctx256, sig44).unwrap());

    // Cross-level mismatches and key_hint-prefixed wire payloads strictly rejected.
    assert!(!mldsa_fips204_verify_bytes(pk44, msg44, ctx44, sig87).unwrap());
    assert!(!mldsa_fips204_verify_bytes(pk87, msg44, ctx44, sig44).unwrap());
    assert!(!mldsa_fips204_verify_bytes(pk65, msg44, ctx44, sig87).unwrap());
    let mut hinted65 = vec![0u8; 32];
    hinted65.extend_from_slice(sig65);
    assert!(!mldsa_fips204_verify_bytes(pk65, msg44, ctx44, &hinted65).unwrap());
    let mut hinted87 = vec![0u8; 32];
    hinted87.extend_from_slice(sig87);
    assert!(!mldsa_fips204_verify_bytes(pk87, msg44, ctx44, &hinted87).unwrap());
    assert!(!mldsa_fips204_verify_bytes(&[], &[], &[], &[]).unwrap());
}

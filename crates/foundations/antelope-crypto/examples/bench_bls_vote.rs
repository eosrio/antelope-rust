//! Run in release mode, with and without `--features native-blst`:
//! `cargo run --release -p antelope-crypto --example bench_bls_vote`

use std::{hint::black_box, time::Instant};

use antelope_crypto::bls::{PreparedBlsMessage, bls_verify_prepared_message_returning_vote};
use antelope_crypto::{
    bls_public_key_from_secret, bls_secret_key_from_seed, bls_sign, savanna_weak_digest, sha256,
};

fn main() {
    const FINALIZERS: u8 = 21;
    const ROUNDS: u32 = 8;
    let digest = sha256(b"Savanna vote verification benchmark");
    let messages: [&[u8]; 2] = [digest.as_bytes(), &savanna_weak_digest(&digest)];
    let prepared = messages.map(PreparedBlsMessage::new);
    let votes: Vec<_> = (0..FINALIZERS)
        .map(|i| {
            let kind = usize::from(i % 3 == 0);
            let key = bls_secret_key_from_seed(&[i; 32]).unwrap();
            let pk = bls_public_key_from_secret(&key).unwrap();
            let sig = bls_sign(&key, messages[kind]).unwrap();
            (pk, sig, &prepared[kind])
        })
        .collect();
    let verify_round = || {
        for (pk, sig, message) in &votes {
            let vote = bls_verify_prepared_message_returning_vote(
                black_box(pk),
                black_box(*message),
                black_box(sig),
            )
            .unwrap();
            assert!(black_box(vote).is_some());
        }
    };
    verify_round();
    let start = Instant::now();
    for _ in 0..ROUNDS {
        verify_round();
    }
    let count = u32::from(FINALIZERS) * ROUNDS;
    let ms_per_vote = start.elapsed().as_secs_f64() * 1_000.0 / f64::from(count);
    println!("{count} prepared Savanna votes: {ms_per_vote:.3} ms/vote");
}

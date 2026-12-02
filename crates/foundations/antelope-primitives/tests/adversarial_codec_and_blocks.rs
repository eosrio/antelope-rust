//! Independent Spring-derived adversarial tests for `antelope-primitives`
//! (Fork #1: `fc::raw` varuint32/varint32/raw-string semantics;
//!  Fork #4: header/block extension trailing bytes & `protocol_feature_activation` /
//!           `additional_block_signatures` unpack validation).
//!
//! All assertions are derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/libfc/include/fc/io/raw.hpp` (`unsigned_int`, `signed_int`, `std::string`)
//! - `libraries/chain/include/eosio/chain/types.hpp` (`decompose::extract`)
//! - `libraries/chain/protocol_feature_activation.cpp` (`reflector_init`)
//! - `libraries/chain/block.cpp` (`additional_block_signatures_extension::reflector_init`)
//! - `libraries/chain/block_header.cpp` (`validate_and_extract_header_extensions`)

use antelope_primitives::block::{
    AdditionalBlockSignaturesExtension, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, Extension, FinalityExtension, HeaderExtension, KeyWeight,
    ProducerAuthority, ProducerAuthoritySchedule, ProducerScheduleChangeExtension,
    ProtocolFeatureActivation, Qc, QcClaim, QcSig, QuorumCertificateExtension, WireBlsSignature,
    WirePublicKey, WireSignature, WireWebAuthnSignature,
};
use antelope_primitives::codec::{CodecError, FcDecode, FcEncode, FcRawString, FcReader, FcWriter};
use antelope_primitives::{BlockSlot, Checksum256, DynamicBitset, Name};

// =============================================================================
// Fork #1: fc::raw::unpack(unsigned_int) — stops after 5 bytes, truncates to u32
// =============================================================================

#[test]
fn fork1_read_varuint32_five_byte_truncation_without_error() {
    // Spring raw.hpp:245-253:
    //   uint64_t v = 0; char b = 0; uint8_t by = 0;
    //   do { s.get(b); v |= uint32_t(uint8_t(b) & 0x7f) << by; by += 7; }
    //   while (uint8_t(b) & 0x80 && by < 32);
    //   vi.value = static_cast<uint32_t>(v);
    //
    // 5th byte has high bits above bit 31 (e.g. 0x10..0x7f) with continuation clear:
    // MUST NOT error; shifts modulo/truncated into u32.
    let cases: &[(&[u8], u32)] = &[
        // Normal u32::MAX (5th byte = 0x0f)
        (&[0xff, 0xff, 0xff, 0xff, 0x0f], u32::MAX),
        // 5th byte 0x10 -> (0x10u32 << 28) == 0
        (&[0x80, 0x80, 0x80, 0x80, 0x10], 0),
        // 5th byte 0x70 -> (0x70u32 << 28) == 0
        (&[0x80, 0x80, 0x80, 0x80, 0x70], 0),
        // 5th byte 0x1f -> (0x1fu32 << 28) == 0xf000_0000 -> full u32::MAX
        (&[0xff, 0xff, 0xff, 0xff, 0x1f], u32::MAX),
        // 5th byte 0x7f -> (0x7fu32 << 28) == 0xf000_0000
        (&[0xff, 0xff, 0xff, 0xff, 0x7f], u32::MAX),
        // Low bits preserved while 5th byte upper bits are truncated
        (&[0x81, 0x80, 0x80, 0x80, 0x20], 1),
        (&[0x85, 0x80, 0x80, 0x80, 0x72], 0x2000_0005),
    ];

    for &(wire, expected) in cases {
        let mut r = FcReader::new(wire);
        let got = r
            .read_varuint32()
            .unwrap_or_else(|e| panic!("Spring accepts varuint32 {wire:02x?}, got err: {e}"));
        assert_eq!(got, expected, "varuint32 mismatch for {wire:02x?}");
        assert_eq!(r.remaining(), 0, "must consume all 5 bytes for {wire:02x?}");
    }
}

#[test]
fn fork1_read_varuint32_five_byte_continuation_bit_stops_at_5_bytes() {
    // When the 5th byte has continuation bit 0x80 set, by becomes 35 (>= 32),
    // so Spring stops reading IMMEDIATELY after byte 4 and leaves byte 5 in the stream!
    let cases: &[(&[u8], u32, u8)] = &[
        // All 0xff: consumes 5 bytes -> 0xffff_ffff, leaves 0x42
        (&[0xff, 0xff, 0xff, 0xff, 0xff, 0x42], u32::MAX, 0x42),
        // 5th byte = 0x80 (continuation set, payload 0): consumes 5 bytes -> 0, leaves 0x99
        (&[0x80, 0x80, 0x80, 0x80, 0x80, 0x99], 0, 0x99),
        // 5th byte = 0x90 (continuation set, payload 0x10 << 28 == 0): -> 0, leaves 0x55
        (&[0x80, 0x80, 0x80, 0x80, 0x90, 0x55], 0, 0x55),
        // 5th byte = 0xf2 (continuation set, payload 0x72 << 28 == 0x2000_0000): leaves 0xab
        (&[0x85, 0x80, 0x80, 0x80, 0xf2, 0xab], 0x2000_0005, 0xab),
    ];

    for &(wire, expected, expected_next_byte) in cases {
        let mut r = FcReader::new(wire);
        let got = r
            .read_varuint32()
            .unwrap_or_else(|e| panic!("Spring stops after 5 bytes for {wire:02x?}, got err: {e}"));
        assert_eq!(got, expected, "varuint32 mismatch for {wire:02x?}");
        assert_eq!(r.position(), 5, "must stop at exactly 5 bytes");
        assert_eq!(r.remaining(), 1, "6th byte must remain unread");
        assert_eq!(r.read_u8().unwrap(), expected_next_byte);
    }

    // Even with ONLY 5 bytes where the 5th byte has 0x80 set (no 6th byte at all!),
    // Spring does NOT attempt to read a 6th byte and succeeds without EOF.
    let mut r = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x81]);
    assert_eq!(r.read_varuint32().unwrap(), 0x1000_0000);
    assert_eq!(r.remaining(), 0);
}

#[test]
fn fork1_read_varuint32_truncated_before_5_bytes_still_eofs() {
    for wire in [&[][..], &[0x80], &[0x80, 0x80], &[0x80, 0x80, 0x80, 0x80]] {
        let mut r = FcReader::new(wire);
        assert!(
            matches!(r.read_varuint32(), Err(CodecError::UnexpectedEof { .. })),
            "truncated varuint32 {wire:02x?} must return UnexpectedEof"
        );
    }
}

// =============================================================================
// Fork #1: fc::raw::unpack(signed_int) — unbounded loop + zigzag truncation
// =============================================================================

#[test]
fn fork1_read_varint32_unbounded_length_and_truncation() {
    // Spring raw.hpp:235-243:
    //   uint32_t v = 0; char b = 0; int by = 0;
    //   do { s.get(b); v |= uint32_t(uint8_t(b) & 0x7f) << by; by += 7; }
    //   while (uint8_t(b) & 0x80);
    //   vi.value = (v >> 1) ^ (~(v & 1) + 1ull);
    //
    // 1. 5-byte varint32 with upper bits >= 32 truncated without error:
    //    [0x80, 0x80, 0x80, 0x80, 0x10] -> v = 0 -> zigzag(0) = 0
    let mut r5 = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    assert_eq!(r5.read_varint32().unwrap(), 0);
    assert_eq!(r5.remaining(), 0);

    // 2. 6-byte varint32 (exceeding 5 bytes!) with trailing sentinel byte 0x77:
    //    raw.hpp has NO `by < 32` bound on `signed_int`, so it MUST keep consuming
    //    until a byte without 0x80 is reached!
    //    v = 2 (byte 0 = 0x82, bytes 1..4 = 0x80, byte 5 = 0x00) -> zigzag(2) = +1
    let mut r6 = FcReader::new(&[0x82, 0x80, 0x80, 0x80, 0x80, 0x00, 0x77]);
    assert_eq!(r6.read_varint32().unwrap(), 1);
    assert_eq!(
        r6.position(),
        6,
        "signed_int must consume all 6 continuation bytes"
    );
    assert_eq!(r6.read_u8().unwrap(), 0x77);

    // 3. 7-byte varint32 -> v = 1 -> zigzag(1) = -1, leaving trailing 0x55
    let mut r7 = FcReader::new(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x55]);
    assert_eq!(r7.read_varint32().unwrap(), -1);
    assert_eq!(r7.position(), 7);
    assert_eq!(r7.read_u8().unwrap(), 0x55);

    // 4. Contrast with unsigned_int: 5 bytes all with 0x80 set and EOF -> MUST EOF
    //    because signed_int does NOT stop at 5 bytes!
    let mut r_eof = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x80]);
    assert!(
        matches!(r_eof.read_varint32(), Err(CodecError::UnexpectedEof { .. })),
        "unterminated 5-byte signed_int must hit UnexpectedEof (no 5-byte cutoff)"
    );
}

// =============================================================================
// Fork #1: non-UTF-8 raw string bytes (Spring std::string unpacks as vector<char>)
// =============================================================================

#[test]
fn fork1_non_utf8_raw_string_bytes_accepted() {
    // Spring raw.hpp:315-320 unpacks std::string as std::vector<char> with zero UTF-8 checks.
    // Raw bytes containing invalid UTF-8 sequences (0xff, 0xfe, lone continuation 0x80,
    // embedded NUL 0x00) must decode losslessly as raw bytes without error.
    let raw_payload: &[u8] = &[0xff, 0xfe, 0x80, 0x00, 0xc3, 0x28, b'A'];
    let mut w = FcWriter::new();
    w.write_bytes(raw_payload).unwrap();
    let encoded = w.into_bytes();

    // `read_bytes`, `read_raw_string`, and `FcRawString` decode exact length-prefixed raw bytes
    // with ZERO UTF-8 validation (identical wire layout to C++ `fc::raw::unpack(std::string)`).
    let mut r = FcReader::new(&encoded);
    assert_eq!(r.read_bytes().unwrap(), raw_payload);
    assert_eq!(r.remaining(), 0);

    let mut r2 = FcReader::new(&encoded);
    assert_eq!(r2.read_raw_string().unwrap(), raw_payload);
    assert_eq!(r2.remaining(), 0);

    let mut w_raw = FcWriter::new();
    w_raw.write_raw_string(raw_payload).unwrap();
    assert_eq!(w_raw.as_slice(), encoded.as_slice());

    let raw_str = FcRawString::from_fc_bytes_exact(&encoded, "FcRawString").unwrap();
    assert_eq!(raw_str.0, raw_payload);

    // `WireWebAuthnSignature::client_json` is raw `Vec<u8>` so arbitrary non-UTF-8 and
    // NUL-containing bytes survive `fc::raw` round-trip without failing UTF-8 checks.
    let wa_sig = WireWebAuthnSignature {
        compact_signature: [0x21u8; 65],
        auth_data: vec![0xAA; 37],
        client_json: raw_payload.to_vec(),
    };
    let wa_bytes = wa_sig.to_fc_bytes().unwrap();
    let wa_decoded = WireWebAuthnSignature::from_fc_bytes(&wa_bytes).unwrap();
    assert_eq!(wa_decoded, wa_sig);
}

// =============================================================================
// Fork #4: Block/header extensions ignore trailing bytes AND reject empty/dup lists
// =============================================================================

fn sample_digest(byte: u8) -> Checksum256 {
    Checksum256::from_bytes([byte; 32])
}

fn minimal_block_header_with_extensions(exts: Vec<Extension>) -> BlockHeader {
    BlockHeader {
        timestamp: BlockSlot::new(100),
        producer: Name::from_raw(0x3210_0000_0000_0000),
        confirmed: 0,
        previous: Checksum256::from_bytes([0u8; 32]),
        transaction_mroot: Checksum256::from_bytes([0u8; 32]),
        action_mroot: Checksum256::from_bytes([0u8; 32]),
        schedule_version: 0,
        new_producers: None,
        header_extensions: exts,
    }
}

#[test]
fn fork4_header_extensions_ignore_trailing_bytes() {
    // Spring types.hpp:342: `result = fc::raw::unpack<head_t>( data );`
    // Does NOT assert that the extension's byte buffer is completely consumed!

    // 1. ID 0: ProtocolFeatureActivation + 4 trailing garbage bytes
    let pfa = ProtocolFeatureActivation {
        protocol_features: vec![sample_digest(0x11), sample_digest(0x22)],
    };
    let mut pfa_bytes = pfa.to_fc_bytes().unwrap();
    pfa_bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let pfa_ext = Extension {
        kind: 0,
        data: pfa_bytes,
    };

    let decoded_pfa = HeaderExtension::from_extension(&pfa_ext)
        .expect("Spring ignores trailing bytes in ProtocolFeatureActivation extension");
    assert_eq!(
        decoded_pfa,
        HeaderExtension::ProtocolFeatureActivation(pfa.clone())
    );

    // 2. ID 1: ProducerScheduleChangeExtension + trailing bytes
    let sched = ProducerScheduleChangeExtension(ProducerAuthoritySchedule {
        version: 1,
        producers: vec![ProducerAuthority {
            producer_name: Name::from_raw(0x3210_0000_0000_0000),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: WirePublicKey::K1([0x02; 33]),
                    weight: 1,
                }],
            }),
        }],
    });
    let mut sched_bytes = sched.to_fc_bytes().unwrap();
    sched_bytes.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    let sched_ext = Extension {
        kind: 1,
        data: sched_bytes,
    };
    let decoded_sched = HeaderExtension::from_extension(&sched_ext)
        .expect("Spring ignores trailing bytes in ProducerScheduleChangeExtension");
    assert_eq!(
        decoded_sched,
        HeaderExtension::ProducerScheduleChange(sched.clone())
    );

    // 3. ID 2: FinalityExtension + trailing bytes
    let fin = FinalityExtension {
        qc_claim: QcClaim {
            block_num: 42,
            is_strong_qc: true,
        },
        new_finalizer_policy_diff: None,
        new_proposer_policy_diff: None,
    };
    let mut fin_bytes = fin.to_fc_bytes().unwrap();
    fin_bytes.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05]);
    let fin_ext = Extension {
        kind: 2,
        data: fin_bytes,
    };
    let decoded_fin = HeaderExtension::from_extension(&fin_ext)
        .expect("Spring ignores trailing bytes in FinalityExtension");
    assert_eq!(decoded_fin, HeaderExtension::Finality(fin.clone()));

    // 4. Full BlockHeader::validate_and_extract_header_extensions with all 3 carrying trailing bytes
    let header = minimal_block_header_with_extensions(vec![pfa_ext, sched_ext, fin_ext]);
    let extracted = header
        .validate_and_extract_header_extensions()
        .expect("BlockHeader must accept valid ascending extensions with trailing bytes");
    assert_eq!(extracted.len(), 3);
    assert_eq!(
        extracted[0],
        HeaderExtension::ProtocolFeatureActivation(pfa)
    );
    assert_eq!(extracted[1], HeaderExtension::ProducerScheduleChange(sched));
    assert_eq!(extracted[2], HeaderExtension::Finality(fin));
}

#[test]
fn fork4_block_extensions_ignore_trailing_bytes() {
    // 1. ID 2: AdditionalBlockSignaturesExtension + trailing bytes
    let add_sigs = AdditionalBlockSignaturesExtension {
        signatures: vec![WireSignature::K1([0x1f; 65])],
    };
    let mut add_sigs_bytes = add_sigs.to_fc_bytes().unwrap();
    add_sigs_bytes.extend_from_slice(&[0x99, 0x88, 0x77]);
    let add_sigs_ext = Extension {
        kind: 2,
        data: add_sigs_bytes,
    };
    let decoded_add = BlockExtension::from_extension(&add_sigs_ext)
        .expect("Spring ignores trailing bytes in AdditionalBlockSignaturesExtension");
    assert_eq!(
        decoded_add,
        BlockExtension::AdditionalBlockSignatures(add_sigs)
    );

    // 2. ID 3: QuorumCertificateExtension + trailing bytes
    // Use point-at-infinity (all zeros) which is a valid BLS G2 point in Spring!
    let mut bits = DynamicBitset::new(1);
    bits.set(0, true);
    let qc_ext_val = QuorumCertificateExtension {
        qc: Qc {
            block_num: 10,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature([0u8; 192]),
            },
            pending_policy_sig: None,
        },
    };
    let mut qc_bytes = qc_ext_val.to_fc_bytes().unwrap();
    qc_bytes.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    let qc_ext = Extension {
        kind: 3,
        data: qc_bytes,
    };
    let decoded_qc = BlockExtension::from_extension(&qc_ext)
        .expect("Spring ignores trailing bytes in QuorumCertificateExtension");
    assert_eq!(
        decoded_qc,
        BlockExtension::QuorumCertificate(Box::new(qc_ext_val))
    );
}

#[test]
fn fork4_protocol_feature_activation_rejects_empty_list_at_unpack() {
    // Spring protocol_feature_activation.cpp:13:
    //   EOS_ASSERT( protocol_features.size() > 0, ill_formed_protocol_feature_activation, ... )
    let empty_wire = [0x00u8]; // varuint32(0)

    assert!(
        ProtocolFeatureActivation::from_fc_bytes(&empty_wire).is_err(),
        "empty protocol_feature_activation must be rejected at fc::raw unpack"
    );

    let ext = Extension {
        kind: 0,
        data: empty_wire.to_vec(),
    };
    assert!(
        HeaderExtension::from_extension(&ext).is_err(),
        "HeaderExtension::from_extension must reject empty protocol_feature_activation"
    );

    let header = minimal_block_header_with_extensions(vec![ext]);
    assert!(
        header.validate_and_extract_header_extensions().is_err(),
        "BlockHeader must reject empty protocol_feature_activation"
    );
}

#[test]
fn fork4_protocol_feature_activation_rejects_duplicate_digests_at_unpack() {
    // Spring protocol_feature_activation.cpp:17-25: rejects ANY repeated digest
    // (both adjacent and non-adjacent duplicates).
    let d_a = sample_digest(0xaa);
    let d_b = sample_digest(0xbb);

    for bad_list in [vec![d_a, d_a], vec![d_a, d_b, d_a]] {
        let mut w = FcWriter::new();
        w.write_varuint32(bad_list.len() as u32);
        for d in &bad_list {
            d.fc_encode(&mut w).unwrap();
        }
        let wire = w.into_bytes();

        assert!(
            ProtocolFeatureActivation::from_fc_bytes(&wire).is_err(),
            "duplicate digests in protocol_feature_activation must fail at unpack"
        );

        let ext = Extension {
            kind: 0,
            data: wire,
        };
        assert!(
            HeaderExtension::from_extension(&ext).is_err(),
            "HeaderExtension must reject duplicate protocol_feature_activation digests"
        );

        let header = minimal_block_header_with_extensions(vec![ext]);
        assert!(
            header.validate_and_extract_header_extensions().is_err(),
            "BlockHeader must reject duplicate protocol_feature_activation digests"
        );
    }
}

#[test]
fn fork4_additional_block_signatures_rejects_empty_and_duplicate_at_unpack() {
    // Spring block.cpp:4-21: `additional_block_signatures_extension::reflector_init()`
    // rejects empty signature vectors AND duplicate signatures.
    let empty_wire = [0x00u8];
    assert!(
        AdditionalBlockSignaturesExtension::from_fc_bytes(&empty_wire).is_err(),
        "empty additional_block_signatures_extension must fail at unpack"
    );
    assert!(
        BlockExtension::from_extension(&Extension {
            kind: 2,
            data: empty_wire.to_vec(),
        })
        .is_err()
    );

    let sig = WireSignature::K1([0x1f; 65]);
    let mut w = FcWriter::new();
    w.write_varuint32(2);
    sig.fc_encode(&mut w).unwrap();
    sig.fc_encode(&mut w).unwrap();
    let dup_wire = w.into_bytes();

    assert!(
        AdditionalBlockSignaturesExtension::from_fc_bytes(&dup_wire).is_err(),
        "duplicate signatures in additional_block_signatures_extension must fail at unpack"
    );
    assert!(
        BlockExtension::from_extension(&Extension {
            kind: 2,
            data: dup_wire,
        })
        .is_err()
    );
}

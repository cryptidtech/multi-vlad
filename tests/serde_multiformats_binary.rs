// SPDX-License-Identifier: Apache-2.0
#![cfg(not(feature = "pqc"))]
//! The serde pass of the multiformats wire form: the binary formats
//!
//! Binary formats carry the multiformats bytes of a VLAD: the Vlad sigil
//! varuint, then the multiformats bytes of the combined multisig. One
//! serialized value is one VLAD, so bytes behind the multisig reject
//! through the strict decode of the binary serde form. This target needs
//! the `serde` and `multiformats` features.
//!
//! The target pins the wire bytes the classical test key signs, so under
//! the `pqc` profile the target compiles empty: the `pqc` checks run in
//! `tests/checks.rs`, whose BLAKE3-512 cases cover the wire form there.

use multi_key::{EncodedMultikey, Multikey};
use multi_trait::Null;
use multi_vlad::Vlad;
use serde::{Deserialize, Serialize};
use serde_test::{Configure, Token, assert_tokens};

/// the deterministic ed25519 seed of the ephemeral test key
fn test_signing_key() -> Multikey {
    let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
    EncodedMultikey::try_from(s).unwrap().to_inner()
}

/// the VLAD the fixed test key signs over the container of `[0x0a, 0x0b,
/// 0x0c]`: the same container body the wire vector of the library pins, so
/// the binary pins of both targets name one VLAD
fn sample_vlad() -> (Vlad, Multikey) {
    let mk = test_signing_key();
    let vlad = multi_vlad::Builder::default()
        .with_signing_key(&mk)
        .with_message(&multi_vlad::container(&[0x0a, 0x0b, 0x0c]))
        .try_build()
        .unwrap();
    (vlad, mk)
}

/// the multiformats bytes of [`sample_vlad()`]: the Vlad sigil varuint
/// `87 24`, then the combined multisig — the multisig sigil varuint
/// `b9 24`, the attribute frame, the container message
/// `81 80 c1 06 42 0a 0b 0c`, and the 64-byte signature — behind it
static SAMPLE_WIREFORM: [u8; 84] = [
    0x87, 0x24, 0xb9, 0x24, 0x83, 0xa6, 0xc0, 0x06, 0x08, 0x81, 0x80, 0xc1, 0x06, 0x42, 0x0a, 0x0b,
    0x0c, 0x01, 0x00, 0x40, 0x64, 0x95, 0x01, 0x05, 0xb0, 0xe8, 0x24, 0x9b, 0x93, 0x1e, 0x4f, 0xc4,
    0x79, 0x0e, 0x20, 0x02, 0xd0, 0x10, 0x9d, 0xcf, 0x9b, 0x43, 0xbb, 0xce, 0xae, 0x9e, 0xe8, 0x84,
    0x9a, 0xcf, 0xe1, 0xe3, 0x59, 0x75, 0xc8, 0xd7, 0x09, 0x51, 0x5b, 0x11, 0x34, 0xbf, 0xa7, 0xc0,
    0xa5, 0x83, 0x69, 0x5c, 0xa3, 0xa0, 0xc2, 0x92, 0x46, 0x1e, 0xd3, 0xa5, 0xec, 0x15, 0x56, 0x4c,
    0x94, 0xbb, 0xb4, 0x07,
];

/// wrap `bytes` in a postcard byte string, the shape the binary serde form
/// reads
fn binary(bytes: &[u8]) -> Vec<u8> {
    postcard::to_stdvec(&bytes).unwrap()
}

/// the VLAD of the postcard-wrapped `bytes`
fn decode_serde(bytes: &[u8]) -> Result<Vlad, postcard::Error> {
    postcard::from_bytes::<Vlad>(&binary(bytes))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Wrapper {
    v: Vlad,
}

// the compact tokens carry the multiformats bytes

#[test]
fn test_compact_carries_the_multiformats_bytes() {
    let (vlad, _) = sample_vlad();
    let bytes: Vec<u8> = vlad.clone().into();
    assert_eq!(
        bytes, SAMPLE_WIREFORM,
        "the sigil varuint, the multisig frame, the container message, and the signature"
    );
    assert_tokens(&vlad.compact(), &[Token::BorrowedBytes(&SAMPLE_WIREFORM)]);
}

#[test]
fn test_null_compact_tokens() {
    use serde_test::assert_ser_tokens;

    // the Vlad sigil varuint, then the null multisig behind it
    assert_eq!(
        Vec::<u8>::from(Vlad::null()),
        [0x87, 0x24, 0xb9, 0x24, 0, 0, 0]
    );
    let null = Vlad::null();
    // the sentinel encodes; the strict decode rejects it, and
    // `Vlad::try_decode_allow_null` is the path that keeps it
    assert_ser_tokens(
        &null.compact(),
        &[Token::BorrowedBytes(&[0x87, 0x24, 0xb9, 0x24, 0, 0, 0])],
    );
}

// the binary formats carry the multiformats bytes

#[test]
fn test_postcard_round_trip() {
    let (vlad, mk) = sample_vlad();

    let bytes = postcard::to_stdvec(&vlad).unwrap();
    let decoded: Vlad = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, vlad);
    assert_eq!(
        decoded.message(),
        &multi_vlad::container(&[0x0a, 0x0b, 0x0c])
    );
    decoded.verify(&mk).unwrap();

    let w1 = Wrapper { v: vlad };
    let bytes = postcard::to_stdvec(&w1).unwrap();
    let w2: Wrapper = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(w1, w2);
}

// the strict rules: one serialized value is one VLAD

#[test]
fn test_serde_rejects_a_vlad_behind_the_multisig() {
    // The multiformats bytes of the sample VLAD, then a trailing byte
    let mut bytes = SAMPLE_WIREFORM.to_vec();
    bytes.push(0xFF);
    assert!(decode_serde(&bytes).is_err());
}

#[test]
fn test_serde_rejects_two_vlads_in_one_value() {
    // The multiformats bytes of the sample VLAD, then the first four bytes
    // of a second one: one serialized value is one VLAD
    let mut bytes = SAMPLE_WIREFORM.to_vec();
    bytes.extend_from_slice(&SAMPLE_WIREFORM[..4]);
    assert!(decode_serde(&bytes).is_err());
}

#[test]
fn test_serde_rejects_a_multisig_longer_than_the_input() {
    // The multiformats bytes of the sample VLAD with the last signature
    // byte dropped: the signature attribute claims 64 bytes, but only 63
    // follow
    let bytes = &SAMPLE_WIREFORM[..SAMPLE_WIREFORM.len() - 1];
    assert!(decode_serde(bytes).is_err());
}

#[test]
fn test_serde_rejects_a_foreign_sigil() {
    // The multisig sigil varuint is not the Vlad sigil, so the sigil check
    // rejects before any multisig decode
    let mut bytes = vec![0xb9, 0x24];
    bytes.extend_from_slice(&SAMPLE_WIREFORM[2..20]);
    assert!(decode_serde(&bytes).is_err());
}

#[test]
fn test_serde_rejects_a_truncated_input() {
    // Fewer bytes than the sigil varuint and the multisig frame need
    assert!(decode_serde(&SAMPLE_WIREFORM[..3]).is_err());
}

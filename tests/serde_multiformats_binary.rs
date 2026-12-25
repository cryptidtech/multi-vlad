// SPDX-License-Identifier: Apache-2.0
#![cfg(not(feature = "pqc"))]
//! The serde pass of the multiformats wire form: the binary formats
//!
//! Binary formats carry the multiformats bytes of a VLAD: the Vlad sigil
//! varuint, the length-prefixed container message, and the multihash of
//! the commit. One serialized value is one VLAD, so bytes behind the
//! digest reject through the strict decode of the binary serde form. This
//! target needs the `serde` and `multiformats` features.
//!
//! The target pins the wire bytes the classical test key signs, so under
//! the `pqc` profile the target compiles empty: the `pqc` checks run in
//! `tests/checks.rs`, whose BLAKE3-512 cases cover the wire form there.

use multi_key::{EncodedMultikey, Multikey};
use multi_sig::Multisig;
use multi_trait::Null;
use multi_vlad::{Minted, Vlad};
use serde::{Deserialize, Serialize};
use serde_test::{Configure, Token, assert_tokens};

/// the deterministic ed25519 seed of the ephemeral test key
fn test_signing_key() -> Multikey {
    let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
    EncodedMultikey::try_from(s).unwrap().to_inner()
}

/// the VLAD and the commit the fixed test key signs over the container of
/// `[0x0a, 0x0b, 0x0c]`: the same container body the wire vector of the
/// library pins, so the binary pins of both targets name one VLAD
fn sample_vlad() -> (Vlad, Multisig, Multikey) {
    let mk = test_signing_key();
    let Minted { vlad, commit } = multi_vlad::Builder::default()
        .with_signing_key(&mk)
        .with_message(&multi_vlad::container(&[0x0a, 0x0b, 0x0c]))
        .try_build()
        .unwrap();
    (vlad, commit, mk)
}

/// the multiformats bytes of [`sample_vlad()`]: the Vlad sigil varuint
/// `87 24`, the length-prefixed container message
/// `08 81 80 c1 06 42 0a 0b 0c`, and the multihash of the commit — the
/// BLAKE3 codec varuint `1e`, the 64-octet length `40`, and the digest —
/// behind it
static SAMPLE_WIREFORM: [u8; 77] = [
    0x87, 0x24, 0x08, 0x81, 0x80, 0xc1, 0x06, 0x42, 0x0a, 0x0b, 0x0c, 0x1e, 0x40, 0xb0, 0x02, 0x57,
    0x14, 0x2c, 0x90, 0x28, 0x51, 0xad, 0x44, 0xfa, 0x8b, 0xe9, 0x4e, 0x8c, 0x40, 0x74, 0x30, 0x2d,
    0x8c, 0x97, 0x8f, 0x9e, 0x25, 0x58, 0x95, 0xc1, 0xb1, 0x29, 0x45, 0xdb, 0xef, 0x6d, 0x1a, 0x42,
    0xfc, 0x08, 0x8e, 0x57, 0x0e, 0xc1, 0x98, 0x42, 0x9f, 0x23, 0xe9, 0xe1, 0x1b, 0xa5, 0xe0, 0x2b,
    0x41, 0x68, 0xae, 0x42, 0xf7, 0x98, 0x51, 0x8f, 0xbf, 0xbb, 0x6a, 0xe9, 0xc1,
];

/// the multiformats bytes of the null VLAD: the Vlad sigil varuint, the
/// empty message, and the null multihash
static NULL_WIREFORM: [u8; 5] = [0x87, 0x24, 0x00, 0x00, 0x00];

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
    let (vlad, _, _) = sample_vlad();
    let bytes: Vec<u8> = vlad.clone().into();
    assert_eq!(
        bytes, SAMPLE_WIREFORM,
        "the sigil varuint, the container message, and the commit digest"
    );
    assert_tokens(&vlad.compact(), &[Token::BorrowedBytes(&SAMPLE_WIREFORM)]);
}

#[test]
fn test_null_compact_tokens() {
    use serde_test::assert_ser_tokens;

    assert_eq!(Vec::<u8>::from(Vlad::null()), NULL_WIREFORM);
    let null = Vlad::null();
    // the sentinel encodes; the strict decode rejects it, and
    // `Vlad::try_decode_allow_null` is the path that keeps it
    assert_ser_tokens(&null.compact(), &[Token::BorrowedBytes(&NULL_WIREFORM)]);
    assert!(decode_serde(&NULL_WIREFORM).is_err());
    let (decoded, rest) = Vlad::try_decode_allow_null(&NULL_WIREFORM).unwrap();
    assert!(decoded.is_null());
    assert_eq!(rest.len(), 0);
}

// the binary formats carry the multiformats bytes

#[test]
fn test_postcard_round_trip() {
    let (vlad, commit, mk) = sample_vlad();

    let bytes = postcard::to_stdvec(&vlad).unwrap();
    let decoded: Vlad = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, vlad);
    assert_eq!(
        decoded.message(),
        &multi_vlad::container(&[0x0a, 0x0b, 0x0c])
    );
    decoded.verify(&commit, &mk).unwrap();

    let w1 = Wrapper { v: vlad };
    let bytes = postcard::to_stdvec(&w1).unwrap();
    let w2: Wrapper = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(w1, w2);
}

// the strict rules: one serialized value is one VLAD

#[test]
fn test_serde_rejects_a_vlad_behind_the_digest() {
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
fn test_serde_rejects_a_digest_longer_than_the_input() {
    // The multiformats bytes of the sample VLAD with the last digest
    // byte dropped: the multihash claims 64 bytes, but only 63 follow
    let bytes = &SAMPLE_WIREFORM[..SAMPLE_WIREFORM.len() - 1];
    assert!(decode_serde(bytes).is_err());
}

#[test]
fn test_serde_rejects_a_foreign_sigil() {
    // The multisig sigil varuint is not the Vlad sigil, so the sigil check
    // rejects before any field decode
    let mut bytes = vec![0xb9, 0x24];
    bytes.extend_from_slice(&SAMPLE_WIREFORM[2..]);
    assert!(decode_serde(&bytes).is_err());
}

#[test]
fn test_serde_rejects_a_truncated_input() {
    // Fewer bytes than the sigil varuint and the message frame need
    assert!(decode_serde(&SAMPLE_WIREFORM[..3]).is_err());
}

#[test]
fn test_serde_rejects_a_short_digest() {
    // The sample message with a 32-octet sha2-256 multihash behind it:
    // the digest-length rule rejects at the decode
    let mut bytes = SAMPLE_WIREFORM[..11].to_vec();
    bytes.extend_from_slice(&[0x12, 0x20]);
    bytes.extend_from_slice(&[0x55; 32]);
    assert!(decode_serde(&bytes).is_err());
}

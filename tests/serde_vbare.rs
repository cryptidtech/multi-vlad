// SPDX-License-Identifier: Apache-2.0
//! The serde pass of the sealed VBARE wire form
//!
//! Binary formats carry the sealed bytes of a VLAD: the two-byte
//! little-endian schema version, then the BARE body, which is the `data`
//! of the sealed message of the nested multisig, with its own version
//! header. One sealed message is one VLAD: trailing bytes, an unsupported
//! version, a varuint that is not in its shortest form, a varuint above 64
//! bits, a truncated header, a truncated nested multisig, and a nested
//! multisig whose message misses the container form reject. Human-readable
//! formats carry the struct of the multisig, the readable form of every
//! build. This target needs the `serde` and `vbare` features.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey};
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{Varuint, serde::vbare::VbareValue};
use multi_vlad::{Builder, Vlad, serde::vbare::SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use serde_test::{Configure, Token, assert_tokens};

/// the ed25519 seed of the deterministic ephemeral test key
const TEST_KEY_SEED: [u8; 32] = [
    0x64, 0xe5, 0x8a, 0xdf, 0x88, 0xf8, 0x5c, 0xbc, 0xec, 0x6a, 0x04, 0x48, 0xa0, 0x80, 0x3f, 0x9d,
    0x28, 0xcf, 0x92, 0x31, 0xa7, 0x14, 0x1b, 0xe4, 0x13, 0xf8, 0x3c, 0xf6, 0xaa, 0x88, 0x3c, 0xd0,
];

/// the deterministic ed25519 ephemeral signing key
fn test_signing_key() -> Multikey {
    MkBuilder::new(Codec::Ed25519Priv)
        .with_key_bytes(&TEST_KEY_SEED)
        .try_build()
        .unwrap()
}

/// the VLAD the fixed test key signs over the container of `body`
fn sample_vlad() -> (Vlad, Multikey) {
    let mk = test_signing_key();
    let vlad = Builder::default()
        .with_signing_key(&mk)
        .with_message(&multi_vlad::container(b"sample"))
        .try_build()
        .unwrap();
    (vlad, mk)
}

/// wrap the sealed bytes in a postcard byte string, the shape the binary
/// serde form reads
fn binary(bytes: &[u8]) -> Vec<u8> {
    postcard::to_stdvec(&bytes).unwrap()
}

/// the `Vlad` of the postcard-wrapped `bytes` of the sealed form
fn open_serde(bytes: &[u8]) -> Result<Vlad, postcard::Error> {
    postcard::from_bytes::<Vlad>(&binary(bytes))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Wrapper {
    v: Vlad,
}

// the compact tokens carry the sealed bytes

#[test]
fn test_compact_carries_the_sealed_bytes() {
    let (vlad, _) = sample_vlad();
    let sealed = vlad.seal();

    // the header of the vlad schema
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(&sealed[..2], &[0x01, 0x00]);

    // the body after the header is the length varuint of the `data` and
    // the `data` itself, the sealed message of the nested multisig
    let (Varuint(length), data) = Varuint::<u64>::try_decode_from(&sealed[2..]).unwrap();
    assert_eq!(usize::try_from(length).unwrap(), data.len());
    assert_eq!(data, vlad.multisig().seal().as_slice());

    // postcard carries the sealed bytes behind its length prefix
    let postcard_bytes = postcard::to_stdvec(&vlad).unwrap();
    assert!(postcard_bytes.ends_with(&sealed));
    assert_eq!(
        postcard::from_bytes::<Vlad>(&postcard_bytes).unwrap(),
        vlad,
        "the binary serde form round-trips the sealed bytes"
    );
}

#[test]
fn test_null_compact_tokens() {
    // the schema version header, the length varuint of the `data` of five
    // bytes, and the sealed null multisig, whose own header sits at the
    // start of its `data`
    assert_eq!(Vlad::null().seal(), [1, 0, 5, 1, 0, 0, 0, 0]);

    assert_tokens(
        &Vlad::null().compact(),
        &[Token::BorrowedBytes(&[1, 0, 5, 1, 0, 0, 0, 0])],
    );
}

// the readable form stays the same

#[test]
fn test_readable_json_round_trip() {
    let (vlad, _) = sample_vlad();

    let s = serde_json::to_string(&vlad).unwrap();
    assert_eq!(
        vlad,
        serde_json::from_str::<Vlad>(&s).unwrap(),
        "the readable form does not depend on the wire form"
    );

    // the struct carries the multisig field
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert!(
        json.get("multisig").is_some(),
        "the struct carries the multisig"
    );
}

#[test]
fn test_readable_null_json() {
    let v = Vlad::null();

    let s = serde_json::to_string(&v).unwrap();
    assert_eq!(v, serde_json::from_str::<Vlad>(&s).unwrap());
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert!(
        json.get("multisig").is_some(),
        "the null struct carries the multisig"
    );
}

// the binary formats carry the sealed bytes

#[test]
fn test_postcard_round_trip() {
    let (vlad, mk) = sample_vlad();

    let bytes = postcard::to_stdvec(&vlad).unwrap();
    let decoded: Vlad = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, vlad);
    decoded.verify(&mk).unwrap();

    let w1 = Wrapper { v: vlad };
    let bytes = postcard::to_stdvec(&w1).unwrap();
    let w2: Wrapper = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(w1, w2);
}

// the rejection rules of the sealed framing through the serde path

#[test]
fn test_serde_rejects_the_bare_body() {
    let (vlad, _) = sample_vlad();

    // the body without the schema version header is truncated input
    let sealed = vlad.seal();
    assert!(open_serde(&sealed[2..]).is_err());
}

#[test]
fn test_serde_rejects_an_unknown_version() {
    let (vlad, _) = sample_vlad();
    let mut two = vlad.seal();

    // an unsupported version of two, and version zero never existed
    two[0] = 0x02;
    assert!(open_serde(&two).is_err());
    let mut zero = two;
    zero[0] = 0x00;
    assert!(open_serde(&zero).is_err());
}

#[test]
fn test_serde_rejects_a_non_shortest_length_varuint() {
    // The sealed null multisig carries a short length varuint by design,
    // so the padded two-byte form of the same length rejects
    let data = multi_sig::Multisig::null().seal();
    assert!(data.len() < 128);
    let mut padded = vec![0x01, 0x00, 0x80 | data[0] & 0x7f, 0x00];
    padded.extend_from_slice(&data);
    assert!(open_serde(&padded).is_err());
}

#[test]
fn test_serde_rejects_a_length_varuint_above_64_bits() {
    // An eleven-byte length varuint cannot fit 64 bits
    let data = multi_sig::Multisig::null().seal();
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF; 11]);
    sealed.extend_from_slice(&data);
    assert!(open_serde(&sealed).is_err());
}

#[test]
fn test_serde_rejects_data_longer_than_the_input() {
    let (vlad, _) = sample_vlad();

    // the `data` claims the length of the sealed multisig, and the byte
    // string stops one byte early
    let mut truncated = vlad.seal();
    truncated.pop();
    assert!(open_serde(&truncated).is_err());
}

#[test]
fn test_serde_rejects_trailing_bytes_behind_the_body() {
    let sealed = Vlad::null().seal();
    let mut trailing = sealed;
    trailing.push(0xFF);
    assert!(open_serde(&trailing).is_err());
}

#[test]
fn test_serde_rejects_a_nested_multisig_that_does_not_open() {
    // The outer framing is well formed, and the `data` carries a sealed
    // multisig whose codec varuint sits above 64 bits
    let mut data = vec![0x01, 0x00];
    data.extend_from_slice(&[0xFF; 10]);
    data.push(0x01);
    let mut sealed = vec![0x01, 0x00, u8::try_from(data.len()).unwrap()];
    sealed.extend_from_slice(&data);
    assert!(open_serde(&sealed).is_err());
}

#[test]
fn test_serde_rejects_a_detached_nested_multisig() {
    // A well-formed sealed VLAD whose nested multisig carries no message
    // rejects at the validation of the crate
    let mk = test_signing_key();
    let sv = multi_key::ViewBuilder::new(&mk).sign().build().unwrap();
    let detached = sv
        .sign(&multi_vlad::container(b"sample"), false, None)
        .unwrap();
    let sealed = Vlad::new(detached).seal();
    assert!(open_serde(&sealed).is_err());
}

#[test]
fn test_serde_rejects_a_non_container_message() {
    // A well-formed sealed VLAD whose nested multisig carries a message
    // that is not the multiproof container form rejects at the validation
    // of the crate
    let mk = test_signing_key();
    let sv = multi_key::ViewBuilder::new(&mk).sign().build().unwrap();
    let ms = sv.sign(b"not a multiproof container", true, None).unwrap();
    let sealed = Vlad::new(ms).seal();
    assert!(open_serde(&sealed).is_err());
}

// SPDX-License-Identifier: Apache-2.0
#![cfg(not(feature = "pqc"))]
//! The serde pass of the multiformats wire form: the human-readable
//! formats
//!
//! Human-readable formats carry the struct of the VLAD, for example
//! `{"message": "...", "commit": {...}}`. This target needs the `serde`
//! and `multiformats` features.
//!
//! The target signs every fixture with the classical test key, so under
//! the `pqc` profile the target compiles empty: the `pqc` checks run in
//! `tests/checks.rs`.

use multi_key::{EncodedMultikey, Multikey};
use multi_sig::Multisig;
use multi_trait::Null;
use multi_vlad::{Minted, Vlad};

/// the deterministic ed25519 seed of the ephemeral test key
fn test_signing_key() -> Multikey {
    let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
    EncodedMultikey::try_from(s).unwrap().to_inner()
}

/// the VLAD and the commit the fixed test key signs over the container of
/// `body`
fn sample_vlad() -> (Vlad, Multisig, Multikey) {
    let mk = test_signing_key();
    let Minted { vlad, commit } = multi_vlad::Builder::default()
        .with_signing_key(&mk)
        .with_message(&multi_vlad::container(b"sample"))
        .try_build()
        .unwrap();
    (vlad, commit, mk)
}

#[test]
fn test_vlad_serde_json() {
    let (vlad, _, _) = sample_vlad();

    // the struct carries the message and the commit fields
    let s = serde_json::to_string(&vlad).unwrap();
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert!(
        json.get("message").is_some(),
        "the struct carries the message"
    );
    assert!(
        json.get("commit").is_some(),
        "the struct carries the commit digest"
    );

    // roundtrip: encode to JSON, decode back, compare
    let deserialized: Vlad = serde_json::from_str(&s).unwrap();
    assert_eq!(vlad, deserialized);
}

#[test]
fn test_null_vlad_serde_readable() {
    let v = Vlad::null();

    // the sentinel serializes; the readable decode rejects it like every
    // strict decode, and `Vlad::try_decode_allow_null` is the wire path
    // that keeps it
    let s = serde_json::to_string(&v).unwrap();
    assert!(serde_json::from_str::<Vlad>(&s).is_err());

    // the null struct carries both fields
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert!(json.get("message").is_some());
    assert!(json.get("commit").is_some());
}

#[test]
fn test_vlad_json_verify_after_roundtrip() {
    let (vlad, commit, mk) = sample_vlad();

    // verify original
    vlad.verify(&commit, &mk).unwrap();

    // roundtrip through JSON and verify again: the readable struct carries
    // the message and the digest, so the same commit binds again
    let s = serde_json::to_string(&vlad).unwrap();
    let deserialized: Vlad = serde_json::from_str(&s).unwrap();
    deserialized.verify(&commit, &mk).unwrap();
}

// the readable form does not depend on the wire form

#[test]
fn test_json_round_trip_carries_the_container() {
    let (vlad, _, _) = sample_vlad();

    let s = serde_json::to_string(&vlad).unwrap();
    let decoded: Vlad = serde_json::from_str(&s).unwrap();

    // the message the VLAD commits to rides unchanged through the
    // readable struct, the same container bytes every wire form carries
    assert_eq!(decoded.message(), &multi_vlad::container(b"sample"));
    assert_eq!(decoded.commit(), vlad.commit());
    assert_eq!(decoded, vlad);
}

#[test]
fn test_json_rejects_a_non_container_message() {
    let (vlad, _, _) = sample_vlad();
    let mut json: serde_json::Value = serde_json::to_value(&vlad).unwrap();
    // a message that is not the container form rejects at the structural
    // rules of the readable form
    json["message"] = serde_json::Value::String("f0a0b0c".to_string());
    assert!(serde_json::from_value::<Vlad>(json).is_err());
}

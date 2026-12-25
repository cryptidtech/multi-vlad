// SPDX-License-Identifier: Apache-2.0
#![cfg(not(feature = "pqc"))]
//! The serde pass of the multiformats wire form: the human-readable
//! formats
//!
//! Human-readable formats carry the struct of the multisig, for example
//! `{"multisig": ...}`. This target needs the `serde` and `multiformats`
//! features.
//!
//! The target signs every fixture with the classical test key, so under
//! the `pqc` profile the target compiles empty: the `pqc` checks run in
//! `tests/checks.rs`.

use multi_key::{EncodedMultikey, Multikey};
use multi_trait::Null;
use multi_vlad::Vlad;

/// the deterministic ed25519 seed of the ephemeral test key
fn test_signing_key() -> Multikey {
    let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
    EncodedMultikey::try_from(s).unwrap().to_inner()
}

/// the VLAD the fixed test key signs over the container of `body`
fn sample_vlad() -> (Vlad, Multikey) {
    let mk = test_signing_key();
    let vlad = multi_vlad::Builder::default()
        .with_signing_key(&mk)
        .with_message(&multi_vlad::container(b"sample"))
        .try_build()
        .unwrap();
    (vlad, mk)
}

#[test]
fn test_vlad_serde_json() {
    let (vlad, _) = sample_vlad();

    // the struct carries the multisig field
    let s = serde_json::to_string(&vlad).unwrap();
    let json: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert!(
        json.get("multisig").is_some(),
        "the struct carries the multisig"
    );

    // roundtrip: encode to JSON, decode back, compare
    let deserialized: Vlad = serde_json::from_str(&s).unwrap();
    assert_eq!(vlad, deserialized);
}

#[test]
fn test_null_vlad_serde_readable() {
    let v = Vlad::null();

    // the sentinel encodes; the human-readable decode rejects it the way
    // the strict decodes do, and `Vlad::try_decode_allow_null` is the
    // path that keeps it
    let s = serde_json::to_string(&v).unwrap();
    let err = serde_json::from_str::<Vlad>(&s).unwrap_err();
    assert!(format!("{err}").contains("a null vlad"), "{err}");

    // the null struct carries the multisig field
    let json: serde_json::Value = serde_json::from_str::<serde_json::Value>(&s).unwrap();
    assert!(
        json.get("multisig").is_some(),
        "the null struct carries the multisig field"
    );
}

#[test]
fn test_vlad_json_verify_after_roundtrip() {
    let (vlad, mk) = sample_vlad();

    // verify original
    vlad.verify(&mk).unwrap();

    // roundtrip through JSON and verify again: the readable struct carries
    // the combined multisig, whose message and signature ride unchanged
    let s = serde_json::to_string(&vlad).unwrap();
    let deserialized: Vlad = serde_json::from_str(&s).unwrap();
    deserialized.verify(&mk).unwrap();
}

// the readable form does not depend on the wire form

#[test]
fn test_json_round_trip_carries_the_container() {
    let (vlad, _) = sample_vlad();

    let s = serde_json::to_string(&vlad).unwrap();
    let decoded: Vlad = serde_json::from_str(&s).unwrap();

    // the message the VLAD signs rides unchanged through the readable
    // struct, the same container bytes every wire form carries
    assert_eq!(decoded.message(), &multi_vlad::container(b"sample"));
    assert_eq!(decoded, vlad);
}

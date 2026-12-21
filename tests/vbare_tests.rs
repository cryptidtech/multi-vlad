// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire form without serde: `seal` and `open`, the
//! versioned envelope, the rejection rules, and the layout of the schemas
//!
//! One sealed VLAD is the schema version as a little-endian `u16` of two
//! bytes, and then the BARE body: one `data` of the sealed message of the
//! nested multisig, with its own version header at the start. One sealed
//! byte string carries two version headers: the header of the [`Vlad`]
//! schema at the start, and the header of the nested multisig behind the
//! length varuint of the `data`. The container message rides unchanged
//! behind the nested framing, so an opened VLAD verifies the way a built
//! one does. This target needs the `vbare` feature.

use ::vbare::Bytes;
use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey, ViewBuilder};
use multi_sig::Multisig;
use multi_trait::{Null, TryDecodeFrom};
use multi_util::Varuint;
use multi_util::serde::vbare::VbareValue;
use multi_vlad::{
    Builder, Vlad,
    serde::vbare::{SCHEMA_VERSION, Versioned, VladVersioned, WireError},
};

/// the ed25519 seed of the deterministic ephemeral test key
///
/// The seed bytes the `fba2480...` encoded test key of the other targets
/// carries, so a VLAD of this target and a VLAD of the other targets hold
/// the same key material.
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

/// the split of one sealed VLAD: the schema version header, the length
/// varuint of the `data`, and the `data` itself, which is the sealed
/// message of the nested multisig
fn split_sealed(sealed: &[u8]) -> &[u8] {
    assert_eq!(&sealed[..2], &SCHEMA_VERSION.to_le_bytes());
    let (Varuint(length), data) = Varuint::<u64>::try_decode_from(&sealed[2..]).unwrap();
    assert_eq!(usize::try_from(length).unwrap(), data.len());
    data
}

// the seal and the open

#[test]
fn test_seal_and_open_round_trip() {
    // The null sentinel Vlads are exempt from validation, and a built VLAD
    // passed the container-form gate before any signature state ran, so
    // both open through the same framing
    for vlad in [Vlad::null(), sample_vlad().0] {
        assert_eq!(Vlad::open(&vlad.seal()).unwrap(), vlad);
    }
}

#[test]
fn test_the_sealed_frames_carry_two_version_headers() {
    let (vlad, _) = sample_vlad();
    let sealed = vlad.seal();

    // the header of the vlad schema, little-endian in the first two bytes
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(&sealed[..2], &[0x01, 0x00]);

    // the `data` is the sealed multisig, with the header of the multisig
    // schema at its start
    let data = split_sealed(&sealed);
    let ms_sealed = vlad.multisig().seal();
    assert_eq!(data, ms_sealed.as_slice());
    assert_eq!(&ms_sealed[..2], &[0x01, 0x00]);
}

#[test]
fn test_the_message_rides_unchanged() {
    let (vlad, _) = sample_vlad();
    let opened = Vlad::open(&vlad.seal()).unwrap();

    // the container message the form check reads rides unchanged behind
    // the nested framing
    assert_eq!(opened.message(), vlad.message());
    assert_eq!(opened.message(), &multi_vlad::container(b"sample"));

    // so the multisig compares equal across the decode round trip
    assert_eq!(opened, vlad);
}

#[test]
fn test_the_opened_vlad_verifies_the_signature() {
    let (vlad, mk) = sample_vlad();
    let opened = Vlad::open(&vlad.seal()).unwrap();

    // the signature covers the container message, which rides unchanged
    // behind the nested `data`: the opened VLAD verifies against the same
    // signing key the build used
    vlad.verify(&mk).unwrap();
    opened.verify(&mk).unwrap();
}

#[test]
fn test_the_versioned_envelope_decodes_the_seal() {
    let (vlad, _) = sample_vlad();
    let sealed = vlad.seal();

    // the body of the envelope carries the `data` of the sealed multisig
    let body = VladVersioned::decode(Bytes::copy_from_slice(&sealed)).unwrap();
    assert_eq!(body.multisig.as_ref(), vlad.multisig().seal().as_slice());

    // and the same `data` opens as the nested multisig
    let opened_ms = Multisig::open(split_sealed(&sealed)).unwrap();
    assert_eq!(&opened_ms, vlad.multisig());
}

// the rejection rules of the sealed framing

#[test]
fn test_open_rejects_a_truncated_header() {
    assert!(Vlad::open(&[0x01]).is_err());
}

#[test]
fn test_open_rejects_an_unknown_version() {
    let (vlad, _) = sample_vlad();
    let mut unknown = vlad.seal();

    // an unsupported version of two
    unknown[0] = 0x02;
    assert!(Vlad::open(&unknown).is_err());

    // version zero never existed
    let mut zero = unknown;
    zero[0] = 0x00;
    assert!(Vlad::open(&zero).is_err());
}

#[test]
fn test_open_rejects_trailing_bytes_behind_the_body() {
    let mut trailing = Vlad::null().seal();
    trailing.push(0xFF);
    assert!(Vlad::open(&trailing).is_err());
}

#[test]
fn test_open_rejects_data_longer_than_the_input() {
    let (vlad, _) = sample_vlad();

    // the `data` claims the full length of the sealed multisig, but the
    // byte string stops one digest byte of the signature early
    let mut truncated = vlad.seal();
    truncated.pop();
    assert!(Vlad::open(&truncated).is_err());
}

#[test]
fn test_open_rejects_a_non_shortest_length_varuint() {
    // The sealed null multisig carries a short length varuint by design,
    // so the padded two-byte form of the same length rejects
    let data = Multisig::null().seal();
    assert!(
        data.len() < 128,
        "the test expects a short length: {data:?}"
    );
    let mut padded = vec![0x01, 0x00, 0x80 | data[0] & 0x7f, 0x00];
    padded.extend_from_slice(&data);
    assert!(Vlad::open(&padded).is_err());
}

#[test]
fn test_open_rejects_a_length_varuint_above_64_bits() {
    // An eleven-byte length varuint cannot fit 64 bits: the eleventh byte
    // of a 64-bit BARE varint carries two high bits at most
    let mut sealed = vec![0x01, 0x00];
    sealed.extend_from_slice(&[0xFF; 11]);
    sealed.extend_from_slice(&sample_vlad().0.multisig().seal());
    assert!(Vlad::open(&sealed).is_err());
}

#[test]
fn test_open_rejects_a_nested_multisig_that_does_not_open() {
    // The outer framing is well formed, and the `data` carries a sealed
    // multisig whose codec varuint sits above 64 bits, which the nested
    // multisig rejects
    let mut data = vec![0x01, 0x00];
    data.extend_from_slice(&[0xFF; 10]);
    data.push(0x01);
    let mut sealed = vec![0x01, 0x00, u8::try_from(data.len()).unwrap()];
    sealed.extend_from_slice(&data);
    assert!(Vlad::open(&sealed).is_err());
}

#[test]
fn test_open_rejects_a_detached_nested_multisig() {
    // A well-formed sealed VLAD whose nested multisig carries no message
    // rejects at the validation of the crate, the combined-signature rule
    let mk = test_signing_key();
    let sv = ViewBuilder::new(&mk).sign().build().unwrap();
    let detached = sv
        .sign(&multi_vlad::container(b"sample"), false, None)
        .unwrap();
    let sealed = Vlad::new(detached).seal();
    let error = Vlad::open(&sealed).unwrap_err();
    assert!(
        matches!(error, WireError::Decode(_)),
        "the crate rule rejects as a decode error: {error}"
    );
}

#[test]
fn test_open_rejects_a_non_container_message() {
    // A well-formed sealed VLAD whose nested multisig carries a message
    // that is not the multiproof container form rejects at the validation
    // of the crate
    let mk = test_signing_key();
    let sv = ViewBuilder::new(&mk).sign().build().unwrap();
    let ms = sv.sign(b"not a multiproof container", true, None).unwrap();
    let sealed = Vlad::new(ms).seal();
    let error = Vlad::open(&sealed).unwrap_err();
    assert!(
        matches!(error, WireError::Decode(_)),
        "the crate rule rejects as a decode error: {error}"
    );
}

#[test]
fn test_the_null_sentinel_rides_the_nested_framing() {
    // The sealed null VLAD carries the sealed null multisig as its `data`,
    // and the null sentinel Vlads are exempt from validation, so the
    // framing opens without the container-form gate
    let sealed = Vlad::null().seal();
    let data = split_sealed(&sealed);
    assert_eq!(Multisig::open(data).unwrap(), Multisig::null());
    assert_eq!(Vlad::open(&sealed).unwrap(), Vlad::null());
}

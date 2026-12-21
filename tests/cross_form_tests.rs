// SPDX-License-Identifier: Apache-2.0
//! Cross-form tests: one build carries the multiformats byte form and the
//! sealed VBARE form, and each form keeps its own bytes
//!
//! This target needs the `multiformats` and `vbare` features. The two
//! forms can share a build only without the `serde` feature, which takes
//! exactly one wire form.
//!
//! The invariant of the two wire forms of a VLAD holds on the container
//! message and the signature: the multiformats bytes are the Vlad sigil
//! varuint and the multiformats bytes of the combined multisig, and the
//! sealed form is the schema version header, the length varuint of the
//! `data`, and the sealed message of the nested multisig, whose body
//! carries the same message bytes the multiformats form writes. The
//! signature covers the container message as the carrier rides it, so the
//! signature verifies over the container in the decode round trip of each
//! form. One sealed byte string carries two version headers, and the
//! tests pin both sides of that layout and reject the bytes of one form
//! through the other form.

use ::vbare::Bytes;
use multi_key::{EncodedMultikey, Multikey};
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{Varuint, serde::vbare::VbareValue};
use multi_vlad::{
    Builder, Vlad,
    serde::vbare::{SCHEMA_VERSION, Versioned, VladVersioned},
};

/// the deterministic ed25519 ephemeral test key
fn test_signing_key() -> Multikey {
    let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
    EncodedMultikey::try_from(s).unwrap().to_inner()
}

/// the VLAD the fixed test key signs over the container of `[0x0a, 0x0b,
/// 0x0c]`: the same container body the wire vector of the library pins, so
/// the binary pins of both targets name one VLAD
fn sample_vlad() -> (Vlad, Multikey) {
    let mk = test_signing_key();
    let vlad = Builder::default()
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

// both forms in one build

#[test]
fn test_both_forms_round_trip_in_one_build() {
    for vlad in [Vlad::null(), sample_vlad().0] {
        // the multiformats form keeps its bytes and only its bytes
        let bytes: Vec<u8> = vlad.clone().into();
        let (decoded, remaining) = Vlad::try_decode_from(&bytes).unwrap();
        assert_eq!(decoded, vlad);
        assert_eq!(remaining, &[]);

        // the sealed form keeps its bytes and only its bytes
        let sealed = vlad.seal();
        assert_eq!(Vlad::open(&sealed).unwrap(), vlad);
    }
}

#[test]
fn test_each_form_pins_its_own_bytes() {
    let (vlad, _) = sample_vlad();

    // the multiformats bytes: the Vlad sigil varuint, then the multisig
    let multiformats: Vec<u8> = vlad.clone().into();
    assert_eq!(
        multiformats, SAMPLE_WIREFORM,
        "the Vlad sigil varuint and the multiformats bytes of the multisig"
    );

    // the sealed bytes: the version header, the length varuint of the
    // `data`, and the sealed multisig
    let sealed = vlad.seal();
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    let (Varuint(length), data) =
        multi_util::Varuint::<u64>::try_decode_from(&sealed[2..]).unwrap();
    assert_eq!(usize::try_from(length).unwrap(), data.len());
    assert_eq!(data, vlad.multisig().seal().as_slice());
    assert_eq!(&data[..2], &[0x01, 0x00]);
    assert_eq!(
        &data[..2],
        &multi_sig::serde::vbare::SCHEMA_VERSION.to_le_bytes(),
        "the second version header: the one the multisig schema carries"
    );
}

#[test]
fn test_the_message_rides_unchanged() {
    let (vlad, _) = sample_vlad();

    // the multiformats decode carries the container message
    let multiformats: Vec<u8> = vlad.clone().into();
    let (from_multiformats, _) = Vlad::try_decode_from(&multiformats).unwrap();

    // the sealed decode carries the same container message
    let from_sealed = Vlad::open(&vlad.seal()).unwrap();

    // the container message the form check reads rides unchanged behind
    // every framing
    let container = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);
    assert_eq!(vlad.message(), &container);
    assert_eq!(from_multiformats.message(), &container);
    assert_eq!(from_sealed.message(), &container);

    // so the multisig compares equal across the decodes
    assert_eq!(from_multiformats, vlad);
    assert_eq!(from_sealed, vlad);
}

#[test]
fn test_each_form_verifies_the_signature_over_the_message_it_carries() {
    let (vlad, mk) = sample_vlad();

    // the multiformats decode verifies: the signature covers the container
    // message the multiformats wire carries
    let multiformats: Vec<u8> = vlad.clone().into();
    let (from_multiformats, _) = Vlad::try_decode_from(&multiformats).unwrap();
    from_multiformats.verify(&mk).unwrap();
    assert_eq!(from_multiformats.message(), vlad.message());

    // the sealed decode verifies: the signature covers the container
    // message the sealed wire carries
    let from_sealed = Vlad::open(&vlad.seal()).unwrap();
    from_sealed.verify(&mk).unwrap();
    assert_eq!(from_sealed.message(), vlad.message());

    // and the original verifies, all three over the same container bytes
    vlad.verify(&mk).unwrap();
}

#[test]
fn test_each_form_keeps_its_own_framing() {
    let (sample, _) = sample_vlad();
    let multiformats: Vec<u8> = sample.clone().into();
    let null_multiformats: Vec<u8> = Vlad::null().into();
    let sealed = sample.seal();
    let null_sealed = Vlad::null().seal();

    // the sealed form rejects the multiformats bytes: the two header bytes
    // of the VLAD name another schema version
    assert!(Vlad::open(&multiformats).is_err());
    assert!(Vlad::open(&null_multiformats).is_err());

    // the multiformats form rejects the sealed bytes: the leading varuint
    // is not the Vlad sigil
    assert!(Vlad::try_decode_from(&sealed).is_err());
    assert!(Vlad::try_decode_from(&null_sealed).is_err());
}

#[test]
fn test_the_sealed_data_is_the_sealed_multisig() {
    let (vlad, _) = sample_vlad();
    let multisig = vlad.multisig().clone();

    // the whole `data` of the sealed body is the sealed message of the
    // nested multisig, so decoding the VLAD carries the nested version
    // header and opening that `data` gives the multisig of the build
    let body = VladVersioned::decode(Bytes::copy_from_slice(&vlad.seal())).unwrap();
    assert_eq!(body.multisig.as_ref(), multisig.seal().as_slice());

    // opening the sealed bytes as a VLAD gives the same multisig
    assert_eq!(Vlad::open(&vlad.seal()).unwrap().multisig(), &multisig);
}

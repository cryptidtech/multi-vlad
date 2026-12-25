// SPDX-License-Identifier: Apache-2.0
//! The pins of the 0.11.0 security findings: every test names the
//! rejection the fix must produce, and fails first at the pre-fix tip.
//!
//! The findings ride the audit of the vlad surface:
//!
//! - **VL-01** — the leaf-0 rule: the vlad signature of a merkle-Lamport
//!   key is a one-leaf Lamport² identity commit, and only leaf 0 signs
//!   one. A re-wrapped leaf-1 signature — the detached genesis
//!   authorization signature of the ceremony, rebundled as a combined
//!   commit — rejects at [`Vlad::validate`] and [`Vlad::verify`] with
//!   [`VladError::LeafIndex`].
//! - **VL-02** — the attribute set: a combined vlad signature carries
//!   exactly the [`multi_sig::AttrId::SigData`] attribute and the
//!   [`multi_sig::AttrId::Depth`] attribute. One more attribute rejects
//!   with [`VladError::ExtraAttribute`].
//! - **VL-03** — the null sentinel: the null vlad decodes no more. Every
//!   decode rejects with [`VladError::Null`], as do
//!   [`Vlad::validate`] and [`Vlad::verify`].
//! - **VL-04** — the container body: the container form requires a
//!   non-empty body behind the two-field header, so a header-only
//!   message rejects with [`VladError::ContainerForm`].
//!
//! The tests use only the pre-fix public surface so they compile before
//! the fixes land and fail on their assertions.
//!
//! The target needs the `multiformats` feature (the wire form).

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey};
use multi_sig::AttrId;
use multi_trait::Null;
use multi_vlad::{Builder, Error, Vlad, VladError, container};

/// A fresh BLAKE3-512 merkle-Lamport key with the two-leaf depth-1 pool:
/// the ephemeral identity key every build mints the same way
fn blake3_512_depth_1_key() -> Multikey {
    let mut rng = rand::rng();
    MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
        .unwrap()
        .try_build()
        .unwrap()
}

/// the vlad the advanced state of `mk` signs over the container of
/// `body`: one more consumed leaf per call, with the caller persisting
/// the advanced state
fn build_advance(mk: &Multikey, body: &[u8]) -> (Vlad, Multikey) {
    Builder::default()
        .with_signing_key(mk)
        .with_message(&container(body))
        .try_build_advance()
        .unwrap()
}

/// VL-01: the leaf-0 rule
///
/// The depth-1 tree spends leaf 0 on the first combined commit. The
/// advanced state signs the second leaf, and the vlad the builder forms
/// over it is a legitimate signature of the tree — but a vlad signature
/// is the leaf-0 identity commit, so the re-wrapped leaf-1 signature
/// rejects.
#[test]
fn a_rewrapped_leaf_one_signature_rejects() {
    let key = blake3_512_depth_1_key();
    let (leaf_zero, advanced) = build_advance(&key, &[0x60, 0x61, 0x62]);
    // the leaf-0 commit validates at every tip of the crate
    leaf_zero.validate().unwrap();

    // the re-wrapped leaf-1 commit: the same container, signed at leaf 1
    let (leaf_one, _spent) = build_advance(&advanced, &[0x60, 0x61, 0x62]);

    // the tree verifies the leaf-1 signature against the unchanged root,
    // but the vlad check rejects the consumed leaf: only leaf 0 signs a
    // vlad
    let err = leaf_one.validate().unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");

    // the verify path rejects the same way, after its validation
    let err = leaf_one.verify(&key).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");
}

/// VL-02: the accepted attribute set
///
/// A combined vlad signature carries exactly the `SigData` attribute and
/// the `Depth` attribute. The graft adds one structured attribute — the
/// `SigIndex` u32 an XMSS signature carries — and the vlad rejects it:
/// the set of a vlad signature admits no attribute the merkle-Lamport
/// form never writes.
#[test]
fn a_vlad_with_one_extra_attribute_rejects() {
    let key = blake3_512_depth_1_key();
    let (vlad, _advanced) = build_advance(&key, &[0x70, 0x71, 0x72]);

    let mut ms = vlad.multisig().clone();
    ms.attributes.insert(AttrId::SigIndex, vec![0, 0, 0, 0]);
    let grafted = Vlad::new(ms);

    let err = grafted.validate().unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ExtraAttribute("sig-index"))),
        "{err}"
    );
}

/// VL-03: the null sentinel decodes no more
///
/// The null vlad is the sentinel the producer mints for a placeholder
/// slot. The decode accepts it no longer: every decode rejects with
/// [`VladError::Null`], and the sentinel validates no longer. The
/// explicit allow-null decode keeps the sentinel path for the places
/// that mint it.
#[test]
fn a_null_vlad_rejects_every_decode() {
    let bytes: Vec<u8> = Vlad::null().into();

    // the exact-slice decode rejects
    let err = Vlad::try_from(&bytes[..]).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");

    // the sentinel validates no longer
    let err = Vlad::null().validate().unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");
}

/// VL-04: the container body
///
/// The container form opens with the multiproof-evidence sigil and the
/// container version tag; the body behind the header carries the
/// purpose, the family, the public values, and the transcript. A
/// header-only message names no container, so the form rejects it.
#[test]
fn a_vlad_with_an_empty_container_body_rejects() {
    let key = blake3_512_depth_1_key();
    let (vlad, _advanced) = build_advance(&key, &[0x80, 0x81, 0x82]);

    let mut ms = vlad.multisig().clone();
    ms.message = container(&[]);
    let header_only = Vlad::new(ms);

    let err = header_only.validate().unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );

    // every decode runs the same structural check
    let wire: Vec<u8> = header_only.into();
    let err = Vlad::try_from(&wire[..]).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );
}

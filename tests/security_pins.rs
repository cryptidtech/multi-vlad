// SPDX-License-Identifier: Apache-2.0
//! The pins of the 0.11.0 security findings, carried over the compact
//! VLAD of 0.12.0: every test names the rejection the rule must produce.
//!
//! The findings ride the audit of the vlad surface. The rules that read
//! the combined signature now read the identity commit the VLAD names,
//! through [`Vlad::from_commit`], [`Vlad::check_commit`], and
//! [`Vlad::verify`]:
//!
//! - **VL-01** — the leaf-0 rule: the identity commit of a merkle-Lamport
//!   key is a one-leaf Lamport² commit, and only leaf 0 signs one. A
//!   re-wrapped leaf-1 signature rejects with [`VladError::LeafIndex`] at
//!   the builder, at `from_commit`, at `check_commit`, and at `verify`.
//! - **VL-02** — the attribute set: an identity commit carries exactly
//!   the [`multi_sig::AttrId::SigData`] attribute and the
//!   [`multi_sig::AttrId::Depth`] attribute. One more attribute rejects
//!   with [`VladError::ExtraAttribute`].
//! - **VL-03** — the null sentinel: the null vlad decodes no more. Every
//!   strict decode rejects with [`VladError::Null`], as do
//!   [`Vlad::validate`], [`Vlad::check_commit`], and [`Vlad::verify`];
//!   [`Vlad::try_decode_allow_null`] is the explicit path that keeps it.
//! - **VL-04** — the container body: the container form requires a
//!   non-empty body behind the two-field header, so a header-only
//!   message rejects with [`VladError::ContainerForm`], at the VLAD and
//!   at the commit alike, and a message over [`MAX_MESSAGE_LEN`] rejects
//!   before any byte decodes.
//!
//! The target needs the `multiformats` feature (the wire form).

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey, ViewBuilder};
use multi_sig::AttrId;
use multi_trait::{EncodeIntoBuffer as _, Null};
use multi_vlad::{
    Builder, DEFAULT_COMMIT_CODEC, Error, MAX_MESSAGE_LEN, Minted, Vlad, VladError, container,
};

/// A fresh BLAKE3-512 merkle-Lamport key with the two-leaf depth-1 pool:
/// the ephemeral identity key every build mints the same way
fn blake3_512_depth_1_key() -> Multikey {
    let mut rng = rand::rng();
    MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
        .unwrap()
        .try_build()
        .unwrap()
}

/// the vlad and its commit the state of `mk` signs over the container of
/// `body`: one more consumed leaf per call, with the caller persisting
/// the advanced state
fn build_advance(mk: &Multikey, body: &[u8]) -> (Minted, Multikey) {
    Builder::default()
        .with_signing_key(mk)
        .with_message(&container(body))
        .try_build_advance()
        .unwrap()
}

/// VL-01: the leaf-0 rule
///
/// The depth-1 tree spends leaf 0 on the first combined commit. The
/// advanced state signs the second leaf, and the tree verifies that
/// signature against the unchanged root — but an identity commit is the
/// leaf-0 commit, so the re-wrapped leaf-1 signature rejects everywhere
/// a commit enters.
#[test]
fn a_rewrapped_leaf_one_signature_rejects() {
    let key = blake3_512_depth_1_key();
    let (Minted { vlad, commit }, advanced) = build_advance(&key, &[0x60, 0x61, 0x62]);
    // the leaf-0 commit binds and verifies
    vlad.check_commit(&commit).unwrap();
    vlad.verify(&commit, &key).unwrap();

    // the builder refuses to mint a vlad over the advanced state: the
    // commit it would sign rides leaf 1
    let err = Builder::default()
        .with_signing_key(&advanced)
        .with_message(&container(&[0x60, 0x61, 0x62]))
        .try_build_advance()
        .unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");

    // the re-wrapped leaf-1 commit: the same container, signed at leaf 1
    // through the signing view directly
    let sv = ViewBuilder::new(&advanced).sign().build().unwrap();
    let (leaf_one, _spent) = sv
        .sign_advance(&container(&[0x60, 0x61, 0x62]), true, None)
        .unwrap();
    let err = Vlad::from_commit(&leaf_one, DEFAULT_COMMIT_CODEC).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");
    let err = vlad.check_commit(&leaf_one).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");
    let err = vlad.verify(&leaf_one, &key).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::LeafIndex(1))), "{err}");
}

/// VL-02: the accepted attribute set
///
/// An identity commit carries exactly the `SigData` attribute and the
/// `Depth` attribute. The graft adds one structured attribute — the
/// `SigIndex` u32 an XMSS signature carries — and the commit rejects
/// wherever it enters: the set of an identity commit admits no attribute
/// the merkle-Lamport form never writes.
#[test]
fn a_commit_with_one_extra_attribute_rejects() {
    let key = blake3_512_depth_1_key();
    let (Minted { vlad, commit }, _advanced) = build_advance(&key, &[0x70, 0x71, 0x72]);

    let mut grafted = commit;
    grafted
        .attributes
        .insert(AttrId::SigIndex, vec![0, 0, 0, 0]);

    let err = vlad.check_commit(&grafted).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ExtraAttribute("sig-index"))),
        "{err}"
    );
    let err = Vlad::from_commit(&grafted, DEFAULT_COMMIT_CODEC).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ExtraAttribute("sig-index"))),
        "{err}"
    );
    let err = vlad.verify(&grafted, &key).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ExtraAttribute("sig-index"))),
        "{err}"
    );
}

/// VL-03: the null sentinel decodes no more
///
/// The null vlad is the sentinel the producer mints for a placeholder
/// slot. The decode accepts it no longer: every strict decode rejects
/// with [`VladError::Null`], and the sentinel validates no longer. The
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

    // the allow-null decode is the explicit path that keeps it
    let (vlad, rest) = Vlad::try_decode_allow_null(&bytes[..]).unwrap();
    assert!(vlad.is_null());
    assert_eq!(rest.len(), 0);
}

/// VL-04: the container body
///
/// The container form opens with the multiproof-evidence sigil and the
/// container version tag; the body behind the header carries the
/// purpose, the family, the public values, and the transcript. A
/// header-only message names no container, so the form rejects it at
/// the VLAD, at the commit, at the builder, and at every decode, and a
/// message over the cap rejects before any byte decodes.
#[test]
fn a_vlad_with_an_empty_container_body_rejects() {
    let key = blake3_512_depth_1_key();
    let (Minted { vlad, commit }, _advanced) = build_advance(&key, &[0x80, 0x81, 0x82]);

    // the VLAD over a header-only message
    let err = Vlad::new(&container(&[]), vlad.commit().clone()).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );

    // the commit over a header-only message
    let mut header_only = commit;
    header_only.message = container(&[]);
    let err = Vlad::from_commit(&header_only, DEFAULT_COMMIT_CODEC).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );

    // the builder over a header-only message, before any leaf spends
    let err = Builder::default()
        .with_signing_key(&key)
        .with_message(&container(&[]))
        .try_build_advance()
        .unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );

    // every decode runs the same structural check: the wire of a VLAD
    // whose message is the header alone
    let mut wire: Vec<u8> = multi_vlad::vlad::SIGIL.into();
    container(&[]).len().encode_into_buffer(&mut wire);
    wire.extend_from_slice(&container(&[]));
    wire.extend_from_slice(&Vec::from(vlad.commit()));
    let err = Vlad::try_from(&wire[..]).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );

    // a message over the cap rejects before any byte decodes
    let oversize = vec![0u8; MAX_MESSAGE_LEN + 1];
    let err = Builder::default()
        .with_signing_key(&key)
        .with_message(&oversize)
        .try_build_advance()
        .unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::ContainerForm)),
        "{err}"
    );
}

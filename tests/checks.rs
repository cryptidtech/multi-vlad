// SPDX-License-Identifier: Apache-2.0
//! The weak-check regressions of the 0.10.0 release: the null sentinel,
//! the codec pinning, the trailing-byte rule, the validation-first
//! ordering of `verify`, the stateful-key gate of the builder, the
//! `pqc` key allowlist, and the `pqc` genesis ceremony.
//!
//! The target needs the `multiformats` feature (the wire form). The
//! `pqc` cases gate on the `pqc` feature; the classical cases run
//! without it.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey, ViewBuilder, signature_codec};
use multi_trait::{Null, TryDecodeFrom};
#[cfg(feature = "pqc")]
use multi_util::CodecInfo;
#[cfg(feature = "pqc")]
use multi_vlad::try_build_genesis_ceremony;
use multi_vlad::{Builder, Error, Vlad, VladError, container};

/// A fresh BLAKE3-512 merkle-Lamport key with the two-leaf depth-1 pool:
/// the ephemeral identity key both profiles allow
fn blake3_512_depth_1_key() -> Multikey {
    let mut rng = rand::rng();
    MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
        .unwrap()
        .try_build()
        .unwrap()
}

/// the vlad the key signs over the container of `body`: the stateful
/// path build, so the test never signs a stateful key through
/// `try_build`
fn build_vlad(mk: &Multikey, body: &[u8]) -> Vlad {
    Builder::default()
        .with_signing_key(mk)
        .with_message(&container(body))
        .try_build_advance()
        .unwrap()
        .0
}

#[test]
fn test_a_null_vlad_rejects_strict_decode_and_verify() {
    // the sentinel rides the wire in both forms: one serialized value,
    // nothing behind it
    let bytes: Vec<u8> = Vlad::null().into();

    // the strict decode rejects the sentinel: a null value is not a vlad
    // somebody signed
    let err = Vlad::try_from(&bytes[..]).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");

    // the allow-null decode is the explicit path that keeps the sentinel
    let (vlad, rest) = Vlad::try_decode_allow_null(&bytes[..]).unwrap();
    assert!(vlad.is_null());
    assert_eq!(rest.len(), 0);

    // verify rejects the sentinel before any other check: it carries no
    // signature, so nothing about it can verify, whatever key arrives
    let key = Multikey::null();
    let err = vlad.verify(&key).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");
}

#[test]
fn test_verify_rejects_a_codec_mismatch() {
    let mk_a = blake3_512_depth_1_key();
    let mut rng = rand::rng();
    let mk_b =
        MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleShake256Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

    let vlad = build_vlad(&mk_a, &[0x0a, 0x0b, 0x0c]);
    // the vlad rides a BLAKE3-512 signature; the verifying key produces
    // shake256: the codec pins the key before any signature check runs
    let err = vlad.verify(&mk_b).unwrap_err();
    match err {
        Error::Vlad(VladError::CodecMismatch { signature, key }) => {
            assert_eq!(signature, Codec::LamportMerkleBlake3512Sig);
            assert_eq!(key, Codec::LamportMerkleShake256Sig);
            assert_eq!(signature, signature_codec(&mk_a).unwrap());
            assert_eq!(key, signature_codec(&mk_b).unwrap());
        }
        other => panic!("expected a codec mismatch, got {other}"),
    }
}

#[test]
fn test_try_from_rejects_trailing_bytes() {
    let mk = blake3_512_depth_1_key();
    let vlad = build_vlad(&mk, &[0x0a]);
    let mut bytes: Vec<u8> = vlad.clone().into();
    let body = bytes.len();
    bytes.push(0xff);

    // the exact-slice form rejects: one serialized value is exactly one
    // vlad, and the byte counts name the split
    let err = Vlad::try_from(&bytes[..]).unwrap_err();
    match err {
        Error::Multicodec(multi_codec::Error::TrailingData {
            consumed,
            remaining,
        }) => {
            assert_eq!(consumed, body);
            assert_eq!(remaining, 1);
        }
        other => panic!("expected the trailing-data rejection, got {other}"),
    }

    // the stream form carries the rest instead of rejecting it
    let (decoded, rest) = Vlad::try_decode_from(&bytes[..]).unwrap();
    assert_eq!(decoded, vlad);
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0], 0xff);
}

#[test]
fn test_verify_runs_validate_first() {
    let mk = blake3_512_depth_1_key();
    let msg = container(&[0x0a, 0x0b, 0x0c]);

    // a detached multisig (combined=false): the vlad carries an empty
    // message, so the combined-signature rule rejects. The stateful key
    // signs through the stateful view, which returns the detached
    // signature and the advanced key the test drops (the key is
    // test-local)
    let sv = ViewBuilder::new(&mk).sign().build().unwrap();
    let (ms, _advanced) = sv.sign_advance(&msg, false, None).unwrap();
    let vlad = Vlad::new(ms);
    assert_eq!(vlad.multisig().depth(), Some(1));

    // the key itself signs the container: the rejection is the
    // validation, not the signature
    let err = vlad.verify(&mk).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::NotCombined)), "{err}");
    let vv = ViewBuilder::new(&mk).verify().build().unwrap();
    vv.verify(vlad.multisig(), Some(&msg)).unwrap();
}

#[cfg(not(feature = "pqc"))]
#[test]
fn test_try_build_rejects_an_xmss_key() {
    // XMSS consumes one leaf per signature, so the stateless path can
    // never be honest: the gate rejects before any sign call
    let mut rng = rand::rng();
    let mk = MkBuilder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();
    let err = Builder::default()
        .with_signing_key(&mk)
        .with_message(&container(&[0x0a, 0x0b]))
        .try_build()
        .unwrap_err();
    match err {
        Error::Vlad(VladError::StatefulKey(codec)) => {
            assert_eq!(codec, Codec::XmssSha210256Priv);
        }
        other => panic!("expected the stateful key rejection, got {other}"),
    }
}

#[cfg(not(feature = "pqc"))]
#[test]
fn test_try_build_rejects_a_lamport_merkle_key() {
    // the merkle-Lamport private keys consume one leaf per signature
    // like XMSS, so the stateless path can never be honest here either:
    // the gate rejects before any sign call. The case runs without the
    // `pqc` feature: under it the allowlist rejects this 256-bit codec
    // with `KeyNotAllowed` one check earlier
    let mut rng = rand::rng();
    let mk = MkBuilder::new_from_random_bytes(Codec::LamportMerkleBlake3256Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();
    let err = Builder::default()
        .with_signing_key(&mk)
        .with_message(&container(&[0x0a, 0x0b]))
        .try_build()
        .unwrap_err();
    match err {
        Error::Vlad(VladError::StatefulKey(codec)) => {
            assert_eq!(codec, Codec::LamportMerkleBlake3256Priv);
        }
        other => panic!("expected the stateful key rejection, got {other}"),
    }
}

#[cfg(feature = "pqc")]
#[test]
fn test_under_pqc_a_blake3_512_vlad_passes_and_an_ml_dsa_vlad_rejects() {
    // the BLAKE3-512 two-leaf key is in the allowlist: the stateful path
    // signs, the validation accepts the depth-1 signature, and the
    // original and the advanced keys both verify
    let mk = blake3_512_depth_1_key();
    let msg = container(&[0x0a, 0x0b, 0x0c]);
    let (vlad, advanced) = Builder::default()
        .with_signing_key(&mk)
        .with_message(&msg)
        .try_build_advance()
        .unwrap();
    vlad.validate().unwrap();
    vlad.verify(&mk).unwrap();
    vlad.verify(&advanced).unwrap();

    // the wire form stays permissive: the bytes decode and the decoded
    // vlad re-verifies through the same gates
    let bytes: Vec<u8> = vlad.into();
    let decoded = Vlad::try_from(&bytes[..]).unwrap();
    decoded.verify(&mk).unwrap();

    // the genesis ceremony spends both leaves of a fresh BLAKE3-512 key:
    // the Lamport² identity commit and the detached authorization both
    // pass under the profile
    let ceremony_key = blake3_512_depth_1_key();
    let leaf_1_message = container(&[0x1a, 0x2b, 0x3c]);
    let (ceremony, leaf_1) =
        try_build_genesis_ceremony(&ceremony_key, &msg, &leaf_1_message).unwrap();
    ceremony.validate().unwrap();
    ceremony.verify(&ceremony_key).unwrap();
    let vv = ViewBuilder::new(&ceremony_key).verify().build().unwrap();
    vv.verify(&leaf_1, Some(&leaf_1_message)).unwrap();

    // an ML-DSA vlad rides an allowed wire but another scheme: the
    // multi-key profile lets the key sign, and the vlad checks reject
    // the codec both through the validation and through the verify
    let mut rng = rand::rng();
    let mldsa = MkBuilder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();
    let msig_msg = container(&[0xaa, 0xbb, 0xcc]);
    let sv = ViewBuilder::new(&mldsa).sign().build().unwrap();
    let ms = sv.sign(&msig_msg, true, None).unwrap();
    let vlad = Vlad::new(ms);
    let rejected = vlad.multisig().codec();
    assert_eq!(rejected, signature_codec(&mldsa).unwrap());

    // the validation gates the signature codec
    let err = vlad.validate().unwrap_err();
    match err {
        Error::Vlad(VladError::KeyNotAllowed(codec)) => assert_eq!(codec, rejected),
        other => panic!("expected the allowlist rejection, got {other}"),
    }

    // the verify path runs the validation first, so the same rejection
    // fires before the key gate
    let err = vlad.verify(&mldsa).unwrap_err();
    match err {
        Error::Vlad(VladError::KeyNotAllowed(codec)) => assert_eq!(codec, rejected),
        other => panic!("expected the allowlist rejection, got {other}"),
    }
}

#[cfg(feature = "pqc")]
#[test]
fn test_the_genesis_ceremony_mints_under_pqc() {
    // the ceremony spends both leaves of a fresh BLAKE3-512 key: the
    // key rides the profile's allowlist, so the ceremony gate lets it
    // through and both leaves mint
    let ceremony_key = blake3_512_depth_1_key();
    let msg = container(&[0x0a, 0x0b, 0x0c]);
    let leaf_1_message = container(&[0x11, 0x22, 0x33]);
    let (vlad, leaf_1) = try_build_genesis_ceremony(&ceremony_key, &msg, &leaf_1_message).unwrap();

    // leaf 0: the combined identity commit carries the container form
    // and verifies against the original key
    vlad.validate().unwrap();
    vlad.verify(&ceremony_key).unwrap();
    assert_eq!(vlad.multisig().depth(), Some(1));

    // leaf 1: the detached genesis authorization signature verifies
    // against the same key — the advanced state spent the leaf, the
    // proof ties back to the unchanged tree root — and carries no
    // embedded message
    let vv = ViewBuilder::new(&ceremony_key).verify().build().unwrap();
    vv.verify(&leaf_1, Some(&leaf_1_message)).unwrap();
    assert_eq!(leaf_1.message.len(), 0);
    assert_eq!(leaf_1.depth(), Some(1));
}

// SPDX-License-Identifier: Apache-2.0
//! The check regressions of the crate: the null sentinel, the codec
//! pinning, the trailing-byte rule, the commit binding of `verify`, the
//! stateful-key gate of the builder, the `pqc` key allowlist, and the
//! `pqc` genesis ceremony.
//!
//! The target needs the `multiformats` feature (the wire form). The
//! `pqc` cases gate on the `pqc` feature; the classical cases run
//! without it.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey, ViewBuilder, signature_codec};
use multi_trait::{Null, TryDecodeFrom};
#[cfg(feature = "pqc")]
use multi_util::CodecInfo;
use multi_vlad::{Builder, COMMIT_DIGEST_LEN, Error, Minted, Vlad, VladError, container};
#[cfg(feature = "pqc")]
use multi_vlad::{DEFAULT_COMMIT_CODEC, try_build_genesis_ceremony};

/// A fresh BLAKE3-512 merkle-Lamport key with the two-leaf depth-1 pool:
/// the ephemeral identity key both profiles allow
fn blake3_512_depth_1_key() -> Multikey {
    let mut rng = rand::rng();
    MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
        .unwrap()
        .try_build()
        .unwrap()
}

/// the vlad and its commit the key signs over the container of `body`:
/// the stateful path build, so the test never signs a stateful key
/// through `try_build`
fn build_vlad(mk: &Multikey, body: &[u8]) -> Minted {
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

    // the check and the verify reject the sentinel before any other
    // check: it names no commit, so nothing about it can verify, whatever
    // commit and key arrive
    let mk = blake3_512_depth_1_key();
    let Minted { commit, .. } = build_vlad(&mk, &[0x0a]);
    let err = vlad.check_commit(&commit).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");
    let err = vlad.verify(&commit, &Multikey::null()).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::Null)), "{err}");
}

#[test]
fn test_the_vlad_is_small_and_the_commit_is_not() {
    // the VLAD carries the container and the 64-octet digest: the
    // sigil varuint, the length-prefixed message, and the multihash
    let mk = blake3_512_depth_1_key();
    let Minted { vlad, commit } = build_vlad(&mk, &[0x0a, 0x0b, 0x0c]);
    let bytes: Vec<u8> = vlad.clone().into();
    let message = container(&[0x0a, 0x0b, 0x0c]);
    assert_eq!(bytes.len(), 2 + 1 + message.len() + 2 + COMMIT_DIGEST_LEN);
    // the Lamport commit runs to tens of kilobytes, and rides beside the
    // record, not in the identifier
    let commit_bytes = Vec::<u8>::from(&commit);
    assert!(commit_bytes.len() > 64 * 1024, "{}", commit_bytes.len());
    vlad.check_commit(&commit).unwrap();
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

    let Minted { vlad, commit } = build_vlad(&mk_a, &[0x0a, 0x0b, 0x0c]);
    // the commit rides a BLAKE3-512 signature; the verifying key produces
    // shake256: the codec pins the key before any signature check runs
    let err = vlad.verify(&commit, &mk_b).unwrap_err();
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
    let Minted { vlad, .. } = build_vlad(&mk, &[0x0a]);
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
fn test_verify_binds_the_commit_first() {
    let mk = blake3_512_depth_1_key();
    let msg = container(&[0x0a, 0x0b, 0x0c]);
    let Minted { vlad, commit } = build_vlad(&mk, &[0x0a, 0x0b, 0x0c]);

    // a detached multisig (combined=false) over the same message: the
    // commit carries an empty message, so the combined rule rejects
    // before any signature check. The stateful key signs through the
    // stateful view, which returns the detached signature and the
    // advanced key the test drops (the key is test-local)
    let sv = ViewBuilder::new(&mk).sign().build().unwrap();
    let (detached, _advanced) = sv.sign_advance(&msg, false, None).unwrap();
    assert_eq!(detached.depth(), Some(1));
    let err = vlad.verify(&detached, &mk).unwrap_err();
    assert!(matches!(err, Error::Vlad(VladError::NotCombined)), "{err}");
    // the key itself signed the container: the rejection is the binding,
    // not the signature
    let vv = ViewBuilder::new(&mk).verify().build().unwrap();
    vv.verify(&detached, Some(&msg)).unwrap();

    // a second commit of another key over the same message hashes to
    // another digest: the binding rejects before any signature check
    let other = blake3_512_depth_1_key();
    let Minted { commit: forged, .. } = build_vlad(&other, &[0x0a, 0x0b, 0x0c]);
    let err = vlad.verify(&forged, &other).unwrap_err();
    assert!(
        matches!(err, Error::Vlad(VladError::CommitMismatch)),
        "{err}"
    );

    // the right commit under the right key verifies
    vlad.verify(&commit, &mk).unwrap();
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
    // signs, the binding accepts the depth-1 commit, and the original
    // and the advanced keys both verify
    let mk = blake3_512_depth_1_key();
    let msg = container(&[0x0a, 0x0b, 0x0c]);
    let (Minted { vlad, commit }, advanced) = Builder::default()
        .with_signing_key(&mk)
        .with_message(&msg)
        .try_build_advance()
        .unwrap();
    vlad.validate().unwrap();
    vlad.check_commit(&commit).unwrap();
    vlad.verify(&commit, &mk).unwrap();
    vlad.verify(&commit, &advanced).unwrap();

    // the wire form stays permissive: the bytes decode and the decoded
    // vlad re-verifies through the same gates
    let bytes: Vec<u8> = vlad.into();
    let decoded = Vlad::try_from(&bytes[..]).unwrap();
    decoded.verify(&commit, &mk).unwrap();

    // the genesis ceremony spends both leaves of a fresh BLAKE3-512 key:
    // the Lamport² identity commit and the detached authorization both
    // pass under the profile
    let ceremony_key = blake3_512_depth_1_key();
    let leaf_1_message = container(&[0x1a, 0x2b, 0x3c]);
    let (
        Minted {
            vlad: ceremony,
            commit: ceremony_commit,
        },
        leaf_1,
    ) = try_build_genesis_ceremony(&ceremony_key, &msg, &leaf_1_message, DEFAULT_COMMIT_CODEC)
        .unwrap();
    ceremony.validate().unwrap();
    ceremony.verify(&ceremony_commit, &ceremony_key).unwrap();
    let vv = ViewBuilder::new(&ceremony_key).verify().build().unwrap();
    vv.verify(&leaf_1, Some(&leaf_1_message)).unwrap();

    // an ML-DSA commit rides an allowed wire but another scheme: the
    // multi-key profile lets the key sign and the VLAD of the commit
    // decodes, and the binding rejects the codec both through the check
    // and through the verify
    let mut rng = rand::rng();
    let mldsa = MkBuilder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();
    let msig_msg = container(&[0xaa, 0xbb, 0xcc]);
    let sv = ViewBuilder::new(&mldsa).sign().build().unwrap();
    let ms = sv.sign(&msig_msg, true, None).unwrap();
    let vlad = Vlad::from_commit(&ms, DEFAULT_COMMIT_CODEC).unwrap();
    let rejected = ms.codec();
    assert_eq!(rejected, signature_codec(&mldsa).unwrap());

    // the wire form stays permissive about the ML-DSA commit too: the
    // exact decode takes the bytes, and the decoded vlad the wire
    // returned validates the same way — the wire runs the structural
    // checks, the commit gate runs at the binding
    let bytes: Vec<u8> = vlad.clone().into();
    let decoded = Vlad::try_from(&bytes[..]).unwrap();
    assert_eq!(decoded, vlad);
    decoded.validate().unwrap();

    // the binding gates the signature codec of the decoded vlad
    let err = decoded.check_commit(&ms).unwrap_err();
    match err {
        Error::Vlad(VladError::KeyNotAllowed(codec)) => assert_eq!(codec, rejected),
        other => panic!("expected the allowlist rejection, got {other}"),
    }

    // the VLAD itself validates: the allowlist gates the commit, not
    // the identifier
    vlad.validate().unwrap();

    // the binding gates the signature codec
    let err = vlad.check_commit(&ms).unwrap_err();
    match err {
        Error::Vlad(VladError::KeyNotAllowed(codec)) => assert_eq!(codec, rejected),
        other => panic!("expected the allowlist rejection, got {other}"),
    }

    // the verify path runs the binding first, so the same rejection
    // fires before the key gate
    let err = vlad.verify(&ms, &mldsa).unwrap_err();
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
    let (Minted { vlad, commit }, leaf_1) =
        try_build_genesis_ceremony(&ceremony_key, &msg, &leaf_1_message, DEFAULT_COMMIT_CODEC)
            .unwrap();

    // leaf 0: the combined identity commit carries the container form,
    // binds to the VLAD, and verifies against the original key
    vlad.validate().unwrap();
    vlad.check_commit(&commit).unwrap();
    vlad.verify(&commit, &ceremony_key).unwrap();
    assert_eq!(commit.depth(), Some(1));
    assert_eq!(vlad.message(), &msg[..]);

    // leaf 1: the detached genesis authorization signature verifies
    // against the same key — the advanced state spent the leaf, the
    // proof ties back to the unchanged tree root — and carries no
    // embedded message
    let vv = ViewBuilder::new(&ceremony_key).verify().build().unwrap();
    vv.verify(&leaf_1, Some(&leaf_1_message)).unwrap();
    assert_eq!(leaf_1.message.len(), 0);
    assert_eq!(leaf_1.depth(), Some(1));
}

#[cfg(feature = "pqc")]
#[test]
fn test_under_pqc_verify_takes_the_public_key_after_the_ceremony() {
    // the ceremony destroys the private ephemeral: a verifier of a
    // published log holds the public key alone, whose codec the pqc gate
    // admits, and the commit's own depth attribute is the depth the gate
    // reads
    let ceremony_key = blake3_512_depth_1_key();
    let public = ViewBuilder::new(&ceremony_key)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();
    assert_eq!(public.codec(), Codec::LamportMerkleBlake3512Pub);
    let msg = container(&[0x0a, 0x0b, 0x0c]);
    let leaf_1_message = container(&[0x11, 0x22, 0x33]);
    let (Minted { vlad, commit }, leaf_1) =
        try_build_genesis_ceremony(&ceremony_key, &msg, &leaf_1_message, DEFAULT_COMMIT_CODEC)
            .unwrap();
    drop(ceremony_key);
    vlad.verify(&commit, &public).unwrap();

    // the detached leaf-1 signature is no commit, and a public key of
    // another ceremony rejects at the signature
    assert!(matches!(
        vlad.verify(&leaf_1, &public),
        Err(Error::Vlad(VladError::NotCombined))
    ));
    let other = ViewBuilder::new(&blake3_512_depth_1_key())
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();
    assert!(vlad.verify(&commit, &other).is_err());

    // a public key outside the allowlist rejects at the key gate
    let mut rng = rand::rng();
    let mldsa = MkBuilder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();
    let mldsa_public = ViewBuilder::new(&mldsa)
        .conv()
        .build()
        .unwrap()
        .to_public_key()
        .unwrap();
    assert!(matches!(
        vlad.verify(&commit, &mldsa_public),
        Err(Error::Vlad(VladError::KeyNotAllowed(Codec::MlDsa65Pub)))
    ));
}

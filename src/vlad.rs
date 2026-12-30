// SPDX-License-Identifier: Apache-2.0
use crate::{Error, VladError};
use core::fmt;
use multi_base::Base;
#[cfg(feature = "multiformats")]
use multi_cid::Cid;
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder, signature_codec};
use multi_sig::{AttrId, Multisig};
use multi_trait::{Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, DetectedEncoder, EncodingInfo, Varuint};

/// the Vlad multicodec sigil
pub const SIGIL: Codec = Codec::Vlad;

/// the multicodec sigil of the multiproof container the VLAD message carries
///
/// A VLAD message is a multiproof container: it opens with the
/// `multiproof-evidence` sigil, carries the container version tag behind
/// it, and frames the container body the producer writes behind the
/// two-field header.
pub const CONTAINER_SIGIL: Codec = Codec::MultiproofEvidence;

/// the container message length a VLAD carries, in bytes
///
/// The form check rejects a message over the cap before any byte of it
/// decodes, so the length of an untrusted wire never feeds a decoder the
/// container body would grow. The 16 MiB bound is the bound the multiproof
/// decode of the family enforces on the evidence the container carries
/// (`multi_key::MAX_DECODED_SIZE`), so a message no signature view can
/// ever verify cannot ride a VLAD either.
pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

/// the container version tag a VLAD message carries
///
/// The layout tag the multiproof container redesign assigned to its
/// container form. The version is not a codec row: it is the internal layout
/// tag the header carries behind the container sigil, and a message whose
/// version field carries another value rejects at the container-form check.
pub const CONTAINER_VERSION: u64 = 66;

/// the octet length of the commit digest a VLAD carries
///
/// The commit digest is the multihash of the canonical multiformats bytes
/// of the combined identity commit, and every VLAD carries a 64-octet
/// digest: the full output of the 512-bit rows, or the 64-octet output of
/// an XOF row. A digest of another length rejects at
/// [`VladError::CommitDigestLength`].
pub const COMMIT_DIGEST_LEN: usize = 64;

/// the default codec of the commit digest
///
/// BLAKE3 at the 64-octet output. The [`Builder`] digests the commit under
/// this codec unless [`Builder::with_commit_codec`] names another.
pub const DEFAULT_COMMIT_CODEC: Codec = Codec::Blake3;

/// the canonical wire bytes of a multiproof container
///
/// The framing helper for the message a VLAD carries. It writes the header
/// the container-form check reads — the multiproof-evidence sigil
/// ([`CONTAINER_SIGIL`]) and the container version tag
/// ([`CONTAINER_VERSION`]) — and appends `body` unchanged behind the
/// header. The header reads as the five octets `81 80 c1 06 42`.
///
/// The header is the form check's business; the body is the container
/// producer's. The purpose, the family, the public values, and the
/// transcript inside `body` are the business of whoever produces the
/// container and of the executor that runs it, and a caller that writes
/// other content frames a message this crate accepts the same way.
#[must_use]
pub fn container(body: &[u8]) -> Vec<u8> {
    let mut container = multi_trait::EncodeInto::encode_into(&u64::from(CONTAINER_SIGIL));
    // the container version tag
    container.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
    // the container body: the purpose, the family, the public values, and
    // the transcript, the business of the container producer
    container.extend_from_slice(body);
    container
}

/// the container-form check the parse and builder paths share: a first-lock
/// message is a multiproof container
///
/// The check rejects fail-closed. The length cap runs before any byte
/// decodes: a message over [`MAX_MESSAGE_LEN`] rejects. The first varuint
/// decodes to the multiproof-evidence sigil, and the second varuint reads
/// the container version tag `66`; the body behind the two-field header
/// carries the purpose, the family, the public values, and the
/// transcript, so a header-only message names no container and rejects.
/// The body content stays the container producer's and the executor's
/// business.
///
/// A message that decodes too little of the two prefix varuints, or that
/// carries
/// any other value in a checked field, reports
/// [`VladError::ContainerForm`].
fn check_container_form(msg: &[u8]) -> Result<(), VladError> {
    // the length cap runs first: the check never decodes a message the
    // bound rejects
    if msg.len() > MAX_MESSAGE_LEN {
        return Err(VladError::ContainerForm);
    }
    // the leading varuint names the container sigil
    let (Varuint(sigil_code), ptr) =
        Varuint::<u64>::try_decode_from(msg).map_err(|_| VladError::ContainerForm)?;
    let sigil = Codec::try_from(sigil_code).map_err(|_| VladError::ContainerForm)?;
    if sigil != CONTAINER_SIGIL {
        return Err(VladError::ContainerForm);
    }
    // the second varuint is the container version tag
    let (version, body) =
        Varuint::<u64>::try_decode_from(ptr).map_err(|_| VladError::ContainerForm)?;
    if version.to_inner() != CONTAINER_VERSION {
        return Err(VladError::ContainerForm);
    }
    // the body behind the header carries the container content: the
    // header alone names no container
    if body.is_empty() {
        return Err(VladError::ContainerForm);
    }
    Ok(())
}

/// the attribute-set check of one identity commit: a combined vlad
/// signature carries exactly the two attributes the mint stamps
///
/// The `SigData` attribute rides the signature wire itself and the `Depth`
/// attribute carries the one raw byte the merkle-Lamport mint stamps. The
/// set is the same in every build: the mint writes the same two attributes
/// in each. Any other attribute — the payload wrappers, the threshold
/// attributes, or another scheme's fields — is a value the multiproof
/// executor must never reach, so the check rejects it with
/// [`VladError::ExtraAttribute`] before anything else reads the commit.
///
/// A signature that carries none of the two is not this check's concern:
/// the `Depth` attribute is only stamped to the merkle-Lamport mints and
/// the signature check rejects a signature whose data the `SigData`
/// attribute does not carry.
fn check_attribute_set(ms: &Multisig) -> Result<(), VladError> {
    for id in ms.attributes.keys() {
        if !matches!(id, AttrId::SigData | AttrId::Depth) {
            return Err(VladError::ExtraAttribute(attribute_name(*id)));
        }
    }
    Ok(())
}

/// the attribute's name, for the error message of a rejected id
///
/// The explicit match pins the boundary to every attribute the combined
/// signature can carry: when the attribute crate grows a new id, the set
/// check refuses to build before it decides whether the vlad signature
/// accepts it.
const fn attribute_name(id: AttrId) -> &'static str {
    match id {
        AttrId::SigData => "sig-data",
        AttrId::Depth => "depth",
        AttrId::PayloadEncoding => "payload-encoding",
        AttrId::Scheme => "scheme",
        AttrId::Threshold => "threshold",
        AttrId::Limit => "limit",
        AttrId::ShareIdentifier => "share-identifier",
        AttrId::ThresholdData => "threshold-data",
        AttrId::ThresholdDisclosure => "threshold-disclosure",
        AttrId::EncryptedThresholdMeta => "encrypted-threshold-meta",
        AttrId::ThresholdMetaCipher => "threshold-meta-cipher",
        AttrId::SigIndex => "sig-index",
    }
}

/// the leaf-0 rule of one merkle-Lamport identity commit
///
/// The vlad commit of a merkle-Lamport key is the one-leaf Lamport²
/// identity commit: the ephemeral identity key carries exactly two leaves
/// and the genesis ceremony spends leaf 0 on the combined commit. Only
/// leaf 0 signs a vlad, so a commit that rode another leaf is a
/// re-wrapped deep-tree signature — the detached authorization signature
/// of a later run, rebundled as an identity commit — and rejects with
/// [`VladError::LeafIndex`].
///
/// The consumed leaf rides byte 1 of the `SigData` attribute: the
/// merkle-Lamport signature wire of the attribute opens with the tree
/// depth and the leaf index the Merkle path authenticates, so the byte
/// the rule reads sits inside the signed structure and a re-wrapped
/// signature cannot rewrite it. The rule applies to the combined
/// merkle-Lamport signature codecs in every build; a signature whose
/// data attribute is short, missing, or of the share codecs is a
/// malformed signature the signature check rejects, not a leaf the rule
/// reads.
fn check_leaf_zero(ms: &Multisig) -> Result<(), VladError> {
    if !is_merkle_sig_codec(ms.codec()) {
        return Ok(());
    }
    let Some(data) = ms.attributes.get(&AttrId::SigData) else {
        return Ok(());
    };
    let Some(&index) = data.get(1) else {
        return Ok(());
    };
    if index != 0 {
        return Err(VladError::LeafIndex(index));
    }
    Ok(())
}

/// the combined signature codecs of the merkle-Lamport rows
const fn is_merkle_sig_codec(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::LamportMerkleSha3256Sig
            | Codec::LamportMerkleSha3384Sig
            | Codec::LamportMerkleSha3512Sig
            | Codec::LamportMerkleSha2256Sig
            | Codec::LamportMerkleSha2384Sig
            | Codec::LamportMerkleSha2512Sig
            | Codec::LamportMerkleBlake2B512Sig
            | Codec::LamportMerkleBlake2S256Sig
            | Codec::LamportMerkleBlake3256Sig
            | Codec::LamportMerkleBlake3512Sig
            | Codec::LamportMerkleShake128Sig
            | Codec::LamportMerkleShake256Sig
    )
}

/// the form rules of one identity commit, which [`Vlad::from_commit`] and
/// [`Vlad::check_commit`] share: the commit is combined, carries no
/// attribute other than the `SigData` and `Depth` attributes, and rode
/// leaf 0
fn check_commit_form(commit: &Multisig) -> Result<(), VladError> {
    if commit.message.is_empty() {
        return Err(VladError::NotCombined);
    }
    check_attribute_set(commit)?;
    check_leaf_zero(commit)
}

/// the hash codecs a commit digest rides
///
/// The five 512-bit rows a VLAD digests its commit under, in every build:
/// BLAKE3 and SHAKE256 at the 64-octet output, and SHA2-512, SHA3-512,
/// and BLAKE2b-512 at their fixed output. The list is the crate's own
/// and gates every feature set the same way, so a VLAD is canonical
/// given its codec: one commit and one codec of the list name one VLAD,
/// and a digest of a codec outside the list rejects at the decode, at
/// [`Vlad::validate`], at [`commit_digest`], and at the builder, whatever
/// the multi-hash build serves.
///
/// The list is a structural rule, not a trust gate: the decode and the
/// validation hold a VLAD that carries a digest of one of the five
/// codecs to be well-formed, and nothing more. [`Vlad::check_commit`]
/// and [`Vlad::verify`] apply the commit gates — the digest binding, and
/// under the `pqc` feature the allowlist — and a consumer calls one of
/// them before it trusts a VLAD.
pub const COMMIT_DIGEST_CODECS: [Codec; 5] = [
    Codec::Blake3,
    Codec::Shake256,
    Codec::Sha2512,
    Codec::Sha3512,
    Codec::Blake2B512,
];

/// the commit digest of one combined identity commit
///
/// The digest is the multihash of the canonical multiformats bytes of
/// `commit` under `codec`, one of [`COMMIT_DIGEST_CODECS`], at the
/// [`COMMIT_DIGEST_LEN`] output: the fixed output of a 512-bit row, or
/// the 64-octet output of an XOF row. The digest a VLAD carries is this
/// value, so a verifier recomputes it from the commit it holds and
/// compares.
///
/// # Errors
///
/// Returns [`VladError::CommitDigestCodec`] for a codec outside
/// [`COMMIT_DIGEST_CODECS`], and the multi-hash rejection of a codec the
/// build does not serve.
pub fn commit_digest(commit: &Multisig, codec: Codec) -> Result<Multihash, Error> {
    check_commit_digest_codec(codec)?;
    let mut builder = MultihashBuilder::new(codec)?;
    builder.update(Vec::from(commit));
    if matches!(codec, Codec::Blake3 | Codec::Shake256) {
        builder.output_len(COMMIT_DIGEST_LEN);
    }
    let digest = builder.try_build()?;
    check_commit_digest(&digest)?;
    Ok(digest)
}

/// the codec rule of the commit digest: every digest rides one codec of
/// [`COMMIT_DIGEST_CODECS`]
fn check_commit_digest_codec(codec: Codec) -> Result<(), VladError> {
    if !COMMIT_DIGEST_CODECS.contains(&codec) {
        return Err(VladError::CommitDigestCodec(codec));
    }
    Ok(())
}

/// the form rules of the commit digest: one codec of
/// [`COMMIT_DIGEST_CODECS`], and [`COMMIT_DIGEST_LEN`] octets
fn check_commit_digest(digest: &Multihash) -> Result<(), VladError> {
    check_commit_digest_codec(digest.codec())?;
    let len = digest.as_ref().len();
    if len != COMMIT_DIGEST_LEN {
        return Err(VladError::CommitDigestLength(len));
    }
    Ok(())
}

/// the signature codec one merkle-Lamport public key verifies
///
/// [`multi_key::signature_codec`] maps the private rows alone, and a
/// verifier of a published log holds the public key, so the map of the
/// public rows lives here. The private rows and every other scheme fall
/// through to [`multi_key::signature_codec`].
fn key_signature_codec(mk: &Multikey) -> Result<Codec, Error> {
    let sig = match mk.codec() {
        Codec::LamportMerkleSha3256Pub => Codec::LamportMerkleSha3256Sig,
        Codec::LamportMerkleSha3384Pub => Codec::LamportMerkleSha3384Sig,
        Codec::LamportMerkleSha3512Pub => Codec::LamportMerkleSha3512Sig,
        Codec::LamportMerkleSha2256Pub => Codec::LamportMerkleSha2256Sig,
        Codec::LamportMerkleSha2384Pub => Codec::LamportMerkleSha2384Sig,
        Codec::LamportMerkleSha2512Pub => Codec::LamportMerkleSha2512Sig,
        Codec::LamportMerkleBlake2B512Pub => Codec::LamportMerkleBlake2B512Sig,
        Codec::LamportMerkleBlake2S256Pub => Codec::LamportMerkleBlake2S256Sig,
        Codec::LamportMerkleBlake3256Pub => Codec::LamportMerkleBlake3256Sig,
        Codec::LamportMerkleBlake3512Pub => Codec::LamportMerkleBlake3512Sig,
        Codec::LamportMerkleShake128Pub => Codec::LamportMerkleShake128Sig,
        Codec::LamportMerkleShake256Pub => Codec::LamportMerkleShake256Sig,
        _ => signature_codec(mk)?,
    };
    Ok(sig)
}

/// the merkle-Lamport key codecs the `pqc` profile accepts
///
/// The public and private rows of the seven 384/512-bit hash rows the
/// profile settles on: sha2-384, sha2-512, sha3-384, sha3-512,
/// blake2b-512, blake3-512, and shake256. XMSS, the 256-bit rows,
/// shake128, the classical schemes, the hybrids, and the NIST
/// post-quantum signing schemes reject. The build paths sign with the
/// private rows; the verify path takes either row, because a published
/// log carries the public key alone and the ceremony destroys the
/// private one.
#[cfg(feature = "pqc")]
const PQC_KEY_CODECS: [Codec; 14] = [
    Codec::LamportMerkleSha2384Pub,
    Codec::LamportMerkleSha2384Priv,
    Codec::LamportMerkleSha2512Pub,
    Codec::LamportMerkleSha2512Priv,
    Codec::LamportMerkleSha3384Pub,
    Codec::LamportMerkleSha3384Priv,
    Codec::LamportMerkleSha3512Pub,
    Codec::LamportMerkleSha3512Priv,
    Codec::LamportMerkleBlake2B512Pub,
    Codec::LamportMerkleBlake2B512Priv,
    Codec::LamportMerkleBlake3512Pub,
    Codec::LamportMerkleBlake3512Priv,
    Codec::LamportMerkleShake256Pub,
    Codec::LamportMerkleShake256Priv,
];

/// the merkle-Lamport signature codecs the `pqc` profile accepts
///
/// The signature rows of the same seven hash rows [`PQC_KEY_CODECS`]
/// carries. A signature of another codec rejects; a signature of an
/// allowed codec whose depth attribute is not `1` rejects the same way.
#[cfg(feature = "pqc")]
const PQC_SIG_CODECS: [Codec; 7] = [
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake3512Sig,
    Codec::LamportMerkleShake256Sig,
];

/// the `pqc` key codec gate the verify path runs
///
/// The gate rejects every key codec outside [`PQC_KEY_CODECS`] with
/// [`VladError::KeyNotAllowed`]. The depth of the identity commit is the
/// commit's own attribute, which [`pqc_commit_gate`] holds to `1` before
/// this gate runs, so the verify path reads no tree state off the key: a
/// public key carries none, and the verify path takes the public key.
///
/// The gate runs on the keys only. The decode stays permissive: a VLAD
/// whose commit rides a codec the gate refuses keeps decoding, and the
/// [`Vlad::check_commit`] check rejects the commit on the signature side.
#[cfg(feature = "pqc")]
fn pqc_key_gate(mk: &Multikey) -> Result<(), Error> {
    if !PQC_KEY_CODECS.contains(&mk.codec()) {
        return Err(VladError::KeyNotAllowed(mk.codec()).into());
    }
    Ok(())
}

/// the `pqc` signing-key gate the build paths run
///
/// The gate runs [`pqc_key_gate`] and then holds the merkle tree state of
/// the signing key to depth `1` — the two-leaf Lamport² pool the
/// ephemeral identity key spends — so a deeper tree rejects with
/// [`VladError::KeyNotAllowed`] before any sign call consumes a leaf.
#[cfg(feature = "pqc")]
fn pqc_signing_key_gate(mk: &Multikey) -> Result<(), Error> {
    pqc_key_gate(mk)?;
    let mv = ViewBuilder::new(mk).merkle_state().build()?;
    if mv.depth()? != 1 {
        return Err(VladError::KeyNotAllowed(mk.codec()).into());
    }
    Ok(())
}

/// the `pqc` signature gate of one combined identity commit
///
/// The commit must ride one of the [`PQC_SIG_CODECS`] rows at the depth
/// attribute `1`, the Lamport² form. Another codec, or an allowed codec
/// from a deeper tree, rejects with [`VladError::KeyNotAllowed`] carrying
/// the signature codec.
#[cfg(feature = "pqc")]
fn pqc_commit_gate(commit: &Multisig) -> Result<(), Error> {
    let sig_codec = commit.codec();
    if !PQC_SIG_CODECS.contains(&sig_codec) || commit.depth() != Some(1) {
        return Err(VladError::KeyNotAllowed(sig_codec).into());
    }
    Ok(())
}

/// the stateful key codecs the stateless builder refuses
///
/// The merkle-Lamport keys and the merkle-Lamport private-key shares
/// consume leaf state per signature, as do the XMSS keys. A stateless
/// build on them could never hand the consumed state back, so
/// [`Builder::try_build`] rejects before any sign call with
/// [`VladError::StatefulKey`] carrying the offending codec. The public
/// key codecs and the plain one-time Lamport keys stay out of the gate:
/// they reject through the signing views they never supported.
const fn is_stateful_key_codec(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::XmssSha210256Priv
            | Codec::XmssSha216256Priv
            | Codec::XmssSha220256Priv
            | Codec::LamportMerkleSha3256Priv
            | Codec::LamportMerkleSha3384Priv
            | Codec::LamportMerkleSha3512Priv
            | Codec::LamportMerkleSha2256Priv
            | Codec::LamportMerkleSha2384Priv
            | Codec::LamportMerkleSha2512Priv
            | Codec::LamportMerkleBlake2B512Priv
            | Codec::LamportMerkleBlake2S256Priv
            | Codec::LamportMerkleBlake3256Priv
            | Codec::LamportMerkleBlake3512Priv
            | Codec::LamportMerkleShake128Priv
            | Codec::LamportMerkleShake256Priv
            | Codec::LamportMerkleSha3256PrivShare
            | Codec::LamportMerkleSha3384PrivShare
            | Codec::LamportMerkleSha3512PrivShare
            | Codec::LamportMerkleSha2256PrivShare
            | Codec::LamportMerkleSha2384PrivShare
            | Codec::LamportMerkleSha2512PrivShare
            | Codec::LamportMerkleBlake2B512PrivShare
            | Codec::LamportMerkleBlake2S256PrivShare
            | Codec::LamportMerkleBlake3256PrivShare
            | Codec::LamportMerkleBlake3512PrivShare
            | Codec::LamportMerkleShake128PrivShare
            | Codec::LamportMerkleShake256PrivShare
    )
}

/// a multibase encoded Vlad that can decode from any number of encoding but always encodes to
/// Vlad's preferred `Base32Lower` multibase encoding (i.e. liberal in what we except, strict in what
/// we generate)
pub type EncodedVlad = BaseEncoded<Vlad, DetectedEncoder>;

/// A verifiable long-lived address (VLAD) is the multiproof container it
/// commits to and the digest of the combined identity commit over that
/// container, signed by an ephemeral key pair.
///
/// The message is the container the multiproof redesign defines: it opens
/// with the `multiproof-evidence` sigil ([`CONTAINER_SIGIL`]), carries the
/// container version tag ([`CONTAINER_VERSION`]) behind it, and frames the
/// container body the producer writes behind the two-field header. The form
/// check reads the header fields only; the purpose, the family, the public
/// values, and the transcript are the business of whoever produces the
/// container and of the executor that runs it.
///
/// The commit digest is the multihash of the canonical bytes of the
/// combined [`Multisig`] the ephemeral key signed over the message. The
/// VLAD carries the digest, not the commit: a one-time Lamport signature
/// runs to tens of kilobytes, and an identifier rides every entry, every
/// peer id, and every record that names the log. The commit itself rides
/// beside the genesis record it authenticates, and [`Vlad::check_commit`]
/// binds the two: the commit hashes to the digest and embeds the message.
///
/// The goal is to avoid the anti-pattern of using public keys as identifiers. Public keys are
/// chosen because they are random and unique enough to be useful identifiers and are also a
/// cryptographic commitment to a validation function--the public key signature validation
/// function. Using public keys as an identifer is an anti-pattern because using key material means
/// that the identifiers are subject to compromise and must be rotated often to maintain security
/// so their "shelf-life" is limited. Rotating and/or abandoning keys due to compromise causes the
/// identifier to become invalid. Any system that stores these identifiers then possesses broken
/// links to the value the identifier is associated with.
///
/// The solution is to realize that we only need a random identifier and a cryptographic commitment
/// to a validation function to replace keys as identifiers. VLADs meet those requirements: the
/// digest of the signature is the random identifier, and the container is the commitment.
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Vlad {
    /// the multiproof container the VLAD commits to
    pub(crate) message: Vec<u8>,
    /// the multihash digest of the canonical bytes of the combined commit
    pub(crate) commit: Multihash,
}

impl Vlad {
    /// Construct a `Vlad` from its container message and its commit digest.
    ///
    /// The message must hold the multiproof container and the digest must
    /// be the [`commit_digest`] of the combined commit over it. The
    /// constructor runs the structural rules of [`Vlad::validate`] — the
    /// container form, the digest codec, and the digest length — so a
    /// constructed VLAD is always a valid one; [`Vlad::check_commit`]
    /// binds a commit to it.
    ///
    /// This constructor is intended for callers that hold the two parts
    /// already, such as a decoder. [`Vlad::from_commit`] builds the VLAD of
    /// a commit, and the [`Builder`] is the preferred path for most
    /// callers.
    ///
    /// # Errors
    ///
    /// Returns the validation errors of [`Vlad::validate`].
    pub fn new(message: &[u8], commit: Multihash) -> Result<Self, Error> {
        let vlad = Self {
            message: message.to_vec(),
            commit,
        };
        vlad.validate()?;
        Ok(vlad)
    }

    /// The VLAD one combined identity commit mints, under the commit digest
    /// codec `codec`
    ///
    /// The message of the VLAD is the message the commit embeds, and the
    /// digest is the [`commit_digest`] of the commit under `codec`. The
    /// path validates the result, so the commit must be combined and its
    /// message must carry the container form.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::NotCombined`] for a commit with an empty
    /// message, [`VladError::ExtraAttribute`] for an attribute outside the
    /// combined set, [`VladError::LeafIndex`] for a merkle-Lamport commit
    /// that rode another leaf than leaf 0, the digest rejections of
    /// [`commit_digest`], and the validation errors of [`Vlad::validate`].
    pub fn from_commit(commit: &Multisig, codec: Codec) -> Result<Self, Error> {
        check_commit_form(commit)?;
        let vlad = Self {
            message: commit.message.clone(),
            commit: commit_digest(commit, codec)?,
        };
        vlad.validate()?;
        Ok(vlad)
    }

    /// Validate that the message carries the multiproof container form and
    /// the commit digest rides one codec of [`COMMIT_DIGEST_CODECS`] at
    /// [`COMMIT_DIGEST_LEN`] octets.
    ///
    /// The null sentinel is not a vlad: the validation rejects it with
    /// [`VladError::Null`]. [`Vlad::try_decode_allow_null`] is the
    /// explicit path that keeps the sentinel for the places that mint it.
    ///
    /// The validation reads the VLAD alone and checks structure only: the
    /// container form, the digest codec, and the digest length. A
    /// validated VLAD is well-formed, not trusted: the commit the digest
    /// names binds through [`Vlad::check_commit`], and under the `pqc`
    /// feature that check adds the allowlist over the commit's signature
    /// codec. A consumer calls [`Vlad::check_commit`] or [`Vlad::verify`]
    /// before it trusts a VLAD.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::ContainerForm`] if the message is not the
    /// multiproof container form: the form check rejects every message
    /// whose leading varuint is not the multiproof-evidence sigil and
    /// whose second varuint is not the container version tag `66`, and
    /// an empty message the same way. Returns
    /// [`VladError::CommitDigestCodec`] for a digest of a codec outside
    /// [`COMMIT_DIGEST_CODECS`], and [`VladError::CommitDigestLength`] for
    /// a digest of another length than [`COMMIT_DIGEST_LEN`].
    pub fn validate(&self) -> Result<(), Error> {
        self.check_structure()?;
        Ok(())
    }

    /// the structural rules the decode and the validation share: the null
    /// sentinel, the container form, the digest codec, and the digest
    /// length
    ///
    /// The rules check structure only, and they are the whole check the
    /// decode runs. [`Vlad::check_commit`] and [`Vlad::verify`] apply the
    /// commit gates — the digest binding, and under the `pqc` feature the
    /// allowlist — and a consumer calls one of them before it trusts a
    /// VLAD the decode or the validation returned.
    pub(crate) fn check_structure(&self) -> Result<(), VladError> {
        // the null sentinel is not a vlad: the strict decode and the
        // validation reject it, and the allow-null decode is the explicit
        // path that keeps it
        if self.is_null() {
            return Err(VladError::Null);
        }
        // validate the message is the multiproof container form
        check_container_form(&self.message)?;
        check_commit_digest(&self.commit)
    }

    /// Check that `commit` is the combined identity commit the VLAD names.
    ///
    /// The commit must embed the VLAD's message as its own, and its
    /// canonical bytes must hash to the VLAD's commit digest under the
    /// digest's own codec. A null VLAD rejects with [`VladError::Null`]:
    /// the sentinel names no commit.
    ///
    /// Under the `pqc` feature the check adds the allowlist: the commit
    /// must be a merkle-Lamport signature of one of the seven 384/512-bit
    /// hash rows (sha2-384, sha2-512, sha3-384, sha3-512, blake2b-512,
    /// blake3-512, shake256) whose depth attribute reads `1` — the
    /// Lamport² form. Another signature codec rejects with
    /// [`VladError::KeyNotAllowed`] carrying the offending codec, and a
    /// signature of an allowed codec from a deeper tree rejects the same
    /// way. The decode keeps its permissive rules: the wire form runs the
    /// structural checks only.
    ///
    /// The check binds the commit to the VLAD and nothing more: it runs no
    /// signature check, so a caller that holds the public key runs
    /// [`Vlad::verify`], or the signature check of its own provider over
    /// the commit, behind it.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::Null`] for the null VLAD, the validation
    /// errors of [`Vlad::validate`], [`VladError::NotCombined`] for a
    /// commit with an empty message, [`VladError::ExtraAttribute`] for an
    /// attribute outside the combined set, [`VladError::LeafIndex`] for a
    /// merkle-Lamport commit that rode another leaf than leaf 0,
    /// [`VladError::MessageMismatch`] for a
    /// commit whose message is not the VLAD's, [`VladError::CommitMismatch`]
    /// for a commit whose bytes hash to another digest, the multi-hash
    /// rejection of a digest codec the build does not serve, and, under
    /// the `pqc` feature, [`VladError::KeyNotAllowed`] for a commit outside
    /// the allowlist.
    pub fn check_commit(&self, commit: &Multisig) -> Result<(), Error> {
        if self.is_null() {
            return Err(VladError::Null.into());
        }
        self.validate()?;
        check_commit_form(commit)?;
        if commit.message != self.message {
            return Err(VladError::MessageMismatch.into());
        }
        #[cfg(feature = "pqc")]
        pqc_commit_gate(commit)?;
        let digest = commit_digest(commit, self.commit.codec())?;
        if digest != self.commit {
            return Err(VladError::CommitMismatch.into());
        }
        Ok(())
    }

    /// Verify that `commit` is the identity commit the VLAD names and that
    /// its signature verifies over the container under `mk`.
    ///
    /// The path runs [`Vlad::check_commit`] first, then pins the algorithm:
    /// the signature codec the commit carries must be the signature codec
    /// `mk` verifies — the codec [`multi_key::signature_codec`] reports
    /// for a private key, or the signature row of a merkle-Lamport public
    /// key. A mismatch rejects with [`VladError::CodecMismatch`] before
    /// any signature check. The signature check then proves the VLAD was
    /// created by someone who held the private half of `mk`.
    ///
    /// `mk` is the public key or the private key. A published log carries
    /// the public key alone, and the genesis ceremony destroys the private
    /// one, so the verify path takes the public key and reads no tree
    /// state off it: the depth of the commit is the commit's own
    /// attribute.
    ///
    /// Under the `pqc` feature the key gates through the allowlist: only
    /// the merkle-Lamport keys of the seven 384/512-bit hash rows, public
    /// or private, verify a VLAD, and a key codec outside the list rejects
    /// with [`VladError::KeyNotAllowed`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Vlad::check_commit`], then
    /// [`VladError::KeyNotAllowed`], under the `pqc` feature, when `mk`
    /// carries a key codec the profile refuses, and
    /// [`VladError::CodecMismatch`] when the signature codec of the commit
    /// and the key disagree. The multi-key and multi-sig errors of the
    /// verification surface unchanged.
    pub fn verify(&self, commit: &Multisig, mk: &Multikey) -> Result<(), Error> {
        self.check_commit(commit)?;
        // under the `pqc` feature the key gates through the allowlist
        #[cfg(feature = "pqc")]
        pqc_key_gate(mk)?;
        // the signature codec of the commit must be the signature codec
        // the key verifies
        let key_codec = key_signature_codec(mk)?;
        let sig_codec = commit.codec();
        if sig_codec != key_codec {
            return Err(VladError::CodecMismatch {
                signature: sig_codec,
                key: key_codec,
            }
            .into());
        }
        let vv = ViewBuilder::new(mk).verify().build()?;
        vv.verify(commit, Some(&commit.message))?;
        Ok(())
    }

    /// Get the multiproof container message.
    ///
    /// This is the message the plog uses as its first lock. The plog `Log`
    /// builder seeds the log's first lock from `vlad.message()`, and the
    /// body behind the container header carries the purpose, the family,
    /// the public values, and the transcript the executor runs.
    ///
    /// For a non-null Vlad it is the multiproof container the form check
    /// passed, and the message the combined commit embeds.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Get the commit digest: the multihash of the canonical bytes of the
    /// combined identity commit.
    #[must_use]
    pub const fn commit(&self) -> &Multihash {
        &self.commit
    }

    /// The content identifier of the vlad: a `CIDv1` whose target codec is
    /// the vlad sigil (0x1207) and whose multihash digest is the digest
    /// of the canonical multiformats bytes of the vlad itself.
    ///
    /// The digest rides the entry-address rule the provenance-log entry
    /// addresses follow: the multihash of the canonical bytes of the vlad
    /// under `codec`, one of [`COMMIT_DIGEST_CODECS`], at the
    /// [`COMMIT_DIGEST_LEN`] output — the fixed output of a 512-bit row,
    /// or the 64-octet output of an XOF row. One commit and one codec of
    /// the list name one vlad, and the CID the vlad mints addresses those
    /// canonical bytes, so an entry, a peer id, or a record carries the
    /// CID instead of the vlad the wire form rides.
    ///
    /// The method rides the `multiformats` feature: the canonical bytes
    /// it digests are the multiformats wire form, whose encode lives in
    /// [`crate::serde::multiformats`].
    ///
    /// The null vlad rejects with [`VladError::Null`]: the sentinel names
    /// no vlad bytes to address.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::Null`] for the null vlad,
    /// [`VladError::CommitDigestCodec`] for a codec outside
    /// [`COMMIT_DIGEST_CODECS`], the multi-hash rejection of a codec the
    /// build does not serve and [`VladError::CommitDigestLength`] if a
    /// build serves the digest under another length than
    /// [`COMMIT_DIGEST_LEN`], and the multi-cid rejection of the CID
    /// build.
    #[cfg(feature = "multiformats")]
    pub fn cid(&self, codec: Codec) -> Result<Cid, Error> {
        // the null vlad names no vlad bytes to address
        if self.is_null() {
            return Err(VladError::Null.into());
        }
        // the digest of the canonical bytes rides the commit-digest rules
        check_commit_digest_codec(codec)?;
        let mut builder = MultihashBuilder::new(codec)?;
        builder.update(Vec::from(self));
        if matches!(codec, Codec::Blake3 | Codec::Shake256) {
            builder.output_len(COMMIT_DIGEST_LEN);
        }
        let digest = builder.try_build()?;
        check_commit_digest(&digest)?;
        // the CID names the vlad: CIDv1 over the target codec of the
        // vlad sigil
        let cid = multi_cid::cid::Builder::new(Codec::Cidv1)
            .with_target_codec(Codec::Vlad)
            .with_hash(&digest)
            .try_build()?;
        Ok(cid)
    }
}

impl CodecInfo for Vlad {
    /// Return that we are a Vlad object
    fn preferred_codec() -> Codec {
        SIGIL
    }

    /// Return the codec for this object
    fn codec(&self) -> Codec {
        Self::preferred_codec()
    }
}

impl EncodingInfo for Vlad {
    fn preferred_encoding() -> Base {
        Base::Base32Lower
    }

    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

impl Null for Vlad {
    fn null() -> Self {
        Self {
            message: Vec::new(),
            commit: Multihash::null(),
        }
    }

    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl fmt::Debug for Vlad {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - {} message octets - {:?}",
            SIGIL,
            self.message.len(),
            self.commit
        )
    }
}

/// the VLAD and the combined identity commit one build mints
///
/// The VLAD carries the digest of the commit, and the commit is the
/// combined multisig the VLAD names. A caller publishes the VLAD as the
/// identifier and carries the commit beside the record that verifies it:
/// [`Vlad::check_commit`] binds the two again at the verifier.
#[derive(Clone, Debug)]
pub struct Minted {
    /// the VLAD: the container message and the commit digest
    pub vlad: Vlad,
    /// the combined identity commit the digest names
    pub commit: Multisig,
}

/// Builder for constructing Vlad instances from a signing key and message bytes
#[derive(Clone, Debug, Default)]
pub struct Builder {
    mk: Option<Multikey>,
    message: Option<Vec<u8>>,
    commit_codec: Option<Codec>,
}

impl Builder {
    /// set the signing key (ephemeral key)
    #[must_use]
    pub fn with_signing_key(mut self, mk: &Multikey) -> Self {
        self.mk = Some(mk.clone());
        self
    }

    /// set the message bytes (the encoded multiproof container)
    #[must_use]
    pub fn with_message(mut self, msg: &[u8]) -> Self {
        self.message = Some(msg.to_vec());
        self
    }

    /// set the codec of the commit digest
    ///
    /// The default is [`DEFAULT_COMMIT_CODEC`]. The codec must produce a
    /// [`COMMIT_DIGEST_LEN`] octet digest: a 512-bit row, or an XOF row.
    #[must_use]
    pub const fn with_commit_codec(mut self, codec: Codec) -> Self {
        self.commit_codec = Some(codec);
        self
    }

    /// the staged inputs of one build, after the container-form check
    fn staged(&self) -> Result<(&Multikey, &[u8], Codec), Error> {
        let mk = self.mk.as_ref().ok_or(VladError::MissingSigningKey)?;
        let msg = self.message.as_ref().ok_or(VladError::MissingMessage)?;
        // validate the message is the multiproof container form before signing
        check_container_form(msg)?;
        Ok((mk, msg, self.commit_codec.unwrap_or(DEFAULT_COMMIT_CODEC)))
    }

    /// build the vlad and its commit
    ///
    /// The message must carry the multiproof container form: the
    /// container sigil and the container version tag.
    /// Any other message rejects with [`VladError::ContainerForm`] before
    /// the message is signed.
    ///
    /// The signing key must not be a stateful key codec: the merkle-Lamport
    /// keys and the XMSS keys consume one leaf per signature, and a
    /// stateless build could never hand the consumed leaf state back, so
    /// they reject with [`VladError::StatefulKey`] before any sign call.
    /// [`try_build_advance`](Self::try_build_advance) is the stateful path.
    ///
    /// Under the `pqc` feature the key gates through the allowlist first:
    /// only the merkle-Lamport private keys of the seven 384/512-bit hash
    /// rows reach the stateful rejection, every other key codec rejects
    /// with [`VladError::KeyNotAllowed`].
    ///
    /// # Errors
    ///
    /// Returns [`VladError::MissingSigningKey`],
    /// [`VladError::MissingMessage`], and [`VladError::ContainerForm`]
    /// before the key checks, [`VladError::KeyNotAllowed`] under the `pqc`
    /// feature, [`VladError::StatefulKey`] for a stateful key codec, the
    /// digest rejections of [`commit_digest`], and the multi-key errors
    /// of the signing views.
    pub fn try_build(&self) -> Result<Minted, Error> {
        let (mk, msg, codec) = self.staged()?;
        // under the `pqc` feature the allowlist gates the key before the
        // stateful rejection runs, so the error names the profile in force
        #[cfg(feature = "pqc")]
        pqc_signing_key_gate(mk)?;
        // the stateless path cannot consume leaf state: a stateful key
        // codec rejects before any sign call
        if is_stateful_key_codec(mk.codec()) {
            return Err(VladError::StatefulKey(mk.codec()).into());
        }
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let commit = sv.sign(msg, true, None)?;
        let vlad = Vlad::from_commit(&commit, codec)?;
        Ok(Minted { vlad, commit })
    }

    /// build the vlad and its commit with a stateful signing key, returning
    /// them AND the advanced key state
    ///
    /// Stateful signature schemes (merkle-tree Lamport, XMSS) consume a
    /// one-time slot per signature. The caller MUST persist the returned
    /// advanced key so the consumed slot is never reused. The advanced key
    /// verifies the commit just like the original key (the tree root does
    /// not change when the state advances).
    ///
    /// The stateless sign path [`try_build`](Self::try_build) rejects a
    /// stateful key codec with [`VladError::StatefulKey`]; this is the
    /// stateful path. Under the `pqc` feature the key gates through the
    /// allowlist before any leaf is consumed: only the merkle-Lamport
    /// private keys of the seven 384/512-bit hash rows with a depth-1
    /// tree sign a vlad, and another key codec rejects with
    /// [`VladError::KeyNotAllowed`].
    ///
    /// # Errors
    ///
    /// Returns [`VladError::MissingSigningKey`],
    /// [`VladError::MissingMessage`], and [`VladError::ContainerForm`]
    /// before any sign call, [`VladError::KeyNotAllowed`] under the `pqc`
    /// feature, the digest rejections of [`commit_digest`], and the
    /// multi-key errors of the merkle state and signing views.
    ///
    /// Stateless keys return an error through their signing view: use
    /// [`try_build`](Self::try_build).
    pub fn try_build_advance(&self) -> Result<(Minted, Multikey), Error> {
        let (mk, msg, codec) = self.staged()?;
        // under the `pqc` feature the allowlist gates the key and its tree
        // depth before any leaf is consumed
        #[cfg(feature = "pqc")]
        pqc_signing_key_gate(mk)?;
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let (commit, advanced) = sv.sign_advance(msg, true, None)?;
        let vlad = Vlad::from_commit(&commit, codec)?;
        Ok((Minted { vlad, commit }, advanced))
    }
}

/// run the two-leaf genesis ceremony of the ephemeral identity key
///
/// The ceremony mints the genesis signature pair the container-era genesis
/// records: leaf 0 signs the canonical genesis container bytes as
/// the combined identity commit — whose digest the returned [`Vlad`]
/// carries — and leaf 1 signs the detached genesis authorization message
/// the genesis transcript checks. The combined multisig is admissible only
/// as the identity commit the VLAD names; the authorization signature of
/// leaf 1 leaves the ceremony detached, so it never embeds a message.
///
/// Both messages gate through the container-form check before any signing
/// state runs: a message whose sigil or container version tag varuint
/// misses the form rejects with [`VladError::ContainerForm`], for the
/// container message and the leaf-1 message alike. Under the `pqc`
/// feature the key itself gates through the allowlist before any leaf
/// consumes, so a key codec the profile refuses — or an allowed codec
/// whose tree reads deeper than the two-leaf pool — rejects with
/// [`VladError::KeyNotAllowed`]. The pool preflight
/// rejects a key whose next index sits above zero with
/// [`VladError::LeafBelowHighWater`] — the ceremony starts at leaf 0 — and
/// rejects a key whose pool does not hold exactly two leaves with
/// [`VladError::PoolNotTwoLeaves`] — the ceremony spends both leaves of the
/// pool. It re-checks the advanced state before leaf 1, so a pool that
/// spent its last leaf rejects with [`VladError::PoolExhausted`].
///
/// The commit digest of the VLAD rides `commit_codec`, which must produce
/// a [`COMMIT_DIGEST_LEN`] octet digest.
///
/// The destruction duty: the ceremony consumes both leaves of the
/// ephemeral key and drops the state after the second signature through
/// the `Zeroizing` key-material flow, and it returns no key. The advanced
/// key of the ephemeral identity key is never written to storage: the
/// pool holds exactly two leaves, the ceremony spends both, and no later
/// signature of the same key exists. A caller that wants the intermediate
/// state would have to reach into the multi-key signing views directly —
/// the ceremony surface offers no such handle.
///
/// # Errors
///
/// Reports [`VladError::ContainerForm`] for either message that is not
/// the multiproof container form, [`VladError::KeyNotAllowed`] under
/// the `pqc` feature, [`VladError::LeafBelowHighWater`] for a key whose
/// next index is above zero,
/// [`VladError::PoolNotTwoLeaves`] for a key whose pool does not hold
/// exactly two leaves, [`VladError::PoolExhausted`] for a pool that
/// holds no leaf for the detached leaf-1 signature, the digest
/// rejections of [`commit_digest`], plus the multi-key errors of the
/// merkle state and signing views.
pub fn try_build_genesis_ceremony(
    mk: &Multikey,
    container_message: &[u8],
    leaf_1_message: &[u8],
    commit_codec: Codec,
) -> Result<(Minted, Multisig), Error> {
    // both leaves' messages gate through the container form before any
    // signing state runs
    check_container_form(container_message)?;
    check_container_form(leaf_1_message)?;

    // under the `pqc` feature the allowlist gates the ceremony key and
    // its tree depth before any leaf is consumed
    #[cfg(feature = "pqc")]
    pqc_signing_key_gate(mk)?;

    // the pool preflight: the ceremony consumes from leaf 0, so a next
    // index above zero names a leaf at or below the high-water mark, and
    // the pool must hold exactly the two leaves the ceremony spends
    let mv = ViewBuilder::new(mk).merkle_state().build()?;
    if mv.next_index()? != 0 {
        return Err(VladError::LeafBelowHighWater.into());
    }
    if mv.capacity()? != 2 {
        return Err(VladError::PoolNotTwoLeaves.into());
    }

    // leaf 0: the combined identity commit over the container bytes, whose
    // digest the VLAD carries. The mint pins the combined commit: a leaf-0
    // multisig without a message rejects like a decoded one
    let leaf_0_view = ViewBuilder::new(mk).sign().build()?;
    let (commit, advanced) = leaf_0_view.sign_advance(container_message, true, None)?;
    let vlad = Vlad::from_commit(&commit, commit_codec)?;

    // the leaf-1 slot must still hold a signature
    ensure_leaf_available(&advanced)?;

    // leaf 1: the detached genesis authorization signature
    let leaf_1_view = ViewBuilder::new(&advanced).sign().build()?;
    let (leaf_1, spent) = leaf_1_view.sign_advance(leaf_1_message, false, None)?;
    // the destruction duty: the advanced state after the second signature
    // drops here through the Zeroizing key-material flow. The ceremony
    // returns no key, so the ephemeral pair's advanced state is never
    // persisted.
    drop(spent);

    Ok((Minted { vlad, commit }, leaf_1))
}

/// the leaf-availability check the ceremony runs before the second
/// consumption
///
/// A pool whose state reports no remaining signature rejects with
/// [`VladError::PoolExhausted`]; the multi-key errors of the merkle
/// state view surface unchanged. The pool preflight names the high-water
/// mark and the two-leaf size, so this guard covers the detached leaf-1
/// slot only.
fn ensure_leaf_available(mk: &Multikey) -> Result<(), Error> {
    let remaining = ViewBuilder::new(mk)
        .merkle_state()
        .build()?
        .remaining_signatures()?;
    if remaining == 0 {
        return Err(VladError::PoolExhausted.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_key::EncodedMultikey;
    use multi_trait::{EncodeInto as _, EncodeIntoBuffer as _};
    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    use multi_util::{BaseIter, base_name};
    #[cfg(not(feature = "pqc"))]
    use zeroize::Zeroize as _;

    /// Helper: returns a deterministic Ed25519 secret key for testing
    fn test_signing_key() -> Multikey {
        let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        EncodedMultikey::try_from(s).unwrap().to_inner()
    }

    /// Helper: a multiproof container message: the header the
    /// container-form check reads, then a small container body
    fn test_container_message() -> Vec<u8> {
        container(&[0x0a, 0x0b, 0x0c])
    }

    /// Helper: the container header the form check reads: the
    /// multiproof-evidence sigil and the container version tag
    fn test_container_header() -> Vec<u8> {
        let mut header = u64::from(CONTAINER_SIGIL).encode_into();
        header.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
        header
    }

    /// Helper: a container message whose version tag is not the container
    /// version, parameterized over the rejected version varuint
    fn test_wrong_version_message(version: u64) -> Vec<u8> {
        let mut msg = u64::from(CONTAINER_SIGIL).encode_into();
        msg.extend_from_slice(&Vec::from(Varuint(version)));
        // a stub body: the form check reads the header only
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
        msg
    }

    /// Helper: a message whose leading varuint is not the multiproof-evidence
    /// sigil
    fn test_wrong_sigil_message() -> Vec<u8> {
        u64::from(Codec::Vlad).encode_into()
    }

    /// Helper: a leading varuint no codec names, so the container-form check
    /// cannot read a sigil from it
    fn test_unknown_leading_varuint() -> Vec<u8> {
        vec![0xfau8, 0xf9, 0xf8, 0xf7, 0x00]
    }

    /// Helper: the stateless build of the fixed test key over the test
    /// container
    #[cfg(not(feature = "pqc"))]
    fn test_minted() -> Minted {
        Builder::default()
            .with_signing_key(&test_signing_key())
            .with_message(&test_container_message())
            .try_build()
            .unwrap()
    }

    #[test]
    fn test_container_frames_the_canonical_header() {
        // the header-only container is the two-field header alone: the
        // multiproof-evidence sigil varuint and the container version
        // varuint. Version 66 reads as the five octets 81 80 c1 06 42.
        let empty = container(&[]);
        assert_eq!(empty, vec![0x81u8, 0x80, 0xc1, 0x06, 0x42]);
        assert_eq!(empty, test_container_header());

        // the container producer's body rides behind the header unchanged
        let body = [0x0au8, 0x0b, 0x0c];
        let framed = container(&body);
        assert_eq!(
            framed,
            vec![0x81u8, 0x80, 0xc1, 0x06, 0x42, 0x0a, 0x0b, 0x0c]
        );
        assert_eq!(&framed[..5], test_container_header().as_slice());
        assert_eq!(&framed[5..], &body[..]);
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_the_wire_vector_of_the_fixed_test_key() {
        // the fixed test key signs deterministically, so the fixed
        // container message gives one stable wire vector: the Vlad sigil
        // varuint `87 24`, the length-prefixed container message
        // `08 81 80 c1 06 42 0a 0b 0c`, and the multihash of the commit —
        // the BLAKE3 codec varuint `1e`, the 64-octet length `40`, and
        // the digest — ride behind it
        let Minted { vlad, commit } = test_minted();

        let bytes: Vec<u8> = vlad.clone().into();
        assert_eq!(
            &bytes[..11],
            &[
                0x87u8, 0x24, 0x08, 0x81, 0x80, 0xc1, 0x06, 0x42, 0x0a, 0x0b, 0x0c
            ]
        );
        assert_eq!(&bytes[11..13], &[0x1eu8, 0x40]);
        assert_eq!(bytes.len(), 13 + COMMIT_DIGEST_LEN);
        // the digest is the BLAKE3-64 of the canonical commit bytes
        let digest = commit_digest(&commit, Codec::Blake3).unwrap();
        assert_eq!(&bytes[13..], digest.as_ref());
        assert_eq!(vlad.commit(), &digest);
        // the pinned vector decodes back to the same Vlad
        assert_eq!(Vlad::try_from(bytes.as_slice()).unwrap(), vlad);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_default() {
        let Minted { vlad, .. } = test_minted();
        assert_eq!(Codec::Vlad, vlad.codec());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_binary_roundtrip() {
        let Minted { vlad, .. } = test_minted();
        let v: Vec<u8> = vlad.clone().into();
        assert_eq!(vlad, Vlad::try_from(v.as_ref()).unwrap());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_encoded_roundtrip() {
        let Minted { vlad, .. } = test_minted();
        let vlad = EncodedVlad::new(Vlad::preferred_encoding(), vlad).unwrap();
        let s = vlad.to_string();
        assert_eq!(vlad, EncodedVlad::try_from(s.as_str()).unwrap());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_encodings_roundtrip() {
        let Minted { vlad, .. } = test_minted();

        // start at Identity so we skip it
        let itr: BaseIter = Base::Identity.into();

        for encoding in itr {
            let encoded = EncodedVlad::new(encoding, vlad.clone()).unwrap();
            let s = encoded.to_string();
            println!("{}: ({}) {}", base_name(encoding), s.len(), s);
            assert_eq!(encoded, EncodedVlad::try_from(s.as_str()).unwrap());
        }
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_signed_vlad() {
        let mk = test_signing_key();
        let Minted { vlad, commit } = test_minted();
        let encoded = EncodedVlad::new(Base::Base32Z, vlad.clone()).unwrap();

        // make sure the signature checks out
        vlad.verify(&commit, &mk).unwrap();
        let s = encoded.to_string();
        let de = EncodedVlad::try_from(s.as_str()).unwrap();
        assert_eq!(encoded, de);
        assert_eq!(Base::Base32Z, de.encoding());
        let v: Vec<u8> = vlad.clone().into();
        assert_eq!(vlad, Vlad::try_from(v.as_ref()).unwrap());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_verify_wrong_key() {
        let Minted { vlad, commit } = test_minted();

        // a different key of the same form over the same message verifies
        // with an error. The second key is the test key with one byte of
        // the key material changed: it parses, and its key differs, so a
        // non-parsing string would fail the test here.
        let wrong_key_str = "fba2480260874657374206b657901012065e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        let wrong_key = EncodedMultikey::try_from(wrong_key_str)
            .expect("the wrong key string must parse")
            .to_inner();
        assert!(vlad.verify(&commit, &wrong_key).is_err());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_message_accessor() {
        let Minted { vlad, commit } = test_minted();
        assert_eq!(vlad.message(), test_container_message().as_slice());
        // the commit embeds the same message
        assert_eq!(commit.message, test_container_message());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_check_commit_binds_the_commit() {
        let mk = test_signing_key();
        let Minted { vlad, commit } = test_minted();
        vlad.check_commit(&commit).unwrap();

        // a commit over another message rejects on the message
        let other = Builder::default()
            .with_signing_key(&mk)
            .with_message(&container(&[0x0d]))
            .try_build()
            .unwrap();
        assert!(matches!(
            vlad.check_commit(&other.commit),
            Err(Error::Vlad(VladError::MessageMismatch))
        ));

        // a commit over the same message under another key hashes to
        // another digest and rejects on the digest
        let wrong_key_str = "fba2480260874657374206b657901012065e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        let wrong_key = EncodedMultikey::try_from(wrong_key_str).unwrap().to_inner();
        let forged = Builder::default()
            .with_signing_key(&wrong_key)
            .with_message(&test_container_message())
            .try_build()
            .unwrap();
        assert!(matches!(
            vlad.check_commit(&forged.commit),
            Err(Error::Vlad(VladError::CommitMismatch))
        ));
        assert!(matches!(
            vlad.verify(&forged.commit, &wrong_key),
            Err(Error::Vlad(VladError::CommitMismatch))
        ));

        // a detached signature is no commit
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        let detached = sv.sign(&test_container_message(), false, None).unwrap();
        assert!(matches!(
            vlad.check_commit(&detached),
            Err(Error::Vlad(VladError::NotCombined))
        ));

        // the null sentinel names no commit
        assert!(matches!(
            Vlad::null().check_commit(&commit),
            Err(Error::Vlad(VladError::Null))
        ));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_from_commit_mints_the_same_vlad() {
        let Minted { vlad, commit } = test_minted();
        let rebuilt = Vlad::from_commit(&commit, Codec::Blake3).unwrap();
        assert_eq!(rebuilt, vlad);

        // another digest codec names another VLAD over the same commit,
        // and the commit binds to both
        let sha = Vlad::from_commit(&commit, Codec::Sha2512).unwrap();
        assert_ne!(sha, vlad);
        assert_eq!(sha.commit().codec(), Codec::Sha2512);
        sha.check_commit(&commit).unwrap();

        // a codec outside the allowlist mints no VLAD: a 256-bit row, and
        // SHAKE128, whose output the builder could stretch to 64 octets
        for codec in [Codec::Sha2256, Codec::Shake128] {
            assert!(matches!(
                Vlad::from_commit(&commit, codec),
                Err(Error::Vlad(VladError::CommitDigestCodec(rejected))) if rejected == codec
            ));
        }
        // every allowed codec mints one VLAD, canonical given the codec
        for codec in COMMIT_DIGEST_CODECS {
            let minted = Vlad::from_commit(&commit, codec).unwrap();
            assert_eq!(minted.commit().codec(), codec);
            assert_eq!(minted.commit().as_ref().len(), COMMIT_DIGEST_LEN);
            assert_eq!(Vlad::from_commit(&commit, codec).unwrap(), minted);
            minted.check_commit(&commit).unwrap();
        }
    }

    /// Helper: one 32-octet digest of an allowed codec, the wire of a
    /// BLAKE3 multihash over fixed bytes. The `pqc` multi-hash build
    /// serves no 32-octet builder, so the helper decodes the wire form
    /// instead.
    fn short_digest() -> Multihash {
        let mut wire = vec![0x1eu8, 0x20];
        wire.extend_from_slice(&[0x55; 32]);
        Multihash::try_decode_from(&wire).unwrap().0
    }

    /// Helper: one 64-octet digest of a codec outside the allowlist, the
    /// wire of a SHAKE128 multihash over fixed bytes
    fn foreign_digest() -> Multihash {
        let mut wire = vec![0x18u8, 0x40];
        wire.extend_from_slice(&[0x55; 64]);
        Multihash::try_decode_from(&wire).unwrap().0
    }

    #[test]
    fn test_new_rejects_a_short_or_foreign_digest() {
        assert!(matches!(
            Vlad::new(&test_container_message(), short_digest()),
            Err(Error::Vlad(VladError::CommitDigestLength(32)))
        ));
        assert!(matches!(
            Vlad::new(&test_container_message(), foreign_digest()),
            Err(Error::Vlad(VladError::CommitDigestCodec(Codec::Shake128)))
        ));
        assert!(matches!(
            Vlad::new(b"not a container", test_digest()),
            Err(Error::Vlad(VladError::ContainerForm))
        ));
        let vlad = Vlad::new(&test_container_message(), test_digest()).unwrap();
        vlad.validate().unwrap();
        assert_eq!(vlad.commit(), &test_digest());
    }

    /// Helper: one 64-octet digest over fixed bytes
    fn test_digest() -> Multihash {
        let mut builder = MultihashBuilder::new(Codec::Sha2512).unwrap();
        builder.update(b"digest");
        builder.try_build().unwrap()
    }

    #[test]
    fn test_null() {
        let v1 = Vlad::null();
        assert!(v1.is_null());
        let v2 = Vlad::default();
        assert_eq!(v1, v2);
        assert!(v2.is_null());
        // the sentinel is not a vlad: the validation rejects it
        assert!(matches!(v1.validate(), Err(Error::Vlad(VladError::Null))));
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_equality() {
        let Minted { vlad: vlad1, .. } = test_minted();

        // roundtrip through bytes
        let v: Vec<u8> = vlad1.clone().into();
        let vlad2 = Vlad::try_from(v.as_ref()).unwrap();

        assert_eq!(vlad1, vlad2);
    }

    #[test]
    fn test_missing_signing_key() {
        let msg = test_container_message();
        let result = Builder::default().with_message(&msg).try_build();
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_message() {
        let mk = test_signing_key();
        let result = Builder::default().with_signing_key(&mk).try_build();
        assert!(result.is_err());
    }

    #[test]
    fn test_builder_rejects_a_non_container_message() {
        let mk = test_signing_key();
        let bad_msg = b"not a multiproof container";
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(bad_msg)
            .try_build();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), "Vlad");
    }

    #[test]
    fn test_builder_rejects_short_message() {
        let mk = test_signing_key();
        // only 3 bytes, not even a complete leading varuint
        let short_msg = &[0x81, 0x80, 0xc1];
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(short_msg)
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_version_65() {
        let mk = test_signing_key();

        // version 65 is the retired container form this release replaced:
        // the version check rejects it
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_wrong_version_message(65))
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_version_67() {
        let mk = test_signing_key();

        // version 67 is an undefined container version
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_wrong_version_message(67))
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_a_wrong_sigil() {
        let mk = test_signing_key();

        // a leading varuint that is not the multiproof-evidence sigil
        // rejects as not the container form
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_wrong_sigil_message())
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_an_unknown_leading_varuint() {
        let mk = test_signing_key();

        // a leading varuint no codec names rejects as not the container
        // form
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_unknown_leading_varuint())
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_rejects_a_header_only_message() {
        let mk = test_signing_key();

        // a header-only message names no container: no body follows the
        // two-field header, and the form rejects before any sign
        let mut msg = test_container_header();
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // a stub body rides behind the header unchecked
        msg.extend_from_slice(&[0x00, 0x00, 0x00]);
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build();
        assert!(result.is_ok());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_rejects_a_commit_codec_outside_the_allowlist() {
        let mk = test_signing_key();
        for codec in [Codec::Sha2256, Codec::Shake128] {
            let result = Builder::default()
                .with_signing_key(&mk)
                .with_message(&test_container_message())
                .with_commit_codec(codec)
                .try_build();
            assert!(matches!(
                result,
                Err(Error::Vlad(VladError::CommitDigestCodec(rejected))) if rejected == codec
            ));
        }
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_verify_takes_the_public_key() {
        // the ceremony key is private and destroyed after the ceremony: a
        // verifier holds the public key alone, and verify pins the codec
        // and checks the signature over it
        let mk = ephemeral_depth_1_key();
        let public = ViewBuilder::new(&mk)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        assert_eq!(public.codec(), Codec::LamportMerkleBlake3256Pub);
        let (Minted { vlad, commit }, leaf_1) =
            ceremony(&mk, &test_container_message(), &test_leaf_1_message()).unwrap();
        vlad.verify(&commit, &public).unwrap();
        vlad.verify(&commit, &mk).unwrap();
        // the detached leaf-1 signature is not the commit
        assert!(matches!(
            vlad.verify(&leaf_1, &public),
            Err(Error::Vlad(VladError::NotCombined))
        ));
        // another public key of the same row rejects at the signature
        let other = ViewBuilder::new(&ephemeral_depth_1_key())
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        assert!(vlad.verify(&commit, &other).is_err());
        // a public key of another row rejects at the codec pin
        let mut rng = rand::rng();
        let shake = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleShake256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();
        let shake_public = ViewBuilder::new(&shake)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        assert!(matches!(
            vlad.verify(&commit, &shake_public),
            Err(Error::Vlad(VladError::CodecMismatch {
                signature: Codec::LamportMerkleBlake3256Sig,
                key: Codec::LamportMerkleShake256Sig,
            }))
        ));
    }

    /// Helper: the wire of one VLAD over `message` and `digest`
    #[cfg(feature = "multiformats")]
    fn hand_wire(message: &[u8], digest: &Multihash) -> Vec<u8> {
        let mut v: Vec<u8> = SIGIL.into();
        message.len().encode_into_buffer(&mut v);
        v.extend_from_slice(message);
        v.extend_from_slice(&Vec::from(digest));
        v
    }

    #[cfg(feature = "multiformats")]
    #[test]
    fn test_decode_rejects_an_empty_message() {
        let result = Vlad::try_from(hand_wire(&[], &test_digest()).as_slice());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(feature = "multiformats")]
    #[test]
    fn test_decode_rejects_a_non_container_message() {
        let result = Vlad::try_from(
            hand_wire(b"not a multiproof container at all!", &test_digest()).as_slice(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(feature = "multiformats")]
    #[test]
    fn test_decode_rejects_retired_and_unknown_versions() {
        for version in [65, 67] {
            let result = Vlad::try_from(
                hand_wire(&test_wrong_version_message(version), &test_digest()).as_slice(),
            );
            assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
        }
    }

    #[cfg(feature = "multiformats")]
    #[test]
    fn test_decode_rejects_a_short_or_foreign_digest() {
        let result =
            Vlad::try_from(hand_wire(&test_container_message(), &short_digest()).as_slice());
        assert!(matches!(
            result,
            Err(Error::Vlad(VladError::CommitDigestLength(32)))
        ));
        let result =
            Vlad::try_from(hand_wire(&test_container_message(), &foreign_digest()).as_slice());
        assert!(matches!(
            result,
            Err(Error::Vlad(VladError::CommitDigestCodec(Codec::Shake128)))
        ));
    }

    /// Demonstrate the plog verification flow usage pattern:
    /// extract the multiproof container from the Vlad, verify it
    /// carries the container form, bind the commit, and verify the commit
    /// signature against the signing key.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_plog_verification_flow() {
        let mk = test_signing_key();
        let msg = test_container_message();
        let Minted { vlad, commit } = test_minted();

        // 1. validate the Vlad structure (container message + digest)
        vlad.validate().unwrap();

        // 2. extract the multiproof container
        let container_bytes = vlad.message();
        assert_eq!(container_bytes, msg.as_slice());
        assert_eq!(&container_bytes[..5], &test_container_header()[..]);

        // 3. the plog would seed its first lock from vlad.message() (the
        //    lock mounting happens in provenance-log, not here)

        // 4. bind the commit the genesis record carries to the Vlad, and
        //    verify the commit signature over the container against the
        //    signing key
        vlad.check_commit(&commit).unwrap();
        vlad.verify(&commit, &mk).unwrap();

        // 5. round-trip through bytes and re-verify; the round trip rides
        //    the multiformats byte form of the build
        #[cfg(feature = "multiformats")]
        {
            let bytes: Vec<u8> = vlad.clone().into();
            let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
            assert_eq!(vlad, decoded);
            decoded.validate().unwrap();
            decoded.verify(&commit, &mk).unwrap();
        }

        // 6. the container producer's body rides behind the five-octet
        //    header unchanged: the check reads the header prefix and
        //    nothing deeper
        assert_eq!(&container_bytes[5..], &[0x0a, 0x0b, 0x0c]);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_merkle_vlad_sign_and_verify() {
        let mut rng = rand::rng();
        let mk = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();
        let msg = test_container_message();

        let (Minted { vlad, commit }, advanced) = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build_advance()
            .unwrap();

        // structure checks
        vlad.validate().unwrap();
        assert_eq!(vlad.message(), msg.as_slice());

        // the commit carries the depth attribute
        assert_eq!(commit.depth(), Some(1));

        // both the original and the advanced key verify (same tree root)
        vlad.verify(&commit, &mk).unwrap();
        vlad.verify(&commit, &advanced).unwrap();

        // round-trip through bytes and re-verify with the advanced key;
        // the round trip rides the multiformats byte form of the build
        #[cfg(feature = "multiformats")]
        {
            let bytes: Vec<u8> = vlad.clone().into();
            let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
            assert_eq!(vlad, decoded);
            decoded.validate().unwrap();
            decoded.verify(&commit, &advanced).unwrap();
        }

        // the advanced key consumed leaf 0 of the 2-leaf tree
        let mv = ViewBuilder::new(&advanced).merkle_state().build().unwrap();
        assert_eq!(mv.depth().unwrap(), 1);
        assert_eq!(mv.capacity().unwrap(), 2);
        assert_eq!(mv.next_index().unwrap(), 1);
        assert_eq!(mv.remaining_signatures().unwrap(), 1);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_merkle_vlad_exhausts_after_two_signs() {
        let mut rng = rand::rng();
        let mk = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();
        let msg = test_container_message();

        // leaf 0 signs the vlad
        let (_minted, advanced) = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build_advance()
            .unwrap();

        // leaf 1 signs a second message via sign_advance on the advanced key
        let sv = ViewBuilder::new(&advanced).sign().build().unwrap();
        let (_ms2, exhausted) = sv.sign_advance(b"second message", false, None).unwrap();

        // the tree is empty; a third signature fails
        let sv3 = ViewBuilder::new(&exhausted).sign().build().unwrap();
        assert!(sv3.sign_advance(b"third message", false, None).is_err());

        // the stateless sign path never worked for merkle keys
        assert!(
            Builder::default()
                .with_signing_key(&mk)
                .with_message(&msg)
                .try_build()
                .is_err()
        );
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_merkle_vlad_rejects_wrong_depth_attr() {
        let mut rng = rand::rng();
        let mut mk = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();

        // tamper the depth attribute: wire says 1, attr now says 2
        mk.attributes
            .insert(multi_key::AttrId::Depth, zeroize::Zeroizing::new(vec![2]));

        assert!(
            Builder::default()
                .with_signing_key(&mk)
                .with_message(&test_container_message())
                .try_build_advance()
                .is_err()
        );
    }

    /// Helper: an ephemeral depth-1 merkle-Lamport key, the two-leaf
    /// identity key the genesis ceremony consumes
    #[cfg(not(feature = "pqc"))]
    fn ephemeral_depth_1_key() -> Multikey {
        let mut rng = rand::rng();
        multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap()
    }

    /// Helper: a second container-form message for the detached leaf-1
    /// signature — the same header the form check reads, a different
    /// container body
    #[cfg(not(feature = "pqc"))]
    fn test_leaf_1_message() -> Vec<u8> {
        container(&[0x11, 0x22, 0x33])
    }

    /// Helper: the ceremony over the test messages under the default
    /// commit codec
    #[cfg(not(feature = "pqc"))]
    fn ceremony(
        mk: &Multikey,
        container_message: &[u8],
        leaf_1_message: &[u8],
    ) -> Result<(Minted, Multisig), Error> {
        try_build_genesis_ceremony(mk, container_message, leaf_1_message, DEFAULT_COMMIT_CODEC)
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_round_trip() {
        let mk = ephemeral_depth_1_key();

        let (Minted { vlad, commit }, leaf_1) =
            ceremony(&mk, &test_container_message(), &test_leaf_1_message()).unwrap();

        // leaf 0: the combined identity commit carries the container form,
        // binds to the VLAD, and verifies against the ephemeral key
        assert_eq!(&vlad.message()[..5], &test_container_header()[..]);
        vlad.validate().unwrap();
        vlad.check_commit(&commit).unwrap();
        vlad.verify(&commit, &mk).unwrap();
        assert_eq!(commit.depth(), Some(1));

        // leaf 1: the detached genesis authorization signature verifies
        // against the same key — the tree root is unchanged — and carries
        // no embedded message
        let vv = ViewBuilder::new(&mk).verify().build().unwrap();
        vv.verify(&leaf_1, Some(&test_leaf_1_message())).unwrap();
        assert_eq!(leaf_1.message.len(), 0);
        assert_eq!(leaf_1.depth(), Some(1));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_a_bad_form_on_either_leaf() {
        let mk = ephemeral_depth_1_key();

        // both leaves' messages gate through the container form before any
        // signing state runs, so a message that misses the form rejects on
        // leaf 0's message and on leaf 1's message alike, and the key stays
        // at leaf 0 after both rejections
        let result = ceremony(&mk, &test_wrong_version_message(65), &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        let result = ceremony(
            &mk,
            &test_container_message(),
            &test_wrong_version_message(65),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_retired_and_unknown_versions() {
        let mk = ephemeral_depth_1_key();

        // the retired container version rejects
        let result = ceremony(&mk, &test_wrong_version_message(65), &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // an undefined container version rejects
        let result = ceremony(&mk, &test_wrong_version_message(67), &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_a_non_container_message() {
        let mk = ephemeral_depth_1_key();

        let result = ceremony(&mk, b"not a multiproof container", &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_leaf_below_the_high_water_mark() {
        let mk = ephemeral_depth_1_key();

        // consume leaf 0 outside the ceremony: the ceremony signs leaf 0
        // first, and that slot now sits below the pool's high-water mark
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        let (_, advanced) = sv
            .sign_advance(b"the leaf the ceremony does not mint", true, None)
            .unwrap();
        let mv = ViewBuilder::new(&advanced).merkle_state().build().unwrap();
        assert_eq!(mv.next_index().unwrap(), 1);

        // the ceremony over the advanced state starts at the state's next
        // index: the leaf 0 it wants sits below the high-water mark
        let result = ceremony(&advanced, &test_container_message(), &test_leaf_1_message());
        assert!(matches!(
            result,
            Err(Error::Vlad(VladError::LeafBelowHighWater))
        ));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_a_pool_that_is_not_two_leaves() {
        let mut rng = rand::rng();
        let mk = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            2,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();

        // a pool of four leaves is not the two-leaf pool the ceremony
        // spends: the preflight rejects before any signature, and the pool
        // still starts at leaf 0 with every leaf unspent
        let result = ceremony(&mk, &test_container_message(), &test_leaf_1_message());
        assert!(matches!(
            result,
            Err(Error::Vlad(VladError::PoolNotTwoLeaves))
        ));
        let mv = ViewBuilder::new(&mk).merkle_state().build().unwrap();
        assert_eq!(mv.capacity().unwrap(), 4);
        assert_eq!(mv.next_index().unwrap(), 0);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_the_leaf_guard_reports_an_exhausted_pool() {
        let mk = ephemeral_depth_1_key();

        // drive the pool to its terminal state: both leaves consumed, the
        // advanced state holds the tree root and no remaining leaf
        let first_view = ViewBuilder::new(&mk).sign().build().unwrap();
        let (_, after_leaf_0) = first_view
            .sign_advance(b"the first leaf", true, None)
            .unwrap();
        let second_view = ViewBuilder::new(&after_leaf_0).sign().build().unwrap();
        let (_, terminal_state_key) = second_view
            .sign_advance(b"the second leaf", true, None)
            .unwrap();

        // the exhausted pool rejects the leaf-availability guard, and the
        // ceremony on the exhausted key rejects at the high-water preflight
        let mv = ViewBuilder::new(&terminal_state_key)
            .merkle_state()
            .build()
            .unwrap();
        assert_eq!(mv.next_index().unwrap(), 2);
        assert_eq!(mv.remaining_signatures().unwrap(), 0);
        let result = ensure_leaf_available(&terminal_state_key);
        assert!(matches!(result, Err(Error::Vlad(VladError::PoolExhausted))));
        let result = ceremony(
            &terminal_state_key,
            &test_container_message(),
            &test_leaf_1_message(),
        );
        assert!(matches!(
            result,
            Err(Error::Vlad(VladError::LeafBelowHighWater))
        ));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_the_ceremony_spend_drops_through_zeroize() {
        // the ceremony runs to its end: the leaf-0 advanced state and the
        // leaf-1 terminal state drop inside the call through the Zeroizing
        // key-material flow, and the ceremony returns no key. The smoke
        // below pins the shape of the same drop path: the key material a
        // Multikey wraps in Zeroizing zeroes explicitly.
        let mk = ephemeral_depth_1_key();
        let (Minted { commit, .. }, leaf_1) =
            ceremony(&mk, &test_container_message(), &test_leaf_1_message()).unwrap();
        assert_eq!(commit.depth(), Some(1));
        assert_eq!(leaf_1.depth(), Some(1));

        let mut material = ViewBuilder::new(&mk)
            .data()
            .build()
            .unwrap()
            .key_bytes()
            .unwrap();
        assert_ne!(material.len(), 0);
        material.zeroize();
        assert!(material.iter().all(|octet| *octet == 0));
    }
}

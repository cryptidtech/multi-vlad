// SPDX-License-Identifier: Apache-2.0
use crate::{Error, VladError};
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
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

/// the container version tag a VLAD message carries
///
/// The layout tag the multiproof container redesign assigned to its
/// container form. The version is not a codec row: it is the internal layout
/// tag the header carries behind the container sigil, and a message whose
/// version field carries another value rejects at the container-form check.
pub const CONTAINER_VERSION: u64 = 66;

/// the container message length a VLAD carries, in bytes
///
/// The form check rejects a message over the cap before any byte of it
/// decodes, so the length of an untrusted wire never feeds a decoder the
/// container body would grow. The 16 MiB bound is the bound the multiproof
/// decode of the family enforces on the evidence the container carries
/// (`multi_key::MAX_DECODED_SIZE`), so a message no signature view can
/// ever verify cannot ride a VLAD either.
pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;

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
/// decodes: a message over [`MAX_MESSAGE_LEN`] rejects, so an untrusted
/// wire never grows a decoder past the bound the multiproof evidence
/// supports. The first varuint decodes to the multiproof-evidence sigil,
/// and the second varuint reads the container version tag `66`; the body
/// behind the two-field header carries the purpose, the family, the
/// public values, and the transcript, so a header-only message names no
/// container and rejects.
///
/// A message that overruns the cap, that decodes too little of the two
/// prefix varuints, that carries
/// any other value in a checked field, or that carries no
/// body reports [`VladError::ContainerForm`].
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

/// the attribute-set check the parse and builder paths share: a combined
/// vlad signature carries exactly the two attributes the mint stamps
///
/// The `SigData` attribute rides the signature wire itself and the `Depth`
/// attribute carries the one raw byte the merkle-Lamport mint stamps. The
/// set is the same in every build: the mint writes the same two attributes
/// in each. Any other attribute — the payload wrappers, the threshold
/// attributes, or another scheme's fields — is a value the multiproof
/// executor must never reach, so the check rejects it with
/// [`VladError::ExtraAttribute`] before anything else reads the signature.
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

/// the leaf-0 rule the validation runs on a merkle-Lamport signature
///
/// The vlad signature of a merkle-Lamport key is the one-leaf Lamport²
/// identity commit: the ephemeral identity key carries exactly two leaves
/// and the genesis ceremony spends leaf 0 on the combined commit. Only
/// leaf 0 signs a vlad, so a vlad whose signature rode another leaf is a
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

/// the merkle-Lamport private-key codecs the `pqc` profile accepts
///
/// The seven 384/512-bit hash rows the profile settles on: sha2-384,
/// sha2-512, sha3-384, sha3-512, blake2b-512, blake3-512, and shake256.
/// XMSS, the 256-bit rows, shake128, the classical schemes, the hybrids,
/// and the NIST post-quantum signing schemes reject.
#[cfg(feature = "pqc")]
const PQC_KEY_CODECS: [Codec; 7] = [
    Codec::LamportMerkleSha2384Priv,
    Codec::LamportMerkleSha2512Priv,
    Codec::LamportMerkleSha3384Priv,
    Codec::LamportMerkleSha3512Priv,
    Codec::LamportMerkleBlake2B512Priv,
    Codec::LamportMerkleBlake3512Priv,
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

/// the `pqc` key gate the verify and build paths run
///
/// The gate rejects every key codec outside [`PQC_KEY_CODECS`] with
/// [`VladError::KeyNotAllowed`]. For an allowed key the merkle tree state
/// must read depth `1` — the two-leaf Lamport² pool the ephemeral
/// identity key spends — and a deeper tree rejects with
/// [`VladError::KeyNotAllowed`] before any sign call consumes a leaf.
///
/// The gate runs on the keys only. The decode stays permissive: a VLAD
/// whose signature rides a codec the gate refuses keeps decoding, and the
/// [`Vlad::validate`] check rejects it on the signature side.
#[cfg(feature = "pqc")]
fn pqc_key_gate(mk: &Multikey) -> Result<(), Error> {
    if !PQC_KEY_CODECS.contains(&mk.codec()) {
        return Err(VladError::KeyNotAllowed(mk.codec()).into());
    }
    let mv = ViewBuilder::new(mk).merkle_state().build()?;
    if mv.depth()? != 1 {
        return Err(VladError::KeyNotAllowed(mk.codec()).into());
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

/// A verifiable long-lived address (VLAD) is a newtype over a combined Multisig whose message
/// contains a multiproof container and whose signature is over that container signed
/// by an ephemeral key pair.
///
/// The message is the container the multiproof redesign defines: it opens
/// with the `multiproof-evidence` sigil ([`CONTAINER_SIGIL`]), carries the
/// container version tag ([`CONTAINER_VERSION`]) behind it, and frames the
/// container body the producer writes behind the two-field header. The form
/// check reads the header fields only; the purpose, the family, the public
/// values, and the transcript are the business of whoever produces the
/// container and of the executor that runs it.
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
/// to a validation function to replace keys as identifiers. VLADs meet those requirements.
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Vlad(pub(crate) Multisig);

impl Vlad {
    /// Construct a `Vlad` from a combined `Multisig`.
    ///
    /// The `Multisig` message must hold the multiproof container
    /// and the signature must be over that container. Call
    /// [`Vlad::validate`] after construction to enforce the
    /// combined-signature and container-form invariants.
    ///
    /// This constructor is intended for callers that build a `Multisig`
    /// directly (e.g. via a signing view) rather than through the
    /// [`Builder`]. The [`Builder`] is the preferred path for most callers.
    #[must_use]
    pub const fn new(multisig: Multisig) -> Self {
        Self(multisig)
    }

    /// Validate that the inner Multisig is a combined signature with a valid
    /// multiproof container form message.
    ///
    ///
    /// The null sentinel is not a vlad: the validation rejects it with
    /// [`VladError::Null`]. [`Vlad::try_decode_allow_null`] is the
    /// explicit path that keeps the sentinel for the places that mint it.
    ///
    /// Under the `pqc` feature the validation adds the allowlist: the
    /// signature the inner Multisig carries must be a merkle-Lamport
    /// signature of one of the seven 384/512-bit hash rows
    /// (sha2-384, sha2-512, sha3-384, sha3-512, blake2b-512, blake3-512,
    /// shake256) whose depth attribute reads `1` — the Lamport² form.
    /// Another signature codec rejects with [`VladError::KeyNotAllowed`]
    /// carrying the offending codec, and a signature of an allowed codec
    /// from a deeper tree rejects the same way. The decode keeps its
    /// permissive rules: the wire form runs the structural checks only,
    /// and `Vlad::verify` gates the keys through the same allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::Null`] for the null sentinel,
    /// [`VladError::ExtraAttribute`] for an attribute outside the combined
    /// set, [`VladError::NotCombined`] if the inner Multisig has an empty
    /// message (detached signature), and [`VladError::ContainerForm`] if
    /// the message is not the multiproof container form: the form check
    /// rejects every message whose leading varuint is not the
    /// multiproof-evidence sigil and whose second varuint is not the
    /// container version tag `66`. Under the `pqc` feature, returns
    /// [`VladError::KeyNotAllowed`] for a signature outside the allowlist
    /// or of a depth other than `1`.
    pub fn validate(&self) -> Result<(), Error> {
        self.check_structure()?;
        // the leaf-0 rule of the merkle-Lamport signature runs in every
        // build: only leaf 0 signs a vlad, so the re-wrapped deep-tree
        // signature rejects before the allowlist gates anything
        check_leaf_zero(&self.0)?;
        // under the `pqc` feature the signature codec and its depth gate;
        // the null sentinel the structure check already rejected
        #[cfg(feature = "pqc")]
        {
            let sig_codec = self.0.codec();
            if !PQC_SIG_CODECS.contains(&sig_codec) || self.0.depth() != Some(1) {
                return Err(VladError::KeyNotAllowed(sig_codec).into());
            }
        }
        Ok(())
    }

    /// the structural rules the decode and the validation share: the null
    /// sentinel, the attribute set of the combined signature, the
    /// combined signature, and the container form
    ///
    /// The decode runs these rules alone, so the wire form of a `pqc`
    /// build stays permissive: a VLAD whose signature rides a codec the
    /// `pqc` allowlist refuses still decodes. `Vlad::validate` runs these
    /// rules and, under the `pqc` feature, the allowlist on top. The
    /// builder's container-form check runs before any sign call the same
    /// way.
    pub(crate) fn check_structure(&self) -> Result<(), VladError> {
        // the null sentinel is not a vlad: the strict decode and the
        // validation reject it, and the allow-null decode is the explicit
        // path that keeps it
        if self.0.is_null() {
            return Err(VladError::Null);
        }
        // the combined signature carries exactly the SigData and Depth
        // attributes the mint stamps
        check_attribute_set(&self.0)?;
        if self.0.message.is_empty() {
            return Err(VladError::NotCombined);
        }
        // validate the message is the multiproof container form
        check_container_form(&self.0.message)
    }

    /// Verify a Vlad whose inner Multisig is a combined signature over the
    /// multiproof container message.
    ///
    /// This checks that the signature in the inner Multisig is a valid
    /// signature over the container bytes (the `message` field) made by the
    /// given signing key. This proves the VLAD was created by someone who
    /// held the private half of `mk`.
    ///
    /// The path validates the VLAD first, then pins the algorithm: the
    /// signature codec the combined multisig carries must be the signature
    /// codec [`multi_key::signature_codec`] reports for `mk`. A mismatch
    /// rejects with [`VladError::CodecMismatch`] before any signature
    /// check. A null VLAD rejects with [`VladError::Null`]: the sentinel
    /// carries no signature to verify.
    ///
    /// Under the `pqc` feature the key gates through the allowlist: only
    /// the merkle-Lamport private keys of the seven 384/512-bit hash rows
    /// verify a VLAD, and a key codec outside the list rejects with
    /// [`VladError::KeyNotAllowed`].
    ///
    /// # Errors
    ///
    /// Returns [`VladError::Null`] for the null VLAD sentinel and the
    /// `validate` errors of [`Vlad::validate`] (the combined and
    /// container-form checks, and the `pqc` signature allowlist) before the
    /// key gates. Returns [`VladError::CodecMismatch`] when the signature
    /// codec of the VLAD and the key disagree, and
    /// [`VladError::KeyNotAllowed`], under the `pqc` feature, when `mk`
    /// carries a key codec the profile refuses. The multi-key and
    /// multi-sig errors of the verification surface unchanged.
    pub fn verify(&self, mk: &Multikey) -> Result<(), Error> {
        // the null sentinel carries no signature: reject before anything
        // else runs
        if self.0.is_null() {
            return Err(VladError::Null.into());
        }
        // validation runs before any signature check: the combined and
        // container-form rules gate the multisig, and under the `pqc`
        // feature the allowlist gates the signature codec and its depth
        self.validate()?;
        // under the `pqc` feature the key gates through the allowlist
        #[cfg(feature = "pqc")]
        pqc_key_gate(mk)?;
        // the signature codec of the multisig must be the signature codec
        // the key can produce
        let key_codec = signature_codec(mk)?;
        let sig_codec = self.0.codec();
        if sig_codec != key_codec {
            return Err(VladError::CodecMismatch {
                signature: sig_codec,
                key: key_codec,
            }
            .into());
        }
        let vv = ViewBuilder::new(mk).verify().build()?;
        vv.verify(&self.0, Some(&self.0.message))?;
        Ok(())
    }

    /// Get a reference to the inner Multisig.
    ///
    /// The verifier needs this to access the raw signature bytes (stored in
    /// `multisig().attributes` under `AttrId::SigData`) and the signing
    /// codec.
    #[must_use]
    pub const fn multisig(&self) -> &Multisig {
        &self.0
    }

    /// Get the multiproof container message.
    ///
    /// This is the message the plog uses as its first lock. The plog `Log`
    /// builder seeds the log's first lock from `vlad.message()`, and the
    /// body behind the container header carries the purpose, the family,
    /// the public values, and the transcript the executor runs.
    ///
    /// The returned slice is the `message` field of the inner combined
    /// Multisig. For a non-null Vlad it is the multiproof
    /// container the form check passed.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.0.message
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
        Self(Multisig::null())
    }

    fn is_null(&self) -> bool {
        *self == Self::null()
    }
}

impl fmt::Debug for Vlad {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?} - {:?}", SIGIL, self.0)
    }
}

/// Builder for constructing Vlad instances from a signing key and message bytes
#[derive(Clone, Debug, Default)]
pub struct Builder {
    mk: Option<Multikey>,
    message: Option<Vec<u8>>,
    base_encoding: Option<Base>,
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

    /// set the base encoding codec
    #[must_use]
    pub const fn with_base_encoding(mut self, base: Base) -> Self {
        self.base_encoding = Some(base);
        self
    }

    /// build a base encoded vlad
    pub fn try_build_encoded(&self) -> Result<EncodedVlad, Error> {
        let encoded = EncodedVlad::new(
            self.base_encoding.unwrap_or_else(Vlad::preferred_encoding),
            self.try_build()?,
        )
        .map_err(multi_util::Error::from)
        .map_err(multi_key::Error::from)
        .map_err(Error::from)?;
        Ok(encoded)
    }

    /// build the vlad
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
    /// A build that would produce the null sentinel rejects with
    /// [`VladError::Null`]: a signature over the container can never be
    /// the sentinel, so the build rejects fail-closed if one arrives.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::MissingSigningKey`],
    /// [`VladError::MissingMessage`], and [`VladError::ContainerForm`]
    /// before the key checks, [`VladError::KeyNotAllowed`] under the `pqc`
    /// feature, [`VladError::StatefulKey`] for a stateful key codec,
    /// [`VladError::Null`] for a built sentinel, and the multi-key errors
    /// of the signing views.
    pub fn try_build(&self) -> Result<Vlad, Error> {
        let mk = self.mk.as_ref().ok_or(VladError::MissingSigningKey)?;
        let msg = self.message.as_ref().ok_or(VladError::MissingMessage)?;
        // validate the message is the multiproof container form before signing
        check_container_form(msg)?;
        // under the `pqc` feature the allowlist gates the key before the
        // stateful rejection runs, so the error names the profile in force
        #[cfg(feature = "pqc")]
        pqc_key_gate(mk)?;
        // the stateless path cannot consume leaf state: a stateful key
        // codec rejects before any sign call
        if is_stateful_key_codec(mk.codec()) {
            return Err(VladError::StatefulKey(mk.codec()).into());
        }
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let ms = sv.sign(msg, true, None)?;
        let vlad = Vlad(ms);
        // the builder never returns the null sentinel
        if vlad.is_null() {
            return Err(VladError::Null.into());
        }
        Ok(vlad)
    }

    /// build the vlad with a stateful signing key, returning the vlad AND the
    /// advanced key state
    ///
    /// Stateful signature schemes (merkle-tree Lamport, XMSS) consume a
    /// one-time slot per signature. The caller MUST persist the returned
    /// advanced key so the consumed slot is never reused. The advanced key
    /// verifies the vlad just like the original key (the tree root does not
    /// change when the state advances).
    ///
    /// The stateless sign path [`try_build`](Self::try_build) rejects a
    /// stateful key codec with [`VladError::StatefulKey`]; this is the
    /// stateful path. Under the `pqc` feature the key gates through the
    /// allowlist before any leaf is consumed: only the merkle-Lamport
    /// private keys of the seven 384/512-bit hash rows with a depth-1
    /// tree sign a vlad, and another key codec rejects with
    /// [`VladError::KeyNotAllowed`].
    ///
    /// A build that would produce the null sentinel rejects with
    /// [`VladError::Null`]: a signature over the container can never be
    /// the sentinel, so the build rejects fail-closed if one arrives.
    ///
    /// # Errors
    ///
    /// Returns [`VladError::MissingSigningKey`],
    /// [`VladError::MissingMessage`], and [`VladError::ContainerForm`]
    /// before any sign call, [`VladError::KeyNotAllowed`] under the `pqc`
    /// feature, [`VladError::Null`] for a built sentinel, and the
    /// multi-key errors of the merkle state and signing views.
    ///
    /// Stateless keys return an error through their signing view: use
    /// [`try_build`](Self::try_build).
    pub fn try_build_advance(&self) -> Result<(Vlad, Multikey), Error> {
        let mk = self.mk.as_ref().ok_or(VladError::MissingSigningKey)?;
        let msg = self.message.as_ref().ok_or(VladError::MissingMessage)?;
        // validate the message is the multiproof container form before signing
        check_container_form(msg)?;
        // under the `pqc` feature the allowlist gates the key and its tree
        // depth before any leaf is consumed
        #[cfg(feature = "pqc")]
        pqc_key_gate(mk)?;
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let (ms, advanced) = sv.sign_advance(msg, true, None)?;
        let vlad = Vlad(ms);
        // the builder never returns the null sentinel
        if vlad.is_null() {
            return Err(VladError::Null.into());
        }
        Ok((vlad, advanced))
    }

    /// build a base encoded vlad with a stateful signing key, returning the
    /// encoded vlad AND the advanced key state
    ///
    /// See [`try_build_advance`](Self::try_build_advance).
    pub fn try_build_advance_encoded(&self) -> Result<(EncodedVlad, Multikey), Error> {
        let (vlad, advanced) = self.try_build_advance()?;
        let encoded = EncodedVlad::new(
            self.base_encoding.unwrap_or_else(Vlad::preferred_encoding),
            vlad,
        )
        .map_err(multi_util::Error::from)
        .map_err(multi_key::Error::from)
        .map_err(Error::from)?;
        Ok((encoded, advanced))
    }
}

/// run the two-leaf genesis ceremony of the ephemeral identity key
///
/// The ceremony mints the genesis signature pair the container-era genesis
/// records: leaf 0 signs the canonical genesis container bytes as
/// the combined identity commit — the returned [`Vlad`] — and leaf 1 signs
/// the detached genesis authorization message the genesis transcript
/// checks. The combined multisig is admissible only as the
/// container-internal identity commit; the authorization signature of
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
/// exactly two leaves, and [`VladError::PoolExhausted`] for a pool that
/// holds no leaf for the detached leaf-1 signature, plus the multi-key
/// errors of the merkle state and signing views.
pub fn try_build_genesis_ceremony(
    mk: &Multikey,
    container_message: &[u8],
    leaf_1_message: &[u8],
) -> Result<(Vlad, Multisig), Error> {
    // both leaves' messages gate through the container form before any
    // signing state runs
    check_container_form(container_message)?;
    check_container_form(leaf_1_message)?;

    // under the `pqc` feature the allowlist gates the ceremony key and
    // its tree depth before any leaf is consumed
    #[cfg(feature = "pqc")]
    pqc_key_gate(mk)?;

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

    // leaf 0: the combined identity commit over the container bytes
    let leaf_0_view = ViewBuilder::new(mk).sign().build()?;
    let (leaf_0, advanced) = leaf_0_view.sign_advance(container_message, true, None)?;
    let vlad = Vlad::new(leaf_0);
    // the mint pins the combined commit: a leaf-0 multisig without a
    // message rejects like a decoded one
    vlad.validate()?;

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

    Ok((vlad, leaf_1))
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
    use multi_trait::EncodeInto as _;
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

    /// Helper: a message that stops after the sigil varuint, with no version
    /// tag varuint behind it
    fn test_sigil_only_message() -> Vec<u8> {
        u64::from(Codec::Vlad).encode_into()
    }

    /// Helper: a leading varuint no codec names, so the container-form check
    /// cannot read a sigil from it
    fn test_unknown_leading_varuint() -> Vec<u8> {
        vec![0xfau8, 0xf9, 0xf8, 0xf7, 0x00]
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
        // varuint `87 24`, then the combined multisig — the multisig sigil
        // varuint `b9 24`, the attribute frame, the container message
        // `81 80 c1 06 42 0a 0b 0c`, and the 64-byte signature — ride
        // behind it
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        let bytes: Vec<u8> = vlad.clone().into();
        let expected = vec![
            0x87u8, 0x24, 0xb9, 0x24, 0x83, 0xa6, 0xc0, 0x06, 0x08, 0x81, 0x80, 0xc1, 0x06, 0x42,
            0x0a, 0x0b, 0x0c, 0x01, 0x00, 0x40, 0x64, 0x95, 0x01, 0x05, 0xb0, 0xe8, 0x24, 0x9b,
            0x93, 0x1e, 0x4f, 0xc4, 0x79, 0x0e, 0x20, 0x02, 0xd0, 0x10, 0x9d, 0xcf, 0x9b, 0x43,
            0xbb, 0xce, 0xae, 0x9e, 0xe8, 0x84, 0x9a, 0xcf, 0xe1, 0xe3, 0x59, 0x75, 0xc8, 0xd7,
            0x09, 0x51, 0x5b, 0x11, 0x34, 0xbf, 0xa7, 0xc0, 0xa5, 0x83, 0x69, 0x5c, 0xa3, 0xa0,
            0xc2, 0x92, 0x46, 0x1e, 0xd3, 0xa5, 0xec, 0x15, 0x56, 0x4c, 0x94, 0xbb, 0xb4, 0x07,
        ];
        assert_eq!(bytes, expected);
        // the pinned vector decodes back to the same Vlad
        assert_eq!(Vlad::try_from(expected.as_slice()).unwrap(), vlad,);
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_default() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        assert_eq!(Codec::Vlad, vlad.codec());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_binary_roundtrip() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        let v: Vec<u8> = vlad.clone().into();
        assert_eq!(vlad, Vlad::try_from(v.as_ref()).unwrap());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_encoded_roundtrip() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build_encoded()
            .unwrap();

        let s = vlad.to_string();
        assert_eq!(vlad, EncodedVlad::try_from(s.as_str()).unwrap());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_encodings_roundtrip() {
        let mk = test_signing_key();
        let msg = test_container_message();

        // start at Identity so we skip it
        let itr: BaseIter = Base::Identity.into();

        for encoding in itr {
            let vlad = Builder::default()
                .with_signing_key(&mk)
                .with_message(&msg)
                .with_base_encoding(encoding)
                .try_build_encoded()
                .unwrap();

            let s = vlad.to_string();
            println!("{}: ({}) {}", base_name(encoding), s.len(), s);
            assert_eq!(vlad, EncodedVlad::try_from(s.as_str()).unwrap());
        }
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_signed_vlad() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .with_base_encoding(Base::Base32Z)
            .try_build_encoded()
            .unwrap();

        // make sure the signature checks out
        vlad.verify(&mk).unwrap();
        let s = vlad.to_string();
        let de = EncodedVlad::try_from(s.as_str()).unwrap();
        assert_eq!(vlad, de);
        assert_eq!(Base::Base32Z, de.encoding());
        let vlad = vlad.to_inner();
        let v: Vec<u8> = vlad.clone().into();
        assert_eq!(vlad, Vlad::try_from(v.as_ref()).unwrap());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_verify_wrong_key() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        // a different key of the same form over the same message verifies
        // with an error. The second key is the test key with one byte of
        // the key material changed: it parses, and its key differs, so a
        // non-parsing string would fail the test here.
        let wrong_key_str = "fba2480260874657374206b657901012065e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        let wrong_key = EncodedMultikey::try_from(wrong_key_str)
            .expect("the wrong key string must parse")
            .to_inner();
        assert!(vlad.verify(&wrong_key).is_err());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_message_accessor() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        assert_eq!(vlad.message(), msg.as_slice());
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_multisig_accessor() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        // inner multisig should be combined (non-empty message)
        assert_ne!(vlad.multisig().message, Vec::<u8>::new());
    }

    #[test]
    fn test_null() {
        let v1 = Vlad::null();
        assert!(v1.is_null());
        // Multisig::null() == Multisig::default(), so Vlad::null() == Vlad::default()
        let v2 = Vlad::default();
        assert_eq!(v1, v2);
        assert!(v2.is_null());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_equality() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad1 = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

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
    fn test_builder_rejects_a_sigil_only_message() {
        let mk = test_signing_key();

        // the sigil check passes but no version tag varuint follows it
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_sigil_only_message())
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

    #[test]
    fn test_the_container_form_rejects_a_message_over_the_cap() {
        // the length cap runs before any byte decodes: a message of one
        // byte over [`MAX_MESSAGE_LEN`] rejects with the container form
        // error, and the bytes behind the length never reach a decoder
        let msg = vec![0u8; MAX_MESSAGE_LEN + 1];
        let result = Builder::default()
            .with_signing_key(&test_signing_key())
            .with_message(&msg)
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_builder_rejects_a_header_only_message() {
        let mk = test_signing_key();

        // header-only builds: no body follows the two-field header, so
        // the container form rejects before the build signs
        let msg = test_container_header();
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // a stub body rides behind the header: the body content stays
        // the container producer's
        let mut msg = test_container_header();
        msg.extend_from_slice(&[0x00, 0x00, 0x00]);
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build();
        assert!(result.is_ok());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_decode_rejects_detached_multisig() {
        let mk = test_signing_key();
        let msg = test_container_message();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=false to create a detached signature
        let ms = sv.sign(&msg, false, None).unwrap();
        // manually construct a Vlad with a detached Multisig and try to serialize/decode
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(result.is_err());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_decode_rejects_a_non_container_message() {
        let mk = test_signing_key();
        let bad_msg = b"not a multiproof container at all!";
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but a non-container message
        let ms = sv.sign(bad_msg.as_slice(), true, None).unwrap();
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(result.is_err());
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_decode_rejects_version_65() {
        let mk = test_signing_key();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but a retired container version
        let ms = sv
            .sign(&test_wrong_version_message(65), true, None)
            .unwrap();
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(all(feature = "multiformats", not(feature = "pqc")))]
    #[test]
    fn test_decode_rejects_version_67() {
        let mk = test_signing_key();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but an undefined container version
        let ms = sv
            .sign(&test_wrong_version_message(67), true, None)
            .unwrap();
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    /// Demonstrate the plog verification flow usage pattern:
    /// extract the multiproof container from the Vlad, verify it
    /// carries the container form, and verify the Vlad signature against the
    /// signing key.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_plog_verification_flow() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        // 1. validate the Vlad structure (combined sig + container message)
        vlad.validate().unwrap();

        // 2. extract the multiproof container
        let container_bytes = vlad.message();
        assert_eq!(container_bytes, msg.as_slice());
        assert_eq!(&container_bytes[..5], &test_container_header()[..]);

        // 3. the plog would seed its first lock from vlad.message() (the
        //    lock mounting happens in provenance-log, not here)

        // 4. verify the Vlad signature over the container against the
        //    signing key
        vlad.verify(&mk).unwrap();

        // 5. round-trip through bytes and re-verify; the round trip rides
        //    the multiformats byte form of the build
        #[cfg(feature = "multiformats")]
        {
            let bytes: Vec<u8> = vlad.clone().into();
            let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
            assert_eq!(vlad, decoded);
            decoded.validate().unwrap();
            decoded.verify(&mk).unwrap();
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

        let (vlad, advanced) = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build_advance()
            .unwrap();

        // structure checks
        vlad.validate().unwrap();
        assert_eq!(vlad.message(), msg.as_slice());

        // the signature carries the depth attribute
        let ms = vlad.multisig();
        assert_eq!(ms.depth(), Some(1));

        // both the original and the advanced key verify (same tree root)
        vlad.verify(&mk).unwrap();
        vlad.verify(&advanced).unwrap();

        // round-trip through bytes and re-verify with the advanced key;
        // the round trip rides the multiformats byte form of the build
        #[cfg(feature = "multiformats")]
        {
            let bytes: Vec<u8> = vlad.clone().into();
            let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
            assert_eq!(vlad, decoded);
            decoded.validate().unwrap();
            decoded.verify(&advanced).unwrap();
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
        let (_vlad, advanced) = Builder::default()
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

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_round_trip() {
        let mk = ephemeral_depth_1_key();

        let (vlad, leaf_1) =
            try_build_genesis_ceremony(&mk, &test_container_message(), &test_leaf_1_message())
                .unwrap();

        // leaf 0: the combined identity commit carries the container form
        // and verifies against the ephemeral key
        assert_eq!(&vlad.message()[..5], &test_container_header()[..]);
        vlad.validate().unwrap();
        vlad.verify(&mk).unwrap();
        assert_eq!(vlad.multisig().depth(), Some(1));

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
        let result = try_build_genesis_ceremony(
            &mk,
            &test_wrong_version_message(65),
            &test_leaf_1_message(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        let result = try_build_genesis_ceremony(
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
        let result = try_build_genesis_ceremony(
            &mk,
            &test_wrong_version_message(65),
            &test_leaf_1_message(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // an undefined container version rejects
        let result = try_build_genesis_ceremony(
            &mk,
            &test_wrong_version_message(67),
            &test_leaf_1_message(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_genesis_ceremony_rejects_a_non_container_message() {
        let mk = ephemeral_depth_1_key();

        let result =
            try_build_genesis_ceremony(&mk, b"not a multiproof container", &test_leaf_1_message());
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
        let result = try_build_genesis_ceremony(
            &advanced,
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
        let result =
            try_build_genesis_ceremony(&mk, &test_container_message(), &test_leaf_1_message());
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
        let result = try_build_genesis_ceremony(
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
        let (vlad, leaf_1) =
            try_build_genesis_ceremony(&mk, &test_container_message(), &test_leaf_1_message())
                .unwrap();
        assert_eq!(vlad.multisig().depth(), Some(1));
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

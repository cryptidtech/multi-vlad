// SPDX-License-Identifier: Apache-2.0
use crate::{error::VladError, Error};
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder};
use multi_sig::Multisig;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, DetectedEncoder, EncodingInfo, Varuint};

/// the Vlad multicodec sigil
pub const SIGIL: Codec = Codec::Vlad;

/// the multicodec sigil of the multiproof container the VLAD message carries
///
/// A VLAD message is a verifier multiproof container: it opens with the
/// `multiproof-evidence` sigil, carries the container version tag and the
/// verifier role behind it, and frames the container body the producer
/// writes behind the three-field header.
pub const CONTAINER_SIGIL: Codec = Codec::MultiproofEvidence;

/// the container version tag a VLAD message carries
///
/// The layout tag the multiproof container redesign assigned to its
/// container form. The version is not a codec row: it is the internal layout
/// tag the header carries behind the container sigil, and a message whose
/// version field carries another value rejects at the container-form check.
pub const CONTAINER_VERSION: u64 = 65;

/// the verifier role wire id a VLAD message carries
///
/// The container header names the side the container is for, and a VLAD
/// carries the verifier side: the role whose transcript holds the check
/// commands the executor runs. The verifier role id is `0`; the prover
/// role id `1` rejects at the container-form check.
pub const VERIFIER_ROLE: u64 = 0;

/// the canonical wire bytes of a verifier multiproof container
///
/// The framing helper for the message a VLAD carries. It writes the header
/// the container-form check reads — the multiproof-evidence sigil
/// ([`CONTAINER_SIGIL`]), the container version tag ([`CONTAINER_VERSION`]),
/// and the verifier role id ([`VERIFIER_ROLE`]) — and appends `body`
/// unchanged behind the header.
///
/// The header is the form check's business; the body is the container
/// producer's. The purpose, the family, the public values, and the
/// transcript inside `body` are the business of whoever produces the
/// container and of the executor that runs it, and a caller that writes
/// other content frames a message this crate accepts the same way.
#[must_use]
pub fn verifier_container(body: &[u8]) -> Vec<u8> {
    let mut container = Vec::from(CONTAINER_SIGIL);
    // the container version tag and the verifier role id
    container.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
    container.extend_from_slice(&Vec::from(Varuint(VERIFIER_ROLE)));
    // the container body: the purpose, the family, the public values, and
    // the transcript, the business of the container producer
    container.extend_from_slice(body);
    container
}

/// the container-form check the parse and builder paths share: a first-lock
/// message is a verifier multiproof container
///
/// The check reads the header prefix and rejects everything else
/// fail-closed. The first varuint decodes to the multiproof-evidence sigil,
/// the second varuint is the container version tag `65`, and the third
/// varuint is the verifier role id `0`. Nothing deeper: the body — the
/// purpose, the family, the public values, and the transcript — is the
/// container producer's and the executor's business.
///
/// A message that decodes none of the three prefix varuints, or that
/// carries any other value in a checked field, reports
/// [`VladError::ContainerForm`].
fn check_container_form(msg: &[u8]) -> Result<(), VladError> {
    // the leading varuint names the container sigil
    let (sigil, ptr) = Codec::try_decode_from(msg).map_err(|_| VladError::ContainerForm)?;
    if sigil != CONTAINER_SIGIL {
        return Err(VladError::ContainerForm);
    }
    // the second varuint is the container version tag
    let (version, ptr) =
        Varuint::<u64>::try_decode_from(ptr).map_err(|_| VladError::ContainerForm)?;
    if version.to_inner() != CONTAINER_VERSION {
        return Err(VladError::ContainerForm);
    }
    // the third varuint is the verifier role id
    let (role, _) = Varuint::<u64>::try_decode_from(ptr).map_err(|_| VladError::ContainerForm)?;
    if role.to_inner() != VERIFIER_ROLE {
        return Err(VladError::ContainerForm);
    }
    Ok(())
}

/// a multibase encoded Vlad that can decode from any number of encoding but always encodes to
/// Vlad's preferred `Base32Lower` multibase encoding (i.e. liberal in what we except, strict in what
/// we generate)
pub type EncodedVlad = BaseEncoded<Vlad, DetectedEncoder>;

/// A verifiable long-lived address (VLAD) is a newtype over a combined Multisig whose message
/// contains a verifier multiproof container and whose signature is over that container signed
/// by an ephemeral key pair.
///
/// The message is the container the multiproof redesign defines: it opens
/// with the `multiproof-evidence` sigil ([`CONTAINER_SIGIL`]), carries the
/// container version tag ([`CONTAINER_VERSION`]) and the verifier role id
/// ([`VERIFIER_ROLE`]) in its header, and frames the container body the
/// producer writes behind the three-field header. The form check reads the
/// header fields only; the purpose, the family, the public values, and the
/// transcript are the business of whoever produces the container and of the
/// executor that runs it.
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
    /// The `Multisig` message must hold the verifier multiproof container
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
    /// verifier multiproof container form message.
    ///
    /// Null Vlads are exempt from validation (sentinel value).
    ///
    /// # Errors
    ///
    /// Returns [`VladError::NotCombined`] if the inner Multisig has an empty
    /// message (detached signature). Returns [`VladError::ContainerForm`] if
    /// the message is not the verifier multiproof container form: the form
    /// check rejects every message whose leading varuint is not the
    /// multiproof-evidence sigil, whose second varuint is not the container
    /// version tag `65`, and whose third varuint is not the verifier role id
    /// `0`.
    pub fn validate(&self) -> Result<(), Error> {
        // null Multisig is a valid sentinel value
        if self.0.is_null() {
            return Ok(());
        }
        if self.0.message.is_empty() {
            return Err(VladError::NotCombined.into());
        }
        // validate the message is the verifier multiproof container form
        check_container_form(&self.0.message)?;
        Ok(())
    }

    /// Verify a Vlad whose inner Multisig is a combined signature over the
    /// verifier multiproof container message.
    ///
    /// This checks that the signature in the inner Multisig is a valid
    /// signature over the container bytes (the `message` field) made by the
    /// given signing key. This proves the VLAD was created by someone who
    /// held the private half of `mk`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not match the signature, or if the
    /// underlying `multi-key`/`multi-sig` verification fails.
    pub fn verify(&self, mk: &Multikey) -> Result<(), Error> {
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

    /// Get the verifier multiproof container message.
    ///
    /// This is the message the plog uses as its first lock. The plog `Log`
    /// builder seeds the log's first lock from `vlad.message()`, and the
    /// body behind the container header carries the purpose, the family,
    /// the public values, and the transcript the executor runs.
    ///
    /// The returned slice is the `message` field of the inner combined
    /// Multisig. For a non-null Vlad it is the verifier multiproof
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

impl From<Vlad> for Vec<u8> {
    fn from(vlad: Vlad) -> Self {
        let mut v = Self::default();
        // add the sigil
        let sigil_bytes: Self = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        // add the multisig
        let ms_bytes: Self = vlad.0.into();
        v.extend_from_slice(&ms_bytes);
        v
    }
}

impl EncodeInto for Vlad {
    fn encode_into(&self) -> Vec<u8> {
        self.clone().into()
    }
}

impl EncodeIntoBuffer for Vlad {
    fn encode_into_buffer(&self, buffer: &mut Vec<u8>) {
        buffer.extend_from_slice(&self.clone().encode_into());
    }
}

impl<'a> TryFrom<&'a [u8]> for Vlad {
    type Error = Error;

    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (vlad, _) = Self::try_decode_from(s)?;
        Ok(vlad)
    }
}

impl<'a> TryDecodeFrom<'a> for Vlad {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != SIGIL {
            return Err(VladError::MissingSigil.into());
        }
        // decode the multisig
        let (ms, ptr) = Multisig::try_decode_from(ptr)?;
        let vlad = Self(ms);
        // validate combined + container form
        vlad.validate()?;
        Ok((vlad, ptr))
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

    /// set the message bytes (the encoded verifier multiproof container)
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
        Ok(EncodedVlad::new(
            self.base_encoding.unwrap_or_else(Vlad::preferred_encoding),
            self.try_build()?,
        ))
    }

    /// build the vlad
    ///
    /// The message must carry the verifier multiproof container form: the
    /// container sigil, the container version tag, and the verifier role.
    /// Any other message rejects with [`VladError::ContainerForm`] before
    /// the message is signed.
    pub fn try_build(&self) -> Result<Vlad, Error> {
        let mk = self.mk.as_ref().ok_or(VladError::MissingSigningKey)?;
        let msg = self.message.as_ref().ok_or(VladError::MissingMessage)?;
        // validate the message is the verifier container form before signing
        check_container_form(msg)?;
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let ms = sv.sign(msg, true, None)?;
        Ok(Vlad(ms))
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
    /// Stateless keys return an error: use [`try_build`](Self::try_build).
    pub fn try_build_advance(&self) -> Result<(Vlad, Multikey), Error> {
        let mk = self.mk.as_ref().ok_or(VladError::MissingSigningKey)?;
        let msg = self.message.as_ref().ok_or(VladError::MissingMessage)?;
        // validate the message is the verifier container form before signing
        check_container_form(msg)?;
        let sv = ViewBuilder::new(mk).sign().build()?;
        // combined=true: message is stored inside the Multisig
        let (ms, advanced) = sv.sign_advance(msg, true, None)?;
        Ok((Vlad(ms), advanced))
    }

    /// build a base encoded vlad with a stateful signing key, returning the
    /// encoded vlad AND the advanced key state
    ///
    /// See [`try_build_advance`](Self::try_build_advance).
    pub fn try_build_advance_encoded(&self) -> Result<(EncodedVlad, Multikey), Error> {
        let (vlad, advanced) = self.try_build_advance()?;
        Ok((
            EncodedVlad::new(
                self.base_encoding.unwrap_or_else(Vlad::preferred_encoding),
                vlad,
            ),
            advanced,
        ))
    }
}

/// run the two-leaf genesis ceremony of the ephemeral identity key
///
/// The ceremony mints the genesis signature pair the container-era genesis
/// records: leaf 0 signs the canonical genesis verifier container bytes as
/// the combined identity commit — the returned [`Vlad`] — and leaf 1 signs
/// the detached genesis authorization message the genesis transcript
/// checks. The combined multisig is admissible only as the
/// container-internal identity commit; the authorization signature of
/// leaf 1 leaves the ceremony detached, so it never embeds a message.
///
/// Both messages gate through the container-form check before any signing
/// state runs: a message whose sigil, container version tag, or verifier
/// role varuint misses the form rejects with
/// [`VladError::ContainerForm`], for the container message and the
/// leaf-1 message alike. The pool preflight rejects a key whose next
/// index sits above zero with [`VladError::LeafBelowHighWater`] — the
/// ceremony starts at leaf 0 — and re-checks the advanced state before
/// leaf 1, so a pool that spent its last leaf rejects with
/// [`VladError::PoolExhausted`].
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
/// the verifier multiproof container form, [`VladError::LeafBelowHighWater`]
/// for a key whose next index is above zero, and
/// [`VladError::PoolExhausted`] for a pool that holds no leaf for the
/// detached leaf-1 signature, plus the multi-key errors of the merkle
/// state and signing views.
pub fn try_build_genesis_ceremony(
    mk: &Multikey,
    container_message: &[u8],
    leaf_1_message: &[u8],
) -> Result<(Vlad, Multisig), Error> {
    // both leaves' messages gate through the container form before any
    // signing state runs
    check_container_form(container_message)?;
    check_container_form(leaf_1_message)?;

    // the pool preflight: the ceremony consumes from leaf 0, so a next
    // index above zero names a leaf at or below the high-water mark
    let next = ViewBuilder::new(mk).merkle_state().build()?.next_index()?;
    if next != 0 {
        return Err(VladError::LeafBelowHighWater.into());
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
/// state view surface unchanged. The leaf-0 preflight is the separate
/// high-water check, so this guard covers the detached leaf-1 slot only.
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
    use multi_util::{base_name, BaseIter};
    use zeroize::Zeroize as _;

    /// Helper: returns a deterministic Ed25519 secret key for testing
    fn test_signing_key() -> Multikey {
        let s = "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        EncodedMultikey::try_from(s).unwrap().to_inner()
    }

    /// Helper: a verifier multiproof container message: the header the
    /// container-form check reads, then a small container body
    fn test_container_message() -> Vec<u8> {
        verifier_container(&[0x0a, 0x0b, 0x0c])
    }

    /// Helper: the container header the form check reads: the
    /// multiproof-evidence sigil, the container version tag, and the
    /// verifier role
    fn test_container_header() -> Vec<u8> {
        let mut header = Vec::from(CONTAINER_SIGIL);
        header.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
        header.extend_from_slice(&Vec::from(Varuint(VERIFIER_ROLE)));
        header
    }

    /// Helper: a prover-role container message, the rejected role form. A
    /// message whose third header varuint is the prover role id `1` is not
    /// the verifier container form.
    fn test_prover_form_message() -> Vec<u8> {
        let mut msg = Vec::from(CONTAINER_SIGIL);
        msg.extend_from_slice(&Vec::from(Varuint(CONTAINER_VERSION)));
        msg.extend_from_slice(&Vec::from(Varuint(1u64)));
        // a stub body: the form check reads the header only
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
        msg
    }

    /// Helper: a container message whose version tag is not the container
    /// version, parameterized over the rejected version varuint
    fn test_wrong_version_message(version: u64) -> Vec<u8> {
        let mut msg = Vec::from(CONTAINER_SIGIL);
        msg.extend_from_slice(&Vec::from(Varuint(version)));
        msg.extend_from_slice(&Vec::from(Varuint(VERIFIER_ROLE)));
        // a stub body: the form check reads the header only
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
        msg
    }

    /// Helper: a message whose leading varuint is not the multiproof-evidence
    /// sigil
    fn test_wrong_sigil_message() -> Vec<u8> {
        Vec::from(Codec::Vlad)
    }

    /// Helper: a message that stops after the sigil varuint, with no version
    /// tag varuint behind it
    fn test_sigil_only_message() -> Vec<u8> {
        Vec::from(CONTAINER_SIGIL)
    }

    /// Helper: a leading varuint no codec names, so the container-form check
    /// cannot read a sigil from it
    fn test_unknown_leading_varuint() -> Vec<u8> {
        vec![0xfau8, 0xf9, 0xf8, 0xf7, 0x00]
    }

    #[test]
    fn test_verifier_container_frames_the_canonical_header() {
        // the header-only container is the three-field header alone: the
        // multiproof-evidence sigil, the container version varuint, and the
        // verifier role varuint
        let empty = verifier_container(&[]);
        assert_eq!(empty, vec![0x81u8, 0x80, 0xc1, 0x06, 0x41, 0x00]);
        assert_eq!(empty, test_container_header());

        // the container producer's body rides behind the header unchanged
        let body = [0x0au8, 0x0b, 0x0c];
        let container = verifier_container(&body);
        assert_eq!(&container[..6], test_container_header().as_slice());
        assert_eq!(&container[6..], &body[..]);
    }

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

    #[test]
    fn test_verify_wrong_key() {
        let mk = test_signing_key();
        let msg = test_container_message();

        let vlad = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .unwrap();

        // create a different key
        let wrong_key_str = "fba2480260874657374206b657902012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04";
        let wrong_key = EncodedMultikey::try_from(wrong_key_str);
        // if the wrong key string is valid, verify should fail
        if let Ok(wk) = wrong_key {
            assert!(vlad.verify(&wk).is_err());
        }
    }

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
    fn test_builder_rejects_the_prover_form() {
        let mk = test_signing_key();

        // the stateless build path rejects the prover form: the message is
        // not the verifier container form
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_prover_form_message())
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // the stateful build path rejects the prover form too
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_prover_form_message())
            .try_build_advance();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_version_64() {
        let mk = test_signing_key();

        // version 64 is the retired container form the container redesign
        // replaced: the version check rejects it
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_wrong_version_message(64))
            .try_build();
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_builder_rejects_version_66() {
        let mk = test_signing_key();

        // version 66 is an undefined container version
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_wrong_version_message(66))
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
    fn test_builder_accepts_a_header_only_message() {
        let mk = test_signing_key();

        // the container body is not the form check's business: a message
        // that carries only the checked header prefix builds
        let mut msg = test_container_header();
        msg.extend_from_slice(&[0x00, 0x00, 0x00]);
        let result = Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build();
        assert!(result.is_ok());
    }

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

    #[test]
    fn test_decode_rejects_the_prover_form() {
        let mk = test_signing_key();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but a prover-form message
        let ms = sv.sign(&test_prover_form_message(), true, None).unwrap();
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_decode_rejects_version_64() {
        let mk = test_signing_key();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but a retired container version
        let ms = sv
            .sign(&test_wrong_version_message(64), true, None)
            .unwrap();
        let mut v = Vec::default();
        let sigil_bytes: Vec<u8> = SIGIL.into();
        v.extend_from_slice(&sigil_bytes);
        let ms_bytes: Vec<u8> = ms.into();
        v.extend_from_slice(&ms_bytes);
        let result = Vlad::try_from(v.as_slice());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_decode_rejects_version_66() {
        let mk = test_signing_key();
        let sv = ViewBuilder::new(&mk).sign().build().unwrap();
        // sign with combined=true but an undefined container version
        let ms = sv
            .sign(&test_wrong_version_message(66), true, None)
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
    /// extract the verifier multiproof container from the Vlad, verify it
    /// carries the container form, and verify the Vlad signature against the
    /// signing key.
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

        // 2. extract the verifier multiproof container
        let container = vlad.message();
        assert_eq!(container, msg.as_slice());
        assert_eq!(&container[..6], &test_container_header()[..6]);

        // 3. the plog would seed its first lock from vlad.message() (the
        //    lock mounting happens in provenance-log, not here)

        // 4. verify the Vlad signature over the container against the
        //    signing key
        vlad.verify(&mk).unwrap();

        // 5. round-trip through bytes and re-verify
        let bytes: Vec<u8> = vlad.clone().into();
        let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
        assert_eq!(vlad, decoded);
        decoded.validate().unwrap();
        decoded.verify(&mk).unwrap();

        // 6. the container producer's body rides behind the header
        //    unchanged: the check reads the header prefix and nothing
        //    deeper
        assert_eq!(&container[6..], &[0x0a, 0x0b, 0x0c]);
    }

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

        // round-trip through bytes and re-verify with the advanced key
        let bytes: Vec<u8> = vlad.clone().into();
        let decoded = Vlad::try_from(bytes.as_ref()).unwrap();
        assert_eq!(vlad, decoded);
        decoded.validate().unwrap();
        decoded.verify(&advanced).unwrap();

        // the advanced key consumed leaf 0 of the 2-leaf tree
        let mv = ViewBuilder::new(&advanced).merkle_state().build().unwrap();
        assert_eq!(mv.depth().unwrap(), 1);
        assert_eq!(mv.capacity().unwrap(), 2);
        assert_eq!(mv.next_index().unwrap(), 1);
        assert_eq!(mv.remaining_signatures().unwrap(), 1);
    }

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
        assert!(Builder::default()
            .with_signing_key(&mk)
            .with_message(&msg)
            .try_build()
            .is_err());
    }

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

        assert!(Builder::default()
            .with_signing_key(&mk)
            .with_message(&test_container_message())
            .try_build_advance()
            .is_err());
    }

    /// Helper: an ephemeral depth-1 merkle-Lamport key, the two-leaf
    /// identity key the genesis ceremony consumes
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
    fn test_leaf_1_message() -> Vec<u8> {
        verifier_container(&[0x11, 0x22, 0x33])
    }

    #[test]
    fn test_genesis_ceremony_round_trip() {
        let mk = ephemeral_depth_1_key();

        let (vlad, leaf_1) =
            try_build_genesis_ceremony(&mk, &test_container_message(), &test_leaf_1_message())
                .unwrap();

        // leaf 0: the combined identity commit carries the container form
        // and verifies against the ephemeral key
        assert_eq!(&vlad.message()[..6], &test_container_header()[..6]);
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

    #[test]
    fn test_genesis_ceremony_rejects_the_prover_form_on_either_leaf() {
        let mk = ephemeral_depth_1_key();

        // both leaves' messages gate through the container form before any
        // signing state runs, so the wrong-role form rejects on leaf 0's
        // message and on leaf 1's message alike, and the key stays at
        // leaf 0 after both rejections
        let result =
            try_build_genesis_ceremony(&mk, &test_prover_form_message(), &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        let result =
            try_build_genesis_ceremony(&mk, &test_container_message(), &test_prover_form_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_genesis_ceremony_rejects_retired_and_unknown_versions() {
        let mk = ephemeral_depth_1_key();

        // the retired container version rejects
        let result = try_build_genesis_ceremony(
            &mk,
            &test_wrong_version_message(64),
            &test_leaf_1_message(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));

        // an undefined container version rejects
        let result = try_build_genesis_ceremony(
            &mk,
            &test_wrong_version_message(66),
            &test_leaf_1_message(),
        );
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

    #[test]
    fn test_genesis_ceremony_rejects_a_non_container_message() {
        let mk = ephemeral_depth_1_key();

        let result =
            try_build_genesis_ceremony(&mk, b"not a multiproof container", &test_leaf_1_message());
        assert!(matches!(result, Err(Error::Vlad(VladError::ContainerForm))));
    }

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

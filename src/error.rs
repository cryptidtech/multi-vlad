// SPDX-License-Identifier: Apache-2.0

use multi_codec::Codec;

/// Errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A multicid error
    #[error(transparent)]
    Multicid(#[from] multi_cid::Error),
    /// A multicodec decoding error
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),
    /// A multihash error
    #[error(transparent)]
    Multihash(#[from] multi_hash::Error),
    /// A multikey error
    #[error(transparent)]
    Multikey(#[from] multi_key::Error),
    /// A multisig error
    #[error(transparent)]
    Multisig(#[from] multi_sig::Error),
    /// A multiutil error
    #[error(transparent)]
    Multiutil(#[from] multi_util::Error),
    /// Vlad error
    #[error(transparent)]
    Vlad(#[from] VladError),
}

/// Vlad Errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VladError {
    /// Missing sigil 0x1207
    #[error("Missing Vlad sigil")]
    MissingSigil,
    /// Missing signing key
    #[error("Missing signing key")]
    MissingSigningKey,
    /// Missing message
    #[error("Missing message")]
    MissingMessage,
    /// The commit is not a combined signature (message is empty)
    ///
    /// The combined identity commit embeds the container message it
    /// signs, so [`crate::Vlad::from_commit`] and
    /// [`crate::Vlad::check_commit`] reject a detached signature.
    #[error("the vlad commit is not a combined signature")]
    NotCombined,
    /// The commit digest of a Vlad does not carry 64 octets
    ///
    /// Every VLAD carries a [`crate::vlad::COMMIT_DIGEST_LEN`] octet
    /// digest of its commit. A digest of another length rejects at the
    /// decode, at [`crate::Vlad::validate`], and at the builder, with
    /// the length it carried in the field.
    #[error("the vlad commit digest carries {0} octets, not 64")]
    CommitDigestLength(usize),
    /// The commit digest of a Vlad rides a codec outside the allowlist
    ///
    /// Every VLAD digests its commit under one codec of
    /// [`crate::vlad::COMMIT_DIGEST_CODECS`], in every build, so a VLAD is
    /// canonical given its codec. A digest of another codec rejects at
    /// the decode, at [`crate::Vlad::validate`], at
    /// [`crate::vlad::commit_digest`], and at the builder, with the codec
    /// in the field.
    #[error("the vlad commit digest rides the codec {0}, outside the allowlist")]
    CommitDigestCodec(Codec),
    /// The commit does not hash to the digest the Vlad carries
    ///
    /// [`crate::Vlad::check_commit`] recomputes the digest of the
    /// canonical bytes of the commit under the codec of the Vlad's digest
    /// and compares. A commit of other bytes is not the commit the VLAD
    /// names.
    #[error("the commit does not hash to the digest the vlad carries")]
    CommitMismatch,
    /// The commit embeds another message than the Vlad carries
    ///
    /// The combined identity commit signs the container the VLAD
    /// carries, so [`crate::Vlad::check_commit`] rejects a commit whose
    /// embedded message is not the VLAD's message.
    #[error("the commit embeds another message than the vlad carries")]
    MessageMismatch,
    /// The message of a Vlad is not the multiproof container form
    ///
    /// The form check rejects every message whose leading varuint is not
    /// the multiproof-evidence sigil (`0xd04001`) or whose second varuint
    /// is not the container version tag `66`. A message that decodes too
    /// little of the two prefix varuints rejects the same way.
    ///
    /// Rebuild the message from the log's multiproof container and
    /// build the Vlad again.
    #[error("a vlad message is not the multiproof container form")]
    ContainerForm,
    /// The genesis ceremony's leaf-0 slot is at or below the pool's
    /// high-water mark
    ///
    /// The genesis ceremony consumes both leaves of the ephemeral
    /// depth-1 key from leaf 0. A key whose next index sits above zero
    /// already consumed the leaf the ceremony signs first: its leaf-0
    /// slot is at or below the high-water mark, and the ceremony aborts
    /// before any signature.
    #[error("the genesis ceremony's leaf-0 slot is at or below the pool's high-water mark")]
    LeafBelowHighWater,
    /// The genesis signature pool is exhausted before the detached
    /// leaf-1 signature
    ///
    /// The ceremony's first consumption leaves the pool without a leaf
    /// for the second one. A balanced depth-1 pool never reaches this:
    /// the guard is the fail-closed defense for a pool that spends its
    /// last leaf before the detached authorization signature runs.
    #[error("the genesis signature pool is exhausted before the detached leaf-1 signature")]
    PoolExhausted,
    /// The genesis ceremony's pool does not hold exactly two leaves
    ///
    /// The ceremony spends both leaves of the ephemeral key and drops the
    /// key state after the detached signature. A pool of another size
    /// cannot spend exactly both leaves, so the preflight aborts before
    /// any signature.
    #[error("the genesis ceremony's pool does not hold exactly two leaves")]
    PoolNotTwoLeaves,
    /// The null VLAD names nothing to verify
    ///
    /// The null VLAD is the sentinel the decode keeps
    /// and [`crate::Vlad::validate`] accepts, so a placeholder can ride
    /// the wire. [`crate::Vlad::check_commit`] and [`crate::Vlad::verify`]
    /// reject the sentinel: it names no commit, so nothing about it can
    /// verify.
    #[error("a null vlad names no commit to verify")]
    Null,
    /// The signature codec of the vlad disagrees with the key that
    /// verifies it
    ///
    /// [`crate::Vlad::verify`] compares the signature codec the combined
    /// multisig carries with the signature codec
    /// [`multi_key::signature_codec`] reports for the key over the same
    /// wire. A multisig whose signature rides another algorithm than the
    /// key can produce rejects before any signature check.
    #[error("the vlad carries a {signature} signature, but the key produces {key}")]
    CodecMismatch {
        /// The signature codec the vlad's multisig carries
        signature: Codec,
        /// The signature codec the key produces
        key: Codec,
    },
    /// The key or signature codec is outside the `pqc` allowlist
    ///
    /// Under the `pqc` feature, [`crate::Vlad::check_commit`],
    /// [`crate::Vlad::verify`], and the [`crate::Builder`] accept only the
    /// merkle-Lamport keys and
    /// signatures of depth 1 over the seven 384/512-bit hash rows:
    /// sha2-384, sha2-512, sha3-384, sha3-512, blake2b-512, blake3-512,
    /// and shake256. Any other key codec — the classical schemes, the
    /// hybrids, the NIST post-quantum schemes, the 256-bit rows, shake128,
    /// and XMSS — rejects with the offending codec in the field. A
    /// merkle-Lamport signature of an allowed codec whose depth attribute
    /// is not one rejects the same way: a VLAD is a one-leaf Lamport²
    /// identity commit, and a signature from a deeper tree is not one.
    #[error("a key or signature codec outside the pqc allowlist: {0}")]
    KeyNotAllowed(Codec),
    /// The builder built with a stateful key outside the stateful path
    ///
    /// [`crate::Builder::try_build`] signs statelessly. The merkle-Lamport
    /// keys and the XMSS keys consume one leaf per signature, so a
    /// stateless build on them can never be honest: the leaf the build
    /// consumes would be lost with the state. The stateful path is
    /// [`crate::Builder::try_build_advance`], whose returned advanced key
    /// the caller persists. The private key codec rides in the field; the
    /// gate runs before any sign call.
    #[error("a stateful key codec rejects the stateless builder: {0}")]
    StatefulKey(Codec),
    /// The consumed leaf of the merkle-Lamport signature is not leaf 0
    ///
    /// The vlad signature of a merkle-Lamport key is the one-leaf Lamport²
    /// identity commit: the ephemeral identity key carries exactly two
    /// leaves, the genesis ceremony spends leaf 0 on the combined commit,
    /// and leaf 1 on the detached genesis authorization signature. Only
    /// leaf 0 signs a vlad, so a vlad whose signature rode another leaf
    /// would be a re-wrapped authorization signature, not an identity
    /// commit. The consumed leaf rides byte 1 of the `SigData` attribute:
    /// the merkle-Lamport signature wire opens with the tree depth and
    /// the consumed leaf index that the Merkle path authenticates, so the
    /// byte the check reads sits inside the signed structure and a
    /// re-wrapped signature cannot rewrite it. The index rides in the
    /// field.
    #[error("a merkle-lamport vlad signature rides leaf {0}, but only leaf 0 signs a vlad")]
    LeafIndex(u8),
    /// The vlad signature carries an attribute outside the set of a
    /// combined vlad signature
    ///
    /// A combined vlad signature carries exactly two attributes: the
    /// `SigData` attribute the signature wire rides in and the `Depth`
    /// attribute the merkle-Lamport mint stamps (one raw byte). The set
    /// is the same in the `pqc`, classic, and `fips` builds — the mint
    /// writes the same two in every build — so the feature set of the
    /// build changes nothing about what decodes. An attribute outside the
    /// set rejects with the attribute's name in the field, and the
    /// payload wrapper the threshold attributes never reach a vlad for
    /// the same reason. The signature data or depth attribute the mint
    /// would have written is the concern of the signature check it
    /// feeds: a vlad whose set misses one is a malformed signature the
    /// verify rejects.
    #[error(
        "a vlad signature carries the attribute {0} outside the set of a combined vlad signature"
    )]
    ExtraAttribute(&'static str),
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::Multicid(_) => "Multicid",
            Self::Multicodec(_) => "Multicodec",
            Self::Multihash(_) => "Multihash",
            Self::Multikey(_) => "Multikey",
            Self::Multisig(_) => "Multisig",
            Self::Multiutil(_) => "Multiutil",
            Self::Vlad(_) => "Vlad",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_sig::AttrId;

    #[test]
    fn test_error_kind() {
        let err = Error::Vlad(VladError::MissingSigil);
        assert_eq!(err.kind(), "Vlad");
    }

    #[test]
    fn test_multicid_error_kind() {
        let err = Error::Multicid(multi_cid::Error::Cid(multi_cid::CidError::MissingHash));
        assert_eq!(err.kind(), "Multicid");
    }

    #[test]
    fn test_leaf_below_high_water_error() {
        let err = Error::Vlad(VladError::LeafBelowHighWater);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "the genesis ceremony's leaf-0 slot is at or below the pool's high-water mark"
        );
    }

    #[test]
    fn test_pool_exhausted_error() {
        let err = Error::Vlad(VladError::PoolExhausted);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "the genesis signature pool is exhausted before the detached leaf-1 signature"
        );
    }

    #[test]
    fn test_pool_not_two_leaves_error() {
        let err = Error::Vlad(VladError::PoolNotTwoLeaves);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "the genesis ceremony's pool does not hold exactly two leaves"
        );
    }

    #[test]
    fn test_container_form_error() {
        let err = Error::Vlad(VladError::ContainerForm);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a vlad message is not the multiproof container form"
        );
    }

    #[test]
    fn test_null_error() {
        let err = Error::Vlad(VladError::Null);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(err.to_string(), "a null vlad names no commit to verify");
    }

    #[test]
    fn test_codec_mismatch_error() {
        let err = Error::Vlad(VladError::CodecMismatch {
            signature: Codec::EddsaMsig,
            key: Codec::LamportMerkleSha3512Sig,
        });
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "the vlad carries a eddsa-msig signature, but the key produces \
             lamport-merkle-sha3-512-sig"
        );
    }

    #[test]
    fn test_key_not_allowed_error() {
        let err = Error::Vlad(VladError::KeyNotAllowed(Codec::MlDsa65Priv));
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a key or signature codec outside the pqc allowlist: ml-dsa-65-priv"
        );
    }

    #[test]
    fn test_stateful_key_error() {
        let err = Error::Vlad(VladError::StatefulKey(Codec::XmssSha210256Priv));
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a stateful key codec rejects the stateless builder: xmss-sha2-10-256-priv"
        );
    }

    #[test]
    fn test_leaf_index_error() {
        let err = Error::Vlad(VladError::LeafIndex(1));
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a merkle-lamport vlad signature rides leaf 1, but only leaf 0 signs a vlad"
        );
    }

    #[test]
    fn test_extra_attribute_error() {
        let err = Error::Vlad(VladError::ExtraAttribute(AttrId::Scheme.as_str()));
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a vlad signature carries the attribute scheme outside the set of a combined vlad \
             signature"
        );
    }

    #[test]
    fn test_error_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}

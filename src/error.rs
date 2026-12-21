// SPDX-License-Identifier: Apache-2.0

/// The error type of the sealed VBARE form, present with the `vbare`
/// feature
#[cfg(feature = "vbare")]
pub use crate::serde::vbare::WireError;

/// Errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A multicodec decoding error
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),
    /// A multikey error
    #[error(transparent)]
    Multikey(#[from] multi_key::Error),
    /// A multisig error
    #[error(transparent)]
    Multisig(#[from] multi_sig::Error),
    /// Vlad error
    #[error(transparent)]
    Vlad(#[from] VladError),
    /// A sealed VBARE wire error
    #[cfg(feature = "vbare")]
    #[error(transparent)]
    Wire(#[from] WireError),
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
    /// Multisig is not a combined signature (message is empty)
    #[error("Vlad Multisig is not a combined signature")]
    NotCombined,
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
}

impl Error {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &str {
        match self {
            Self::Multicodec(_) => "Multicodec",
            Self::Multikey(_) => "Multikey",
            Self::Multisig(_) => "Multisig",
            Self::Vlad(_) => "Vlad",
            #[cfg(feature = "vbare")]
            Self::Wire(_) => "Wire",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_kind() {
        let err = Error::Vlad(VladError::MissingSigil);
        assert_eq!(err.kind(), "Vlad");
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
    fn test_error_send_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<Error>();
        assert_sync::<Error>();
    }
}

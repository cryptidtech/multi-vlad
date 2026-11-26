// SPDX-License-Identifier: Apache-2.0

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
    /// The message of a Vlad is not the verifier multiproof container form
    ///
    /// The form check rejects every message whose leading varuint is not
    /// the multiproof-evidence sigil (`0xd04001`), whose second varuint is
    /// not the container version tag `64`, or whose third varuint is not
    /// the verifier role id `0`. A message that decodes none of the three
    /// prefix varuints rejects the same way.
    ///
    /// Rebuild the message from the log's verifier multiproof container —
    /// the container whose framed payload is the encoded verifier program —
    /// and build the Vlad again.
    #[error("a vlad message is not the verifier multiproof container form")]
    ContainerForm,
    /// A genesis Vlad's first-lock message does not carry the verifier
    /// multiproof container form of the root lock mandate
    ///
    /// A container-era genesis installs the root pattern: the root key
    /// path carries exactly one multiproof verifier container. The
    /// log-foot genesis authorizes its foot entry under the VLAD first
    /// lock, so the genesis Vlad's message is that root lock container and
    /// must be the verifier container form.
    ///
    /// The parse and builder paths report [`VladError::ContainerForm`] for
    /// a message that misses the container form. This variant stays
    /// reserved for the genesis first-lock duty.
    #[error(
        "genesis Vlad first-lock message does not carry the verifier multiproof container form of the root pattern"
    )]
    RootPattern,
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
    fn test_root_pattern_error() {
        let err = Error::Vlad(VladError::RootPattern);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "genesis Vlad first-lock message does not carry the verifier multiproof container form of the root pattern"
        );
    }

    #[test]
    fn test_container_form_error() {
        let err = Error::Vlad(VladError::ContainerForm);
        assert_eq!(err.kind(), "Vlad");
        assert_eq!(
            err.to_string(),
            "a vlad message is not the verifier multiproof container form"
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

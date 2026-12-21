// SPDX-License-Identifier: Apache-2.0
//! The versioned envelope of the `vlad` schema: one enum with one variant
//! per schema version.

use ::vbare::{Bytes, DecodeError, DecodeErrorKind, EncodeError, Sink, Versioned};

use super::vlad_v1;

/// The top-level `vlad` value, at one schema version.
///
/// The value is the generated `Vlad` message of the `v1.bare` schema: the
/// struct of the `data` bytes of the sealed multisig. The sealed framing
/// and the rejection rules come from the [`Versioned`] trait. The
/// `multisig` field holds the sealed message of the nested multisig, with
/// the version header of the multisig schema behind its length varint, so
/// one sealed byte string carries two version headers: the
/// [`VladVersioned`] header, and the header of the nested multisig inside
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VladVersioned {
    /// The `Vlad`, as the `v1.bare` schema writes it.
    V1(vlad_v1::Vlad),
}

impl Versioned for VladVersioned {
    type Latest = vlad_v1::Vlad;

    /// The newest schema version, `v1.bare`.
    const LATEST: u16 = 1;

    fn wrap_latest(latest: Self::Latest) -> Self {
        Self::V1(latest)
    }

    fn unwrap_latest(self) -> Result<Self::Latest, anyhow::Error> {
        match self {
            Self::V1(body) => Ok(body),
        }
    }

    /// Nothing precedes version 1, so no older body decodes.
    fn decode_version(version: u16, _body: Bytes) -> Result<Self, DecodeError> {
        Err(DecodeError::with_detail(
            DecodeErrorKind::UnsupportedVersion,
            0,
            format!("version {version}, latest is {}", Self::LATEST),
        ))
    }

    /// Nothing precedes version 1, so no older body encodes.
    fn encode_version<S: Sink>(&self, version: u16, _out: &mut S) -> Result<(), EncodeError> {
        Err(EncodeError::UnsupportedVersion(version))
    }
}

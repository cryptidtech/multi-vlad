// SPDX-License-Identifier: Apache-2.0
//! The multiformats wire form of [`crate::Vlad`]
//!
//! Present only with the `multiformats` feature. This module holds every
//! `multi-trait` impl of [`crate::Vlad`] and the multiformats byte
//! conversions.
//! The outer wire of a `Vlad` is the multiformats form of the crate: the
//! Vlad sigil varuint, the length-prefixed container message, and the
//! multiformats bytes of the commit digest (the hash codec varuint, then
//! the length-prefixed digest).
//!
//! The commit digest names the combined identity commit the ephemeral
//! key signed over the message. The commit itself rides beside the record
//! that verifies it, not in the VLAD: a one-time Lamport signature runs to
//! tens of kilobytes, and the VLAD is the identifier every record names.
//!
//! The decode carries the structural rules the validation shares — the
//! null sentinel, the container form, and the digest length — and stays
//! permissive about the commit: a VLAD whose digest names a commit the
//! `pqc` allowlist refuses still decodes, and `Vlad::check_commit`
//! rejects the commit.
//!
//! With the `serde` feature, the binary serde form of a `Vlad` is these
//! bytes, strict about trailing bytes. One multiformats byte string is
//! one VLAD, so the exact-slice `TryFrom` form rejects the trailing
//! bytes through the same `TrailingData` rule, and the
//! [`multi_trait::TryDecodeFrom`] form keeps the stream semantics.

use crate::{Error, Vlad, VladError};
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
use multi_util::{CodecInfo, Varbytes};

/// The multiformats bytes of `value`, exactly as the binary serde form
/// writes them
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Vlad) -> Vec<u8> {
    value.into()
}

/// The Vlad of one multiformats byte string, exactly as the binary serde
/// form reads it
///
/// One serialized value is exactly one Vlad, so an input that carries
/// trailing bytes behind the digest rejects. A stream that may carry
/// more values behind one Vlad keeps using the
/// [`multi_trait::TryDecodeFrom`] form,
/// which returns the remaining bytes.
///
/// # Errors
///
/// Returns the errors of the [`multi_trait::TryDecodeFrom`] decode of a
/// Vlad: a missing
/// or foreign sigil, a message or a digest that does not decode, a
/// message that is not the multiproof container form, a digest of
/// another length than 64 octets, and `multi_codec::Error::TrailingData`
/// for an input that continues after the digest.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Vlad, Error> {
    let (vlad, rest) = Vlad::try_decode_from(bytes)?;
    if !rest.is_empty() {
        return Err(reject_trailing(bytes, rest));
    }
    Ok(vlad)
}

/// the trailing-byte rejection the exact-slice decodes run: the byte count
/// the VLAD consumed and the count that remained
///
/// The exact-slice forms — [`TryFrom`] and the binary serde decode — carry
/// the counts of `multi_codec::Error::TrailingData`, so a caller that
/// holds the input bounds sees both the consumed and the remaining bytes.
/// The [`TryDecodeFrom`] stream form keeps returning the rest instead of
/// rejecting it.
const fn reject_trailing(bytes: &[u8], rest: &[u8]) -> Error {
    Error::Multicodec(multi_codec::Error::TrailingData {
        consumed: bytes.len() - rest.len(),
        remaining: rest.len(),
    })
}

/// The multiformats bytes of a borrowed `Vlad`
impl From<&Vlad> for Vec<u8> {
    fn from(vlad: &Vlad) -> Self {
        let mut v = Self::default();
        // add the sigil
        let sigil_bytes: Self = vlad.codec().into();
        v.extend_from_slice(&sigil_bytes);
        // add the length-prefixed container message
        v.extend_from_slice(&Varbytes::new(vlad.message.clone()).encode_into());
        // add the commit digest
        v.extend_from_slice(&Self::from(&vlad.commit));
        v
    }
}

/// The multiformats bytes of a `Vlad`
impl From<Vlad> for Vec<u8> {
    fn from(vlad: Vlad) -> Self {
        Self::from(&vlad)
    }
}

impl EncodeInto for Vlad {
    fn encode_into(&self) -> Vec<u8> {
        self.into()
    }
}

impl EncodeIntoBuffer for Vlad {
    fn encode_into_buffer(&self, buffer: &mut Vec<u8>) {
        buffer.extend_from_slice(&self.encode_into());
    }
}

/// Try to deserialize a Vlad from the multiformats bytes of exactly one
/// Vlad
///
/// One multiformats byte string is one Vlad: an input that carries
/// trailing bytes behind the digest rejects with
/// `multi_codec::Error::TrailingData`, which carries the consumed and the
/// remaining byte counts. A stream that may carry more values behind one
/// Vlad keeps using the [`TryDecodeFrom`] form, which returns the
/// remaining bytes instead of rejecting them.
impl<'a> TryFrom<&'a [u8]> for Vlad {
    type Error = Error;

    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (vlad, rest) = Self::try_decode_from(s)?;
        if !rest.is_empty() {
            return Err(reject_trailing(s, rest));
        }
        Ok(vlad)
    }
}

/// Try to deserialize a Vlad from a byte slice and also return the
/// position in the byte slice after the value
///
/// This impl carries the stream semantics: it decodes the first VLAD and
/// returns the bytes behind it as the rest. One multiformats byte string
/// is one Vlad, so the exact-slice [`TryFrom`] form rejects the trailing
/// bytes. The decode runs the structural rules the validation shares —
/// the null sentinel, the container form, and the digest length — and
/// stays permissive about the commit the digest names: under the `pqc`
/// feature a VLAD whose commit rides a codec the allowlist refuses still
/// decodes, and [`Vlad::check_commit`] rejects the commit.
impl<'a> TryDecodeFrom<'a> for Vlad {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != crate::vlad::SIGIL {
            return Err(VladError::MissingSigil.into());
        }
        // decode the length-prefixed container message
        let (message, ptr) = Varbytes::try_decode_from(ptr)?;
        // decode the commit digest
        let (commit, ptr) = Multihash::try_decode_from(ptr)?;
        let vlad = Self {
            message: message.to_inner(),
            commit,
        };
        // validate the container form and the digest length
        vlad.check_structure()?;
        Ok((vlad, ptr))
    }
}

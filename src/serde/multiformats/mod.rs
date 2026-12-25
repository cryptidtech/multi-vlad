// SPDX-License-Identifier: Apache-2.0
//! The multiformats wire form of [`crate::Vlad`]
//!
//! Present only with the `multiformats` feature. This module holds every
//! `multi-trait` impl of [`crate::Vlad`] and the multiformats byte
//! conversions.
//! The outer wire of a `Vlad` is the multiformats form of the crate: the
//! Vlad sigil varuint, then the multiformats bytes of the combined
//! multisig (the multisig sigil, the signature codec, the length-prefixed
//! message, the count and varuint codes of the attributes, and each
//! attribute as the length-prefixed bytes of its value).
//!
//! The signature of the `Vlad` covers the message of the combined
//! multisig: the container bytes the form check passed. In this form the
//! message rides length-prefixed behind the attribute frame, and the
//! signature rides as the `SigData` attribute value, so the bytes a
//! signature covers are the message bytes the build wrote.
//!
//! The decode carries the structural rules the validation shares — the
//! null sentinel, the attribute set of the combined signature, the
//! combined signature, and the container form — and it stays permissive
//! about the signature codec: a VLAD whose signature
//! rides a codec the `pqc` allowlist refuses still decodes, and
//! `Vlad::validate` rejects it. The null sentinel rejects in every
//! strict form and [`multi_trait::TryDecodeFrom`] carries it no more;
//! `Vlad::try_decode_allow_null` is the explicit path that keeps the
//! sentinel for the places that mint it.
//!
//! With the `serde` feature, the binary serde form of a `Vlad` is these
//! bytes, strict about trailing bytes. One multiformats byte string is
//! one VLAD, so the exact-slice `TryFrom` form rejects the trailing
//! bytes through the same `TrailingData` rule, and the
//! [`multi_trait::TryDecodeFrom`] form keeps the stream semantics.

use crate::{Error, Vlad, VladError};
use multi_codec::Codec;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::CodecInfo;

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
/// trailing bytes behind the multisig rejects. A stream that may carry
/// more values behind one Vlad keeps using the
/// [`multi_trait::TryDecodeFrom`] form,
/// which returns the remaining bytes.
///
/// # Errors
///
/// Returns the errors of the [`multi_trait::TryDecodeFrom`] decode of a
/// Vlad: a missing
/// or foreign sigil, a multisig that does not decode, the null sentinel,
/// an attribute outside the combined set, a combined signature
/// whose message is empty, a message that is not the multiproof container
/// form, and `multi_codec::Error::TrailingData` for an input that
/// continues after the multisig.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Vlad, Error> {
    let (vlad, rest) = Vlad::try_decode_from(bytes)?;
    if !rest.is_empty() {
        return Err(reject_trailing(bytes, rest));
    }
    Ok(vlad)
}

/// the trailing-byte rejection the exact-slice decodes run: the byte count
/// the multisig consumed and the count that remained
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

/// The multiformats bytes of a borrowed `Vlad` without cloning the
/// multisig bytes
impl From<&Vlad> for Vec<u8> {
    fn from(vlad: &Vlad) -> Self {
        let mut v = Self::default();
        // add the sigil
        let sigil_bytes: Self = vlad.codec().into();
        v.extend_from_slice(&sigil_bytes);
        // add the multisig
        let ms_bytes: Self = vlad.multisig().into();
        v.extend_from_slice(&ms_bytes);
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
/// trailing bytes behind the multisig rejects with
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
/// the null sentinel it rejects, the attribute set of the combined
/// signature, the
/// combined signature, and the container form — and stays permissive
/// about the signature codec: under the `pqc`
/// feature a VLAD whose signature rides a codec the allowlist refuses
/// still decodes, and [`Vlad::validate`] rejects it.
impl<'a> TryDecodeFrom<'a> for Vlad {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != crate::vlad::SIGIL {
            return Err(VladError::MissingSigil.into());
        }
        // decode the multisig
        let (ms, ptr) = multi_sig::Multisig::try_decode_from(ptr)?;
        let vlad = Self(ms);
        // validate the structural rules: the null sentinel rejects here
        vlad.check_structure()?;
        Ok((vlad, ptr))
    }
}

impl Vlad {
    /// Decode the wire form of a Vlad and let the null sentinel through
    ///
    /// The strict decode of a [`Vlad`] rejects the null sentinel: a null
    /// value is not a vlad somebody signed, and the places that read
    /// untrusted wire must not see the sentinel as one. The producers who
    /// mint the sentinel for a placeholder slot are the exception, and
    /// this function is their path: it decodes the same wire form the
    /// strict decode reads and returns the sentinel where the strict
    /// decode rejects it.
    ///
    /// The function never skips the checks of a value with content: a
    /// vlad whose signature decodes runs the structural checks the strict
    /// decode runs — the attribute set of the combined signature, the
    /// combined signature, and the container form — and a wire form that
    /// fails one rejects the same way. Only the null sentinel passes
    /// without the checks, because no check applies to it and the strict
    /// decode rejects it before any check would run.
    ///
    /// The stream semantics of the [`multi_trait::TryDecodeFrom`] form:
    /// the function returns the vlad and the bytes behind it, so a caller
    /// that reads a stream of values keeps its position.
    ///
    /// # Errors
    ///
    /// Returns the strict decode's rejections for every value with
    /// content: a missing or foreign sigil, a multisig that does not
    /// decode, an attribute outside the combined set, a combined signature
    /// whose message is empty, and a message that is not the multiproof
    /// container form. The null sentinel passes and the checks never run,
    /// so no structural rejection arrives for it.
    pub fn try_decode_allow_null(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != crate::vlad::SIGIL {
            return Err(VladError::MissingSigil.into());
        }
        // decode the multisig
        let (ms, ptr) = multi_sig::Multisig::try_decode_from(ptr)?;
        let vlad = Self(ms);
        if vlad.is_null() {
            // the sentinel decodes: no structural check applies to it
            return Ok((vlad, ptr));
        }
        // validate the structural rules of the content vlad
        vlad.check_structure()?;
        Ok((vlad, ptr))
    }
}

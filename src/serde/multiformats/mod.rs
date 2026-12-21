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
//! With the `serde` feature, the binary serde form of a `Vlad` is these
//! bytes, strict about trailing bytes.

use crate::{Error, Vlad, VladError};
use multi_codec::Codec;
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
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
/// more values behind one Vlad keeps using the [`TryDecodeFrom`] form,
/// which returns the remaining bytes.
///
/// # Errors
///
/// Returns the errors of the [`TryDecodeFrom`] decode of a Vlad: a missing
/// or foreign sigil, a multisig that does not decode, a combined signature
/// whose message is empty, a message that is not the multiproof container
/// form, and `multi_codec::Error::TrailingData` for an input that
/// continues after the multisig.
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Vlad, Error> {
    let (vlad, rest) = Vlad::try_decode_from(bytes)?;
    if !rest.is_empty() {
        return Err(Error::Multicodec(multi_codec::Error::TrailingData {
            consumed: bytes.len() - rest.len(),
            remaining: rest.len(),
        }));
    }
    Ok(vlad)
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

/// Try to deserialize a Vlad from the multiformats bytes at the start of
/// `bytes`
///
/// This impl does not reject bytes behind one Vlad: it decodes the first
/// value and drops the rest. One serialized value of the serde form is
/// exactly one Vlad, so the binary serde form rejects trailing bytes
/// through its own `from_wire` decode instead. Callers parsing a stream
/// that may carry more values behind one Vlad keep this `TryFrom` form,
/// which decodes the first value and ignores the rest.
impl<'a> TryFrom<&'a [u8]> for Vlad {
    type Error = Error;

    fn try_from(s: &'a [u8]) -> Result<Self, Self::Error> {
        let (vlad, _) = Self::try_decode_from(s)?;
        Ok(vlad)
    }
}

/// Try to deserialize a Vlad from a byte slice and also return the
/// position in the byte slice after the value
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
        // validate combined + container form
        vlad.validate()?;
        Ok((vlad, ptr))
    }
}

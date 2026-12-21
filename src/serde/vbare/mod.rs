// SPDX-License-Identifier: Apache-2.0
//! The sealed VBARE wire form of [`crate::Vlad`]
//!
//! Present only with the `vbare` feature. One sealed message is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE body
//! that the schema of [`generated`] writes for the value. The schema sits
//! at `v1.bare` alone, so one header carries the form.
//!
//! The BARE body of the schema carries one `data`: the sealed message of
//! the nested [`Multisig`], with the version header of the multisig schema
//! as its first two bytes. One sealed byte string therefore carries two
//! version headers: the [`VladVersioned`] header at the start, and the
//! header of the nested multisig behind its length varint.
//!
//! The [`VbareValue`] trait gives the `Vlad` its sealed form:
//! [`seal`](VbareValue::seal) writes the bytes of [`SCHEMA_VERSION`] and
//! the body, and [`open`](VbareValue::open) reads them back. The
//! signature of the `Vlad` covers the message of the nested multisig in
//! both wire forms: the body of the sealed multisig carries the same
//! message bytes the multiformats form writes, so the signature covers the
//! same bytes in the decode round trip of each form.
//!
//! # Examples
//!
//! Sealing a `Vlad`: the body is the length varuint of the `data` and the
//! sealed multisig, whose version header sits at the fourth and fifth
//! byte of the sealed message.
//!
//! ```
//! use multi_key::EncodedMultikey;
//! use multi_sig::Multisig;
//! use multi_trait::Null;
//! use multi_util::serde::vbare::VbareValue;
//! use multi_vlad::Builder;
//!
//! let vlad = multi_vlad::Vlad::null();
//! // the outer schema version header, then the length varuint of the
//! // `data` and the `data` itself: the sealed null multisig, with its own
//! // version header at the start
//! assert_eq!(vlad.seal()[..2], [0x01, 0x00]);
//! let opened = <multi_vlad::Vlad as VbareValue>::open(&vlad.seal()).unwrap();
//! assert_eq!(opened, vlad);
//! ```

use ::vbare::{Bytes, Encode};
use multi_sig::Multisig;

use crate::Vlad;

/// The schema modules the build script writes into `OUT_DIR`, one module per
/// schema folder and version.
///
/// This one module carries an approved deviation from the crate lint rules:
/// the generated code carries no item documents, carries the `unsafe impl`
/// of the `Wire` trait of the runtime, and clippy flags parts of it, so the
/// allow list is scoped to it.
#[allow(unsafe_code, missing_docs, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema module of the `vlad` folder: the struct of the
/// sealed multisig bytes
pub use generated::vlad_v1;

/// The `WireError` of the sealed VBARE form, from the `vbare` runtime of
/// `multi-util`: the same type every sealed form of the family opens with
pub use ::multi_util::serde::vbare::WireError;

/// The versioned envelope of the `vlad` schema
pub mod versioned;
pub use versioned::VladVersioned;

/// The versioned-framing trait of the `vbare` runtime, re-exported because
/// the envelope methods on [`VladVersioned`] come from it
pub use ::vbare::Versioned;

/// The sealed-form value trait, re-exported because the `seal` and `open`
/// methods of [`Vlad`] come from it
pub use ::multi_util::serde::vbare::VbareValue;

/// The schema version of the sealed form: the `v1.bare` schema of the
/// `vlad` folder
///
/// `seal` writes this version as a little-endian `u16`, and `open` rejects
/// every other version, then opens the nested multisig with the newest
/// version of the multisig schema.
pub const SCHEMA_VERSION: u16 = VladVersioned::LATEST;

/// The sealed bytes of `value`: the schema version, then the BARE body, as
/// the binary serde form writes them
#[cfg(feature = "serde")]
pub(crate) fn to_wire(value: &Vlad) -> Vec<u8> {
    VbareValue::seal(value)
}

/// The `Vlad` of one sealed message, exactly as the binary serde form
/// reads it
///
/// # Errors
///
/// Returns the errors of [`VbareValue::open`].
#[cfg(feature = "serde")]
pub(crate) fn from_wire(bytes: &[u8]) -> Result<Vlad, crate::Error> {
    VbareValue::open(bytes).map_err(crate::Error::Wire)
}

/// Opens the sealed VBARE bytes of a `Vlad`
///
/// # Errors
///
/// Returns [`WireError`] when the bytes break the framing rules: a
/// truncated input, trailing bytes, a varint that is not in its shortest
/// form, a varint above 64 bits, an unsupported version, or a nested
/// multisig that does not open, and the rejection of the crate rules: a
/// multisig whose message is empty, and a message that is not the
/// multiproof container form.
fn open_sealed(bytes: &[u8]) -> Result<Vlad, ::multi_util::serde::vbare::WireError> {
    let body = VladVersioned::decode(Bytes::copy_from_slice(bytes))?;
    // The `data` of the body carries the sealed message of the nested
    // multisig, which opens through its own version header. The nested
    // multisig carries the same `WireError`, so its rejection pass
    // through.
    let multisig = Multisig::open(body.multisig.as_ref())?;
    let vlad = Vlad(multisig);
    // the combined-signature and container-form rules of the crate run in
    // the sealed form the way they run in the multiformats form
    vlad.validate().map_err(|error| {
        ::multi_util::serde::vbare::WireError::Decode(::vbare::DecodeError::conversion(
            anyhow::anyhow!("the vlad does not validate: {error}"),
        ))
    })?;
    Ok(vlad)
}

impl VbareValue for Vlad {
    /// The sealed VBARE bytes of the `Vlad`
    ///
    /// The bytes are the schema version as a little-endian `u16`, and then
    /// the BARE body: the `data` of the sealed message of the nested
    /// multisig, which carries the version header of the multisig schema
    /// and the body the multisig schema writes. The multisig rides as
    /// BARE `data` that holds the sealed message of the nested type, so a
    /// signature made over the multisig message verifies over the same
    /// message bytes after a decode round trip of either wire form.
    ///
    /// ```
    /// use multi_trait::Null;
    /// use multi_util::serde::vbare::VbareValue;
    /// use multi_vlad::Vlad;
    ///
    /// let vlad = Vlad::null();
    /// // the `data` of the body carries the sealed message of the nested
    /// // multisig: the version header of the multisig schema sits at the
    /// // start of that `data`
    /// let ms_sealed = vlad.multisig().seal();
    /// let sealed = vlad.seal();
    /// assert_eq!(&sealed[..2], &[0x01, 0x00]);
    /// assert_eq!(&sealed[3..3 + ms_sealed.len()], ms_sealed.as_slice());
    /// assert_eq!(&ms_sealed[..2], &[0x01, 0x00]);
    /// ```
    fn seal(&self) -> Vec<u8> {
        // The multisig rides as BARE `data` that holds the sealed message
        // of the nested type, with its own version header
        let sealed_multisig = self.0.seal();
        let body = vlad_v1::Vlad {
            multisig: Bytes::copy_from_slice(&sealed_multisig),
        };
        let mut sealed = Vec::with_capacity(VladVersioned::sealed_len(&body));
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        // The BARE body of a `Vlad` cannot fail to encode, so the seal at
        // the newest schema version cannot fail with it.
        body.encode(&mut sealed);
        sealed
    }

    /// Opens the sealed VBARE bytes of a `Vlad`
    ///
    /// # Errors
    ///
    /// Returns every rejection of the sealed framing: a truncated header,
    /// a version the framing does not support, trailing bytes, a varint
    /// that is not in its shortest form, a varint above 64 bits, a
    /// truncated nested multisig, and the rejection of the crate rules: a
    /// nested multisig whose message is empty, and a message that is not
    /// the multiproof container form.
    fn open(bytes: &[u8]) -> Result<Self, WireError> {
        open_sealed(bytes)
    }
}

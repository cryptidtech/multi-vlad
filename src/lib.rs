// SPDX-License-Identifier: Apache-2.0
//! # multi-vlad
//!
//! Verifiable Long-Lived Address (VLAD) implementation: a combined `Multisig`
//! whose message holds a multiproof container and whose signature is
//! over that container, signed by an ephemeral key pair.
//!
//! ## Overview
//!
//! This crate contains only the `Vlad` half of the former `bs-multicid`
//! workspace crate. The `Cid` half lives in the standalone `multi-cid` crate.
//! The split lets a downstream crate depend on only the type it needs:
//! `multi-vlad` depends on `multi-key` and `multi-sig` but not on `multi-hash`,
//! which was only required by `Cid`.
//!
//! ## The Two Wire Forms
//!
//! The crate carries the two wire forms of the family, as multi-codec 4.1,
//! multi-util 3.0, multi-hash 5.0, multi-sig 4.0, and multi-key 4.0 do:
//!
//! - The `multiformats` feature gives the multiformats bytes of a `Vlad`
//!   (the Vlad sigil varuint, then the multiformats bytes of the combined
//!   multisig) in `serde::multiformats`, with the `EncodeInto` byte
//!   conversions and `TryDecodeFrom`.
//! - The `vbare` feature gives the sealed VBARE message of the
//!   `schemas/vbare/vlad/v1.bare` schema in `serde::vbare`: `Vlad::seal`
//!   and `Vlad::open`. The body of the schema carries one BARE `data`,
//!   and that `data` carries the sealed message of the nested
//!   `Multisig`, with the version header of the multisig schema, so one
//!   sealed byte string carries two version headers: the envelope header
//!   of the VLAD schema, and the header of the nested multisig.
//!
//! The `serde` feature takes exactly one wire form, so a build with
//! `serde` and none or both of `multiformats` and `vbare` does not
//! compile.
//!
//! ## The `Vlad(Multisig)` Construction
//!
//! A `Vlad` is a newtype over a combined `Multisig`. The `Multisig` message
//! field holds a multiproof container: the container opens with the
//! `multiproof-evidence` sigil (`0xd04001`), carries the container version
//! tag `66` in its two-field header, and frames the
//! container body the producer writes behind the header. The
//! header-only container encodes as the five octets
//! `81 80 c1 06 42`. The signature is over the container bytes, signed
//! by an ephemeral key pair. The `Vlad` validates that the inner `Multisig`
//! is combined (non-empty message) and that the message carries the
//! container form. The form check reads the container sigil and the
//! version tag only; the purpose, the family, the public
//! values, and the transcript are the business of whoever produces the
//! container and of the executor that runs it.
//!
//! The `Vlad` message signs the bytes of the active form: the signature
//! covers the message bytes the encoder of the build's one wire form
//! carries. In a build with both forms the message bytes ride unchanged in
//! both outer wires (the body of the sealed multisig carries the same
//! message bytes the multiformats form writes), so the signature covers
//! the same bytes in the decode round trip of each form, and the same
//! `Vlad` value carries the same bytes in one form in every build that has
//! that form. A caller that writes a signature over one form's message
//! bytes cannot read that signature through the other form's message
//! bytes: each form's bytes verify over their own decode round trip.
//!
//! The goal is to avoid the anti-pattern of using public keys as identifiers.
//! Public keys are subject to compromise and rotation, so identifiers derived
//! from key material become invalid when keys change. A `Vlad` replaces the
//! public-key identifier with a random identifier (the signature bytes) plus
//! a cryptographic commitment to a validation function (the signed
//! multiproof container).
//!
//! ## Plog Verification Flow
//!
//! A provenance log (`Log`) uses the Vlad's message as its first lock. The
//! verification flow is:
//!
//! 1. Call [`Vlad::message`] to extract the multiproof container
//!    bytes.
//! 2. The plog builder seeds the log's first lock from `vlad.message()`.
//! 3. Call [`Vlad::verify`] to check the signature over the container against
//!    the signing key. This proves the VLAD was created by someone who held
//!    the ephemeral private key.
//! 4. Call [`Vlad::validate`] to confirm the inner Multisig is combined and
//!    the message is the container form.
//! 5. The plog `Log::verify()` run evaluates the lock containers' transcripts
//!    to authorize the genesis entry.
//!
//! ## Quick Start
//!
//! ```rust
//! use multi_vlad::Builder;
//! use multi_key::EncodedMultikey;
//!
//! let mk = EncodedMultikey::try_from(
//!     "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04"
//! ).unwrap().to_inner();
//! // a multiproof container: the header the form check reads,
//! // then the container body
//! let msg = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);
//!
//! let vlad = Builder::default()
//!     .with_signing_key(&mk)
//!     .with_message(&msg)
//!     .try_build()
//!     .unwrap();
//!
//! // validate structure: combined sig + container form
//! vlad.validate().unwrap();
//! // extract the multiproof container
//! assert_eq!(vlad.message(), &msg[..]);
//! // verify the signature over the container against the signing key
//! vlad.verify(&mk).unwrap();
//! ```
//!
//! ## Features
//!
//! - **`std`** (default): Standard library support, forwarded to the family
//!   dependencies. The `vbare` feature turns it on.
//! - **`serde`** (default): Enables plain serde serialization for `Vlad`. The
//!   traits need exactly one wire form: a build with `serde` and none or both
//!   of `multiformats` and `vbare` does not compile.
//! - **`multiformats`** (default): The multiformats wire form in
//!   `serde::multiformats`, including the `EncodeInto` byte conversions and
//!   `TryDecodeFrom`.
//! - **`vbare`**: The sealed VBARE wire form in `serde::vbare`: `Vlad::seal`
//!   and `Vlad::open` through the `multi-util` `VbareValue` trait, the
//!   `VladVersioned` envelope of the `vlad/v1.bare` schema, the
//!   `SCHEMA_VERSION` constant, and `WireError`. It turns on `std`. Turn off
//!   the default features of the family crates and enable their `vbare`
//!   feature, the way this feature forwards it here.
//! - **`deprecated`**, **`legacy_chacha20_fallback`**, **`wasm`**: Names the
//!   shared family CI workflow test step carries. No code of this crate
//!   gates on them yet.

#![warn(missing_docs)]
#![deny(
    trivial_casts,
    trivial_numeric_casts,
    unused_import_braces,
    unused_qualifications
)]
// Pedantic/nursery/cargo lints are enabled in `[lints.clippy]` in Cargo.toml.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_long_first_doc_paragraph
)]

/// Errors produced by this library
pub mod error;
pub use error::{Error, VladError};

/// Vlad content identifier types
pub mod vlad;
pub use vlad::{
    Builder, CONTAINER_SIGIL, CONTAINER_VERSION, EncodedVlad, Vlad, container,
    try_build_genesis_ceremony,
};

/// The wire forms and the serde traits of the crate
pub mod serde;

/// Commonly used items
///
/// ```
/// use multi_vlad::prelude::*;
/// use multi_trait::Null;
///
/// let _ = Vlad::null();
/// ```
pub mod prelude {
    pub use super::*;
    /// re-exports
    pub use multi_base::Base;
    pub use multi_codec::Codec;
}

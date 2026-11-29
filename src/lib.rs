// SPDX-License-Identifier: Apache-2.0
//! # multi-vlad
//!
//! Verifiable Long-Lived Address (VLAD) implementation: a combined `Multisig`
//! whose message holds a verifier multiproof container and whose signature is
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
//! ## The `Vlad(Multisig)` Construction
//!
//! A `Vlad` is a newtype over a combined `Multisig`. The `Multisig` message
//! field holds a verifier multiproof container: the container opens with the
//! `multiproof-evidence` sigil (`0xd04001`), carries the container version
//! tag `64` and the verifier role id `0` in its header, and frames the
//! encoded verifier program the provenance-log executor consumes as its
//! family payload. The canonical empty-payload verifier container encodes as
//! the eleven octets `81 80 c1 06 40 00 00 00 00 00 00`. The signature is
//! over the container bytes, signed by an ephemeral key pair. The `Vlad`
//! validates that the inner `Multisig` is combined (non-empty message) and
//! that the message carries the verifier container form. The form check
//! reads the container sigil, the version tag, and the role id only; the
//! family, the purpose, the comment, the attribute table, and the framed
//! payload are the business of whoever produces the container and of the
//! executor that runs it.
//!
//! The goal is to avoid the anti-pattern of using public keys as identifiers.
//! Public keys are subject to compromise and rotation, so identifiers derived
//! from key material become invalid when keys change. A `Vlad` replaces the
//! public-key identifier with a random identifier (the signature bytes) plus
//! a cryptographic commitment to a validation function (the signed verifier
//! container).
//!
//! ## Plog Verification Flow
//!
//! A provenance log (`Log`) uses the Vlad's message as its first lock. The
//! verification flow is:
//!
//! 1. Call [`Vlad::message`] to extract the verifier multiproof container
//!    bytes.
//! 2. The plog builder seeds the log's first lock from `vlad.message()`.
//! 3. Call [`Vlad::verify`] to check the signature over the container against
//!    the signing key. This proves the VLAD was created by someone who held
//!    the ephemeral private key.
//! 4. Call [`Vlad::validate`] to confirm the inner Multisig is combined and
//!    the message is the verifier container form.
//! 5. The plog `Log::verify()` iterator runs the lock containers through the
//!    multi-proof executor to authorize the genesis entry.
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
//! // a minimal verifier multiproof container: the header the form check
//! // reads, then the encoded verifier program as the framed payload
//! let msg = multi_vlad::verifier_container(&[0x0a, 0x0b, 0x0c]);
//!
//! let vlad = Builder::default()
//!     .with_signing_key(&mk)
//!     .with_message(&msg)
//!     .try_build()
//!     .unwrap();
//!
//! // validate structure: combined sig + container form
//! vlad.validate().unwrap();
//! // extract the verifier multiproof container
//! assert_eq!(vlad.message(), &msg[..]);
//! // verify the signature over the container against the signing key
//! vlad.verify(&mk).unwrap();
//! ```
//!
//! ## Features
//!
//! - **`serde`** (default): Enables plain serde serialization for `Vlad`.
//! - **`xmss`** (default): Enables XMSS post-quantum signature support via `multi-key`.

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
    try_build_genesis_ceremony, verifier_container, Builder, EncodedVlad, Vlad, CONTAINER_SIGIL,
    CONTAINER_VERSION, VERIFIER_ROLE,
};

/// Serde serialization for Vlad
#[cfg(feature = "serde")]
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

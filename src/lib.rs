// SPDX-License-Identifier: Apache-2.0
//! # multi-vlad
//!
//! Verifiable Long-Lived Address (VLAD) implementation: a multiproof
//! container and the digest of the combined identity commit an ephemeral
//! key pair signed over that container.
//!
//! ## Overview
//!
//! This crate contains only the `Vlad` half of the former `bs-multicid`
//! workspace crate. The `Cid` half lives in the standalone `multi-cid` crate.
//! The split lets a downstream crate depend on only the type it needs:
//! `multi-vlad` depends on `multi-key` and `multi-sig` for the commit it
//! names, and on `multi-hash` for the digest of that commit.
//!
//! ## The `Vlad` Construction
//!
//! A `Vlad` carries two fields: the container message and the commit
//! digest. The message holds a multiproof container: the container opens with the
//! `multiproof-evidence` sigil (`0xd04001`), carries the container version
//! tag `66` in its two-field header, and frames the
//! container body the producer writes behind the header. The
//! header-only container encodes as the five octets
//! `81 80 c1 06 42`. The commit digest is the multihash of the canonical
//! bytes of the combined `Multisig` an ephemeral key pair signed over the
//! container bytes. The `Vlad` validates that the message carries the
//! container form and that the digest rides one codec of
//! [`COMMIT_DIGEST_CODECS`] at 64 octets — so a VLAD is canonical given its
//! codec — and [`Vlad::check_commit`] binds a commit to the VLAD: the commit
//! embeds the message and hashes to the digest. [`Vlad::verify`] takes the
//! public key or the private key, because a published log carries the
//! public key alone. The form check reads the container sigil and the
//! version tag only; the purpose, the family, the public
//! values, and the transcript are the business of whoever produces the
//! container and of the executor that runs it.
//!
//! The goal is to avoid the anti-pattern of using public keys as identifiers.
//! Public keys are subject to compromise and rotation, so identifiers derived
//! from key material become invalid when keys change. A `Vlad` replaces the
//! public-key identifier with a random identifier (the digest of the
//! signature) plus a cryptographic commitment to a validation function (the
//! signed multiproof container).
//!
//! The commit rides beside the record that verifies it, not in the VLAD:
//! a one-time Lamport signature runs to tens of kilobytes, and the VLAD is
//! the identifier every entry, peer id, and record names. A VLAD over the
//! 148-octet genesis lock of provenance-log is 218 octets.
//!
//! ## Plog Verification Flow
//!
//! A provenance log (`Log`) uses the Vlad's message as its first lock. The
//! verification flow is:
//!
//! 1. Call [`Vlad::message`] to extract the multiproof container
//!    bytes.
//! 2. The plog builder seeds the log's first lock from `vlad.message()`.
//! 3. Call [`Vlad::check_commit`] to bind the commit the genesis record
//!    carries to the VLAD, and [`Vlad::verify`] to check the commit's
//!    signature over the container against the signing key. This proves
//!    the VLAD was created by someone who held the ephemeral private key.
//! 4. Call [`Vlad::validate`] to confirm the message is the container form
//!    and the digest carries 64 octets.
//! 5. The plog `Log::verify()` run evaluates the lock containers' transcripts
//!    to authorize the genesis entry.
//!
//! ## Quick Start
//!
//! ```rust
//! # #[cfg(not(feature = "pqc"))] {
//! use multi_vlad::{Builder, Minted};
//! use multi_key::EncodedMultikey;
//!
//! let mk = EncodedMultikey::try_from(
//!     "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04"
//! ).unwrap().to_inner();
//! // a multiproof container: the header the form check reads,
//! // then the container body
//! let msg = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);
//!
//! let Minted { vlad, commit } = Builder::default()
//!     .with_signing_key(&mk)
//!     .with_message(&msg)
//!     .try_build()
//!     .unwrap();
//!
//! // validate structure: container form + digest length
//! vlad.validate().unwrap();
//! // extract the multiproof container
//! assert_eq!(vlad.message(), &msg[..]);
//! // bind the commit, and verify its signature over the container
//! // against the signing key
//! vlad.check_commit(&commit).unwrap();
//! vlad.verify(&commit, &mk).unwrap();
//! # }
//! ```
//!
//! ## Features
//!
//! - **`std`** (default): Standard library support, forwarded to the family
//!   dependencies.
//! - **`serde`** (default): Enables plain serde serialization for `Vlad`. The
//!   feature enables `multiformats`.
//! - **`multiformats`** (default): The multiformats wire form in
//!   `serde::multiformats`, including the `EncodeInto` byte conversions and
//!   `TryDecodeFrom`.
//! - **`pqc`**: The post-quantum gate: with the profile on, `Vlad::check_commit`,
//!   `Vlad::verify`, and the builder accept only the merkle-Lamport keys and
//!   the depth-1 signatures of the 384-bit and 512-bit hash rows.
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
    Builder, COMMIT_DIGEST_CODECS, COMMIT_DIGEST_LEN, CONTAINER_SIGIL, CONTAINER_VERSION,
    DEFAULT_COMMIT_CODEC, EncodedVlad, MAX_MESSAGE_LEN, Minted, Vlad, commit_digest, container,
    try_build_genesis_ceremony,
};

/// The content identifier of a [`Vlad`]: the return type of [`Vlad::cid`]
pub use multi_cid::Cid;

/// The wire form and the serde traits of the crate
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

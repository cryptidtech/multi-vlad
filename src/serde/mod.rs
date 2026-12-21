// SPDX-License-Identifier: Apache-2.0
//! The wire form and the serde traits of [`crate::Vlad`]
//!
//! The wire form lives in its own module, behind its own feature:
//! `multiformats` (the `multiformats` feature) carries the multiformats
//! outer wire of a `Vlad` (the sigil varuint, then the multiformats bytes
//! of the combined multisig), and with it the `multi-trait` byte
//! conversions of the type.
//!
//! Binary formats carry the bytes of the multiformats wire, and
//! human-readable formats carry the name-readable struct of the type.

/// The multiformats wire forms
#[cfg(feature = "multiformats")]
pub mod multiformats;

#[cfg(feature = "serde")]
use self::multiformats as wire;

#[cfg(feature = "serde")]
mod de;

#[cfg(feature = "serde")]
mod ser;

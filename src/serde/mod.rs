// SPDX-License-Identifier: Apache-2.0
//! The wire forms and the serde traits of [`crate::Vlad`]
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the multiformats outer
//!   wire of a `Vlad` (the sigil varuint, then the multiformats bytes of
//!   the combined multisig), and with it the `multi-trait` byte
//!   conversions of the type.
//! - `vbare` (the `vbare` feature): the sealed VBARE outer wire of a
//!   `Vlad`, with `Vlad::seal` and `Vlad::open`.
//!
//! A build with `multiformats` and `vbare` together carries both wire
//! forms, but it carries no `serde` form: the `Serialize` and
//! `Deserialize` impls (the `serde` feature) need exactly one wire form,
//! so a build with `serde` and neither or both of `multiformats` and
//! `vbare` does not compile.
//!
//! The signature of a `Vlad` covers the message of the combined multisig
//! in both forms: the multisig rides as BARE `data` that carries the
//! sealed multisig message, whose body carries the same message bytes the
//! multiformats form writes, so the signature covers the same bytes in the
//! decode round trip of each form.
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables, and human-readable formats carry the name-readable struct of
//! the type.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

/// The multiformats wire forms
#[cfg(feature = "multiformats")]
pub mod multiformats;

/// The sealed VBARE wire forms
#[cfg(feature = "vbare")]
pub mod vbare;

#[cfg(all(feature = "serde", feature = "multiformats", not(feature = "vbare")))]
use self::multiformats as wire;

#[cfg(all(feature = "serde", feature = "vbare", not(feature = "multiformats")))]
use self::vbare as wire;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;

// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impl of [`crate::Vlad`]
//!
//! Binary formats carry the bytes of the one wire form that the build
//! enables: the multiformats bytes under the `multiformats` feature, and
//! the sealed VBARE message under the `vbare` feature. The human-readable
//! forms carry the name-readable struct of the type.

use crate::Vlad;
use serde::ser::{self, SerializeStruct};

/// Serialize instance of [`crate::Vlad`]
impl ser::Serialize for Vlad {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct(crate::vlad::SIGIL.as_str(), 1)?;
            ss.serialize_field("multisig", &self.0)?;
            ss.end()
        } else {
            let v = super::wire::to_wire(self);
            serializer.serialize_bytes(v.as_slice())
        }
    }
}

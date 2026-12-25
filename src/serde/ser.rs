// SPDX-License-Identifier: Apache-2.0
//! The serde `Serialize` impl of [`crate::Vlad`]
//!
//! Binary formats carry the multiformats wire bytes: the sigil varuint,
//! the length-prefixed container message, and the multiformats bytes of
//! the commit digest. The human-readable forms carry the name-readable
//! struct of the type: the `message` as a multibase string and the
//! `commit` as the readable multihash.

use crate::Vlad;
use multi_util::{EncodingInfo, Varbytes};
use serde::ser::{self, SerializeStruct};

/// Serialize instance of [`crate::Vlad`]
impl ser::Serialize for Vlad {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let message = Varbytes::encoded_new(self.encoding(), self.message.clone())
                .map_err(ser::Error::custom)?;
            let mut ss = serializer.serialize_struct(crate::vlad::SIGIL.as_str(), 2)?;
            ss.serialize_field("message", &message)?;
            ss.serialize_field("commit", &self.commit)?;
            ss.end()
        } else {
            let v = super::wire::to_wire(self);
            serializer.serialize_bytes(v.as_slice())
        }
    }
}

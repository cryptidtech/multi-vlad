// SPDX-License-Identifier: Apache-2.0
//! The serde `Deserialize` impl of [`crate::Vlad`]
//!
//! Binary formats carry the multiformats wire bytes: the sigil varuint,
//! the length-prefixed container message, and the multiformats bytes of
//! the commit digest. The human-readable forms carry the name-readable
//! struct of the type: the `message` as a multibase string and the
//! `commit` as the readable multihash.

use crate::Vlad;
use core::fmt;
use multi_hash::Multihash;
use multi_util::EncodedVarbytes;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

/// Deserialize instance of [`crate::Vlad`]
impl<'de> Deserialize<'de> for Vlad {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["message", "commit"];

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Message,
            Commit,
        }

        struct VladVisitor;

        impl<'de> Visitor<'de> for VladVisitor {
            type Value = Vlad;

            fn expecting(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
                write!(fmt, "struct Vlad")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Vlad, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut message: Option<Vec<u8>> = None;
                let mut commit: Option<Multihash> = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Message => {
                            if message.is_some() {
                                return Err(Error::duplicate_field("message"));
                            }
                            let encoded: EncodedVarbytes = map.next_value()?;
                            message = Some(encoded.to_inner().to_inner());
                        }
                        Field::Commit => {
                            if commit.is_some() {
                                return Err(Error::duplicate_field("commit"));
                            }
                            commit = Some(map.next_value()?);
                        }
                    }
                }
                let message = message.ok_or_else(|| Error::missing_field("message"))?;
                let commit = commit.ok_or_else(|| Error::missing_field("commit"))?;
                let vlad = Vlad::new(&message, commit);
                // the readable form carries the structural rules the
                // decode shares: the null sentinel, the container form,
                // and the digest length. `Vlad::check_commit` runs the
                // `pqc` allowlist over the commit, so the parse of a vlad
                // whose commit rides a codec the profile refuses stays
                // permissive.
                vlad.check_structure()
                    .map_err(|e| Error::custom(e.to_string()))?;
                Ok(vlad)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_struct(crate::vlad::SIGIL.as_str(), FIELDS, VladVisitor)
        } else {
            // `deserialize_byte_buf` with a visitor that accepts both borrowed
            // and owned bytes works with `serde_test` (BorrowedBytes) and
            // reader-based decoders (owned) alike, such as `postcard`. Both
            // paths decode straight from the input bytes of the one wire
            // form of the build.
            struct ByteBufVisitor;

            impl Visitor<'_> for ByteBufVisitor {
                type Value = Vlad;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte buffer")
                }

                fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    super::wire::from_wire(v).map_err(|e| E::custom(e.to_string()))
                }

                fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    self.visit_bytes(v.as_slice())
                }
            }

            deserializer.deserialize_byte_buf(ByteBufVisitor)
        }
    }
}

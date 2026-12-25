// SPDX-License-Identifier: Apache-2.0
//! Build a `Vlad` using an XMSS-SHA2_10_256 post-quantum ephemeral key pair.
//!
//! A Vlad is created by signing a multiproof container with an
//! ephemeral
//! key pair. In a real deployment the same ephemeral key is later used to sign
//! the first provenance-log entry, so the key must be usable for at least two
//! signatures. XMSS is a stateful hash-based signature scheme: each private key
//! can sign a bounded number of messages (2^h for height h). XMSS-SHA2_10_256
//! (h=10) can sign up to 1024 messages per key, which is sufficient for the
//! Vlad plus its first plog entry.
//!
//! A stateful key signs a Vlad only through the stateful path: the builder
//! carries the leaf state back to the caller through `try_build_advance`,
//! whose advanced key the caller persists. The stateless `try_build` rejects
//! a stateful key codec with `VladError::StatefulKey` before any sign call.
//!
//! One-time Lamport keys cannot be used for a Vlad, which requires at least
//! two signatures from the same ephemeral key. Merkle-tree Lamport
//! (`lamport-merkle-blake3-256`) can: its depth-1 tree holds exactly two
//! one-time leaves. See the `lamport_merkle` example.
//!
//! See the `ed25519` example for an equivalent with Ed25519.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey};
use multi_util::CodecInfo;
use multi_vlad::{Builder, Minted, Vlad};

fn main() {
    // 1. Generate a random XMSS-SHA2_10_256 signing key (the ephemeral key pair).
    //    h=10 yields 2^10 = 1024 usable signatures — enough for the Vlad plus
    //    subsequent plog entries signed by the same ephemeral key.
    let mut rng = rand::rng();
    let mk: Multikey = MkBuilder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();

    // 2. Frame a multiproof container: the header the form check
    //    reads, then the container body. A real container is produced by the
    //    log's policy path; the body here stands in for the container
    //    content the producer writes.
    let container = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);

    // 3. Build the Vlad: sign the container with the ephemeral XMSS key
    //    (combined=true). XMSS is a stateful scheme, so the build goes
    //    through the stateful path: `try_build` refuses a stateful key
    //    codec with `VladError::StatefulKey`, and this call consumes leaf 0
    //    and returns the advanced key state the caller must persist, beside
    //    the Vlad and the commit the Vlad names.
    let (Minted { vlad, commit }, advanced): (Minted, Multikey) = Builder::default()
        .with_signing_key(&mk)
        .with_message(&container)
        .try_build_advance()
        .unwrap();

    // 4. Validate the Vlad structure: container form + digest length.
    vlad.validate().unwrap();

    // 5. Extract the multiproof container.
    assert_eq!(vlad.message(), &container[..]);

    // 6. Verify the commit over the container against the signing key.
    //    The advanced key verifies the same tree root, so it verifies the
    //    vlad too: the caller must persist it for the next signature.
    vlad.verify(&commit, &mk).unwrap();
    vlad.verify(&commit, &advanced).unwrap();

    // 7. Round-trip through the multiformats bytes.
    #[cfg(feature = "multiformats")]
    {
        let bytes: Vec<u8> = vlad.clone().into();
        let decoded = Vlad::try_from(&bytes[..]).unwrap();
        assert_eq!(vlad, decoded);
        decoded.verify(&commit, &mk).unwrap();
        println!("  vlad bytes:   {}", bytes.len());
        println!("  commit bytes: {}", Vec::<u8>::from(&commit).len());
    }

    println!("XMSS-SHA2_10_256 Vlad built and verified successfully");
    println!("  codec:       {:?}", vlad.codec());
    println!("  container bytes:  {}", vlad.message().len());
    // the advanced state consumed leaf 0 of the XMSS pool. In a real
    // deployment it is persisted here: the same leaf must never sign
    // twice, and `VladError::StatefulKey` keeps the stateless path from
    // signing an XMSS key.
}

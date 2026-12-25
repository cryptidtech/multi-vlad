// SPDX-License-Identifier: Apache-2.0
//! Build a `Vlad` using an Ed25519 ephemeral key pair.
//!
//! This example generates a random Ed25519 multikey, frames a minimal
//! multiproof container, builds a Vlad and its commit, and verifies them.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey};
use multi_util::CodecInfo;
use multi_vlad::{Builder, Minted, Vlad};

fn main() {
    // 1. Generate a random Ed25519 signing key (the ephemeral key pair).
    let mut rng = rand::rng();
    let mk: Multikey = MkBuilder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
        .unwrap()
        .try_build()
        .unwrap();

    // 2. Frame a multiproof container: the header the form check
    //    reads, then the container body. A real container is produced by the
    //    log's policy path; the body here stands in for the container
    //    content the producer writes.
    let container = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);

    // 3. Build the Vlad: sign the container with the ephemeral key
    //    (combined=true). The build returns the Vlad — the container and
    //    the digest of the commit — and the commit itself, which the
    //    caller carries beside the record that verifies it.
    let Minted { vlad, commit } = Builder::default()
        .with_signing_key(&mk)
        .with_message(&container)
        .try_build()
        .unwrap();

    // 4. Validate the Vlad structure: container form + digest length.
    vlad.validate().unwrap();

    // 5. Extract the multiproof container.
    assert_eq!(vlad.message(), &container[..]);

    // 6. Bind the commit to the Vlad and verify the signature over the
    //    container against the signing key.
    vlad.check_commit(&commit).unwrap();
    vlad.verify(&commit, &mk).unwrap();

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

    println!("Ed25519 Vlad built and verified successfully");
    println!("  codec:       {:?}", vlad.codec());
    println!("  container bytes:  {}", vlad.message().len());
}

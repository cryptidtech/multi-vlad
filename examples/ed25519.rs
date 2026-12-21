// SPDX-License-Identifier: Apache-2.0
//! Build a `Vlad` using an Ed25519 ephemeral key pair.
//!
//! This example generates a random Ed25519 multikey, frames a minimal
//! multiproof container, builds a Vlad, and verifies it.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey};
use multi_util::CodecInfo;
use multi_vlad::{Builder, Vlad};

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
    //    (combined=true).
    let vlad: Vlad = Builder::default()
        .with_signing_key(&mk)
        .with_message(&container)
        .try_build()
        .unwrap();

    // 4. Validate the Vlad structure: combined signature + container form.
    vlad.validate().unwrap();

    // 5. Extract the multiproof container.
    assert_eq!(vlad.message(), &container[..]);

    // 6. Verify the signature over the container against the signing key.
    vlad.verify(&mk).unwrap();

    // 7. Round-trip through the wire form of the build: the multiformats
    //    bytes behind the `multiformats` feature, the sealed VBARE message
    //    behind the `vbare` feature.
    #[cfg(feature = "multiformats")]
    {
        let bytes: Vec<u8> = vlad.clone().into();
        let decoded = Vlad::try_from(&bytes[..]).unwrap();
        assert_eq!(vlad, decoded);
        decoded.verify(&mk).unwrap();
        println!("  total bytes: {}", bytes.len());
    }

    println!("Ed25519 Vlad built and verified successfully");
    println!("  codec:       {:?}", vlad.codec());
    println!("  container bytes:  {}", vlad.message().len());
}

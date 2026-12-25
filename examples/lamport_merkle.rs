// SPDX-License-Identifier: Apache-2.0
//! Build a `Vlad` and its detached genesis authorization signature with the
//! two-leaf genesis ceremony over a merkle-tree Lamport ephemeral key pair.
//!
//! The two-leaf genesis ceremony records two signatures from one ephemeral
//! key: leaf 0 signs the canonical genesis container as the
//! combined identity commit — the `Vlad` — and leaf 1 signs a detached
//! genesis authorization message. Merkle-tree Lamport
//! (`lamport-merkle-blake3-512`) is a stateful hash-based scheme: a tree of
//! depth `d` holds `2^d` one-time Lamport leaves, so at depth 1 the tree
//! holds exactly the two leaves the ceremony spends.
//!
//! The ceremony consumes both leaves and destroys the key material: the
//! advanced key of the ephemeral identity key is NEVER persisted, because
//! no leaf remains for any later signature.
//!
//! See the `xmss` example for a larger-capacity stateful alternative and the
//! `ed25519` example for an equivalent with Ed25519.

use multi_codec::Codec;
use multi_key::{Builder as MkBuilder, Multikey, ViewBuilder};
use multi_util::CodecInfo as _;
#[cfg(feature = "multiformats")]
use multi_vlad::Vlad;
use multi_vlad::{DEFAULT_COMMIT_CODEC, Minted, try_build_genesis_ceremony};

fn main() {
    // 1. Generate a random depth-1 merkle-Lamport signing key (the ephemeral
    //    identity key pair). Depth 1 yields 2^1 = 2 one-time leaves — exactly
    //    the two the ceremony consumes.
    let mut rng = rand::rng();
    let mk: Multikey =
        MkBuilder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3512Priv, 1, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

    // 2. Frame the two messages. Leaf 0 signs the canonical genesis
    //    container as the identity commit; leaf 1 signs the genesis
    //    authorization message the genesis transcript checks. A real
    //    container is produced by the log's policy path; the bodies here
    //    stand in for the container content the producer writes.
    let container = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);
    let leaf_1_message = multi_vlad::container(&[0x11, 0x22, 0x33]);

    // 3. Run the two-leaf genesis ceremony. Both messages pass the
    //    container-form gate before any leaf is spent, the pool starts at
    //    leaf 0, and the ceremony returns the Vlad with its commit and the
    //    detached leaf-1 signature while the key state after the second signature drops
    //    through the Zeroizing key-material flow — the ceremony surface
    //    offers no handle on it, so nothing is persisted.
    let (Minted { vlad, commit }, leaf_1) =
        try_build_genesis_ceremony(&mk, &container, &leaf_1_message, DEFAULT_COMMIT_CODEC).unwrap();

    // 4. Validate the Vlad structure — container form + digest length — and
    //    bind the commit the Vlad names.
    vlad.validate().unwrap();
    vlad.check_commit(&commit).unwrap();
    assert_eq!(vlad.message(), &container[..]);

    // 5. Verify both leaves. The merkle root does not change as the state
    //    advances, so the original ephemeral key verifies both signatures —
    //    the combined commit through the Vlad, and the detached leaf-1
    //    signature against its message bytes.
    vlad.verify(&commit, &mk).unwrap();
    ViewBuilder::new(&mk)
        .verify()
        .build()
        .unwrap()
        .verify(&leaf_1, Some(&leaf_1_message))
        .unwrap();

    // 6. Round-trip the Vlad through the multiformats bytes and re-verify.
    #[cfg(feature = "multiformats")]
    {
        let bytes: Vec<u8> = vlad.clone().into();
        let decoded = Vlad::try_from(&bytes[..]).unwrap();
        assert_eq!(vlad, decoded);
        decoded.verify(&commit, &mk).unwrap();
        println!("  vlad total bytes:  {}", bytes.len());
        println!("  commit bytes:      {}", Vec::<u8>::from(&commit).len());
    }

    println!(
        "merkle-Lamport (blake3-512, depth 1) genesis ceremony completed: leaves 0 and 1 spent, key destroyed"
    );
    println!("  codec:             {:?}", vlad.codec());
    println!("  container bytes:   {}", vlad.message().len());
    println!(
        "  leaf-1 signature:  detached, tree depth {}",
        leaf_1.depth().unwrap_or(0)
    );
}

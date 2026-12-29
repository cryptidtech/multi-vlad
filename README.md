| `pqc` | no | The `pqc` profile of the multi-hash, multi-key, and multi-sig families. `Vlad::check_commit`, `Vlad::verify`, and the builder accept only the merkle-Lamport keys and the depth-1 commits of the seven 384/512-bit hash rows (sha2-384, sha2-512, sha3-384, sha3-512, blake2b-512, blake3-512, shake256); another key or commit rejects with `VladError::KeyNotAllowed`. The decode stays permissive: the wire form runs the structural checks only. |[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)](https://github.com/cryptidtech/multiformats/)

[![Build Status](https://github.com/cryptidtech/multi-vlad/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/multi-vlad/actions)
[![License](https://img.shields.io/crates/l/multi-vlad?style=flat-square)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/multi-vlad?style=flat-square)](https://crates.io/crates/multi-vlad)
[![Documentation](https://docs.rs/multi-vlad/badge.svg?style=flat-square)](https://docs.rs/multi-vlad)

# multi-vlad

Verifiable Long-Lived Address (VLAD) implementation: a multiproof container and the digest of the combined identity commit an ephemeral key pair signed over that container.

A `Vlad` carries two fields. The message holds a multiproof container: the container opens with the `multiproof-evidence` sigil (`0xd04001`) and carries the container version tag `66` in its header. The header reads as the five octets `81 80 c1 06 42`, and the container body rides behind it unchanged. The commit digest is the 64-octet multihash of the canonical bytes of the combined `Multisig` an ephemeral key pair signed over the container. The `Vlad` validates that the message carries the container form and that the digest rides one codec of `COMMIT_DIGEST_CODECS` (BLAKE3, SHAKE256, SHA2-512, SHA3-512, BLAKE2b-512) at 64 octets — so a VLAD is canonical given its codec — and `Vlad::check_commit` binds a commit to the VLAD: the commit embeds the message and hashes to the digest. `Vlad::verify` takes the public key or the private key, because a published log carries the public key alone. The form check reads the container sigil and the version tag only; the purpose, the family, the public values, and the transcript are the business of whoever produces the container and of the executor that runs it.

The commit rides beside the record that verifies it, not in the VLAD. A one-time Lamport signature runs to tens of kilobytes, and the VLAD is the identifier every log entry, peer id, and record names: a VLAD over the 148-octet genesis lock of provenance-log is 218 octets, and the 98 KiB commit rides in the genesis entry alone. A later entry carries only the VLAD's content identifier: `Vlad::cid` mints the CIDv1 over the vlad sigil whose digest is the digest of the canonical VLAD bytes, and that CID is the lookup key that resolves the VLAD of the entry.

The goal is to avoid the anti-pattern of using public keys as identifiers. Public keys are subject to compromise and rotation, so identifiers derived from key material become invalid when keys change. A `Vlad` replaces the public-key identifier with a random identifier (the digest of the signature) plus a cryptographic commitment to a validation function (the signed multiproof container).

This crate contains only the `Vlad` half of the former `bs-multicid` workspace crate. The `Cid` half lives in the standalone `multi-cid` crate. The split lets a downstream crate depend on only the type it needs: `multi-vlad` depends on `multi-key` and `multi-sig` for the commit it names, and on `multi-hash` for the digest of that commit.

## Table of Contents

- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [The Genesis Ceremony](#the-genesis-ceremony)
- [Feature Flags](#feature-flags)
- [The Split from `bs-multicid`](#the-split-from-bs-multicid)
- [Testing](#testing)
- [Maintainers](#maintainers)
- [Contribute](#contribute)
- [License](#license)

## Features

- `Vlad` over a container message and a 64-octet commit digest.
- Container-form validation: rejects messages whose leading varuint is not the `multiproof-evidence` sigil or whose version tag is not `66`.
- Digest validation: rejects a commit digest of a codec outside `COMMIT_DIGEST_CODECS` or of another length than 64 octets, in every build.
- Commit validation: `check_commit()`, `from_commit()`, and the builder hold the identity commit to the leaf-0 rule (`VladError::LeafIndex`) and to the `SigData`/`Depth` attribute set (`VladError::ExtraAttribute`); the container form rejects a header-only message and a message over `MAX_MESSAGE_LEN`; the null sentinel rejects every strict decode and the validation, and `Vlad::try_decode_allow_null` is the explicit path that keeps it.
- `check_commit()` binds a combined `Multisig` to the VLAD: the commit embeds the message (`VladError::MessageMismatch` otherwise) and hashes to the digest under the digest's codec (`VladError::CommitMismatch` otherwise); a detached signature rejects with `VladError::NotCombined`.
- `verify()` against the signing key via `multi-key` and `multi-sig`. `verify()` runs `check_commit()` first — so it rejects the null VLAD with `VladError::Null` — and pins the algorithm: the signature codec of the commit must be the codec `multi_key::signature_codec` reports for the key, or `VladError::CodecMismatch` rejects before any signature check.
- Builder pattern for a `Minted { vlad, commit }` pair from a signing key and a multiproof container message, with `with_commit_codec` for the digest codec (BLAKE3 at 64 octets by default). The stateless `try_build` rejects the stateful key codecs (the merkle-Lamport keys and the XMSS keys) with `VladError::StatefulKey` before any sign call; `try_build_advance` is the stateful path and returns the advanced key the caller persists.
- Exact-slice decode: `TryFrom<&[u8]>` rejects bytes behind one VLAD with the `TrailingData` error of `multi-codec`; the `TryDecodeFrom` stream form keeps returning the rest.
- Multibase encoding via `multi-base` and `multi-util`. `EncodedVlad` detects the encoding on decode and always encodes to `Base32Lower`.
- `container()`: frames the container header the form check reads and appends the container body unchanged.
- `Vlad::cid(Codec)`: the content identifier of the VLAD — the CIDv1 over the vlad sigil (`0x1207`) whose multihash digest is the digest of the canonical VLAD bytes under one codec of `COMMIT_DIGEST_CODECS` at 64 octets. A later entry of a published log carries the CID as the lookup key of the VLAD instead of the VLAD itself; the entry addresses of provenance-log ride the BLAKE3 digest, with SHA2-512 the digest codec of its `fips` builds. The CID rides the `multiformats` feature, and the crate re-exports `Cid`.
- `try_build_genesis_ceremony`: the two-leaf genesis ceremony over one ephemeral key.
- Serde integration under the `serde` feature. The `serde` feature enables `multiformats`. Human-readable formats give a struct with a `message` multibase string and a `commit` multihash, and binary formats give the multiformats bytes.

## Install

Add this to your `Cargo.toml`:

```toml
[dependencies]
multi-vlad = "0.12"
```

MSRV: Rust 1.99. The crate carries one wire form: the multiformats form. The `serde` feature enables `multiformats`, and the binary serde pass writes the multiformats wire.

## Usage

```rust
use multi_vlad::{Builder, Minted};
use multi_key::EncodedMultikey;

let mk = EncodedMultikey::try_from(
    "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04"
).unwrap().to_inner();
// a multiproof container: the five-octet header the form check
// reads, then the container body
let msg = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);

let Minted { vlad, commit } = Builder::default()
    .with_signing_key(&mk)
    .with_message(&msg)
    .try_build()
    .unwrap();

// bind the commit to the Vlad and verify it against the signing key
vlad.check_commit(&commit).unwrap();
vlad.verify(&commit, &mk).unwrap();

// round-trip through bytes
let bytes: Vec<u8> = vlad.clone().into();
let decoded = multi_vlad::Vlad::try_from(&bytes[..]).unwrap();
assert_eq!(vlad, decoded);
```

## The Genesis Ceremony

`try_build_genesis_ceremony` mints the genesis signature pair the
container-era genesis records from one ephemeral key: leaf 0 signs the
genesis container as the combined identity commit — whose digest the `Vlad`
carries — and leaf 1
signs the detached genesis authorization message the genesis transcript
checks. The pool of the ephemeral key must hold exactly two leaves, the
depth-1 merkle tree: a pool of another size rejects with
`VladError::PoolNotTwoLeaves` before any signature.

```rust
use multi_vlad::{DEFAULT_COMMIT_CODEC, Minted, try_build_genesis_ceremony};

// the ephemeral two-leaf merkle-Lamport key: the pool holds exactly
// the two leaves the ceremony spends
let ephemeral = multi_key::Builder::new_from_random_bytes_with_depth(
    multi_codec::Codec::LamportMerkleBlake3256Priv,
    1,
    &mut rand::rng(),
)
.unwrap()
.try_build()
.unwrap();

// the two container-form messages the ceremony signs: the container
// message for the combined identity commit, and the leaf-1 message
// for the detached authorization
let container = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);

let (Minted { vlad, commit }, authorization) =
    try_build_genesis_ceremony(&ephemeral, &container, &container, DEFAULT_COMMIT_CODEC)
        .unwrap();
vlad.check_commit(&commit).unwrap();
```

The ceremony consumes both leaves and drops the advanced key state of the
ephemeral key after the detached signature through the zeroizing
key-material flow, and it returns no key material. The caller holds the
ephemeral key the ceremony takes as its argument and must destroy that key
and the seed it came from.

## Feature Flags

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Standard library support, forwarded to the family dependencies. |
| `serde` | yes | Enables plain serde serialization for `Vlad`. The feature enables `multiformats`. |
| `multiformats` | yes | The multiformats wire form in `serde::multiformats`: the byte conversions of `Vlad` and `TryDecodeFrom`, and the `Vlad::cid` CID minter. |
| `pqc` | no | The `pqc` profile of the multi-cid, multi-hash, multi-key, and multi-sig families. `Vlad::validate`, `Vlad::verify`, and the builder accept only the merkle-Lamport keys and the depth-1 signatures of the seven 384/512-bit hash rows (sha2-384, sha2-512, sha3-384, sha3-512, blake2b-512, blake3-512, shake256); another key or signature rejects with `VladError::KeyNotAllowed`. The decode stays permissive: the wire form runs the structural checks only. |
| `deprecated` | no | Reserved name of the shared family CI workflow test step; no code gates on it yet. |
| `legacy_chacha20_fallback` | no | Reserved name of the shared family CI workflow test step; no code gates on it yet. |
| `wasm` | no | Reserved name of the shared family CI workflow test step; no code gates on it yet. |

## Examples

- `examples/ed25519.rs` — Build and verify a Vlad with a random Ed25519 ephemeral key pair. Runnable:
  ```bash
  cargo run --example ed25519
  ```

- `examples/lamport_merkle.rs` — Build and verify a Vlad with a merkle-tree Lamport (`lamport-merkle-blake3-256`) post-quantum ephemeral key pair. This is the recommended ephemeral key type. The tree depth is 1, so the key holds exactly two one-time signatures: one for the Vlad and one for the first provenance-log entry. Merkle keys are stateful, so the example uses `Builder::try_build_advance` and shows the advanced key that the caller must persist. Runnable:
  ```bash
  cargo run --example lamport_merkle
  ```

- `examples/xmss.rs` — Build and verify a Vlad with an XMSS-SHA2_10_256 post-quantum ephemeral key pair. XMSS is a stateful hash-based scheme: a single key can sign a bounded number of messages (2^h for height h), which is necessary for a Vlad because the same ephemeral key must sign both the Vlad and the first provenance-log entry. The example uses `Builder::try_build_advance`: XMSS is stateful, and the stateless `try_build` rejects the key codec with `VladError::StatefulKey` before any sign call. Use this scheme when the same ephemeral key must sign more than two messages. Runnable:
  ```bash
  cargo run --example xmss
  ```

## The Split from `bs-multicid`

The former `bs-multicid` workspace crate contained two types: `Cid` and `Vlad`. These types do not import from each other. They have disjoint dependency sets:

- `Cid` needs `multi-hash` for the `Multihash` field.
- `Vlad` needs `multi-key` and `multi-sig` for the commit it names, and `multi-hash` for the digest of the commit.

Splitting the crate lets a downstream crate depend on only the type it needs. One historic consumer of the earlier releases needed `Cid` but not `Vlad`, so it pulled in neither `multi-key` nor `multi-sig`. That consumer retired before the 0.4.0 release.

The `multi-vlad` crate is the `Vlad` half. The `multi-cid` crate is the `Cid` half. The container message is opaque bytes; the code validates the `multiproof-evidence` sigil and the container version tag. The executor that runs the lock containers lives in `provenance-log`.

## Testing

```bash
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --all-features --no-deps
```

## Maintainers

- Dave Grantham <dwg@linuxprogrammer.org>

## Contribute

Pull requests go to the [`cryptidtech/multi-vlad`](https://github.com/cryptidtech/multi-vlad)
repository. Sign commits with GPG. Use Conventional Commits messages.

## License

Licensed under `Apache-2.0`.

See [`LICENSE`](LICENSE) for the full text.

[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)](https://github.com/cryptidtech/multiformats/)

[![Build Status](https://github.com/cryptidtech/multi-vlad/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/multi-vlad/actions)
[![License](https://img.shields.io/crates/l/multi-vlad?style=flat-square)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/multi-vlad?style=flat-square)](https://crates.io/crates/multi-vlad)
[![Documentation](https://docs.rs/multi-vlad/badge.svg?style=flat-square)](https://docs.rs/multi-vlad)

# multi-vlad

Verifiable Long-Lived Address (VLAD) implementation: a combined `Multisig` whose message holds a verifier multiproof container and whose signature is over that container, signed by an ephemeral key pair.

A `Vlad` is a newtype over a combined `Multisig`. The `Multisig` message field holds a verifier multiproof container: the container opens with the `multiproof-evidence` sigil (`0xd04001`), carries the container version tag `64` and the verifier role id `0` in its header, and frames the encoded verifier program the provenance-log executor consumes as its family payload. The `Vlad` validates that the inner `Multisig` is combined (non-empty message) and that the message carries the verifier container form. The form check reads the container sigil, the version tag, and the role id only; the family, the purpose, the comment, the attribute table, and the framed payload are the business of whoever produces the container and of the executor that runs it.

The goal is to avoid the anti-pattern of using public keys as identifiers. Public keys are subject to compromise and rotation, so identifiers derived from key material become invalid when keys change. A `Vlad` replaces the public-key identifier with a random identifier (the signature bytes) plus a cryptographic commitment to a validation function (the signed verifier container).

This crate contains only the `Vlad` half of the former `bs-multicid` workspace crate. The `Cid` half lives in the standalone `multi-cid` crate. The split lets a downstream crate depend on only the type it needs: `multi-vlad` depends on `multi-key` and `multi-sig` but not on `multi-hash`, which was only required by `Cid`.

## Table of Contents

- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [Feature Flags](#feature-flags)
- [The Split from `bs-multicid`](#the-split-from-bs-multicid)
- [Testing](#testing)
- [Maintainers](#maintainers)
- [Contribute](#contribute)
- [License](#license)

## Features

- `Vlad` newtype over a combined `Multisig`.
- Builder pattern for `Vlad` from a signing key and a verifier container message.
- Container-form validation: rejects messages whose leading varuint is not the `multiproof-evidence` sigil, whose version tag is not `64`, or whose role id is not the verifier role `0`.
- Combined-signature validation: rejects detached signatures (empty message).
- `verify()` against the signing key via `multi-key` and `multi-sig`.
- Multibase encoding via `multi-base` and `multi-util`. `EncodedVlad` detects the encoding on decode and always encodes to `Base32Lower`.
- `verifier_container()`: frames the minimal verifier multiproof container the message carries.
- Serde integration under the `serde` feature. Human-readable formats give a struct with a `multisig` field; binary formats give the raw bytes.

## Install

Add this to your `Cargo.toml`:

```toml
[dependencies]
multi-vlad = "0.4"
```

MSRV: Rust 1.99.

## Usage

```rust
use multi_vlad::Builder;
use multi_key::EncodedMultikey;

let mk = EncodedMultikey::try_from(
    "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04"
).unwrap().to_inner();
// a minimal verifier multiproof container: the multiproof-evidence sigil,
// the container version tag, the verifier role, then the framed payload
let msg = [0x81u8, 0x80, 0xc1, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

let vlad = Builder::default()
    .with_signing_key(&mk)
    .with_message(&msg)
    .try_build()
    .unwrap();

// verify the Vlad against the signing key
vlad.verify(&mk).unwrap();

// round-trip through bytes
let bytes: Vec<u8> = vlad.clone().into();
let decoded = multi_vlad::Vlad::try_from(&bytes[..]).unwrap();
assert_eq!(vlad, decoded);
```

## Feature Flags

| Feature | Default | Effect |
|---|---|---|
| `serde` | yes | Enables plain serde serialization for `Vlad`. |
| `xmss` | yes | Enables XMSS post-quantum signature support via `multi-key`. |

## Examples

- `examples/ed25519.rs` — Build and verify a Vlad with a random Ed25519 ephemeral key pair. Runnable:
  ```bash
  cargo run --example ed25519
  ```

- `examples/lamport_merkle.rs` — Build and verify a Vlad with a merkle-tree Lamport (`lamport-merkle-blake3-256`) post-quantum ephemeral key pair. This is the recommended ephemeral key type. The tree depth is 1, so the key holds exactly two one-time signatures: one for the Vlad and one for the first provenance-log entry. Merkle keys are stateful, so the example uses `Builder::try_build_advance` and shows the advanced key that the caller must persist. Runnable:
  ```bash
  cargo run --example lamport_merkle
  ```

- `examples/xmss.rs` — Build and verify a Vlad with an XMSS-SHA2_10_256 post-quantum ephemeral key pair. XMSS is a stateful hash-based scheme: a single key can sign a bounded number of messages (2^h for height h), which is necessary for a Vlad because the same ephemeral key must sign both the Vlad and the first provenance-log entry. Use this scheme when the same ephemeral key must sign more than two messages. Runnable:
  ```bash
  cargo run --example xmss
  ```

## The Split from `bs-multicid`

The former `bs-multicid` workspace crate contained two types: `Cid` and `Vlad`. These types do not import from each other. They have disjoint dependency sets:

- `Cid` needs `multi-hash` for the `Multihash` field.
- `Vlad` needs `multi-key` and `multi-sig` for the inner `Multisig`.

Splitting the crate lets a downstream crate depend on only the type it needs. One historic consumer, the `wacc` runtime of the earlier releases, needed `Cid` but not `Vlad`, so it pulled in neither `multi-key` nor `multi-sig`. That consumer retired with the wacc archive.

The `multi-vlad` crate is the `Vlad` half. The `multi-cid` crate is the `Cid` half. `Vlad` does not depend on `multi-hash`. The container message is opaque bytes; the code validates the `multiproof-evidence` sigil, the container version tag, and the verifier role id. The executor that runs the lock containers lives in `provenance-log`.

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

[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)
[![](https://img.shields.io/badge/project-multiformats-blue.svg?style=flat-square)](https://github.com/cryptidtech/multiformats/)

[![Build Status](https://github.com/cryptidtech/multi-vlad/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/multi-vlad/actions)
[![License](https://img.shields.io/crates/l/multi-vlad?style=flat-square)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/multi-vlad?style=flat-square)](https://crates.io/crates/multi-vlad)
[![Documentation](https://docs.rs/multi-vlad/badge.svg?style=flat-square)](https://docs.rs/multi-vlad)

# multi-vlad

Verifiable Long-Lived Address (VLAD) implementation: a combined `Multisig` whose message holds a multiproof container and whose signature is over that container, signed by an ephemeral key pair.

A `Vlad` is a newtype over a combined `Multisig`. The `Multisig` message field holds a multiproof container: the container opens with the `multiproof-evidence` sigil (`0xd04001`) and carries the container version tag `66` in its header. The header reads as the five octets `81 80 c1 06 42`, and the container body rides behind it unchanged. The `Vlad` validates that the inner `Multisig` is combined (non-empty message) and that the message carries the container form. The form check reads the container sigil and the version tag only; the purpose, the family, the public values, and the transcript are the business of whoever produces the container and of the executor that runs it.

The goal is to avoid the anti-pattern of using public keys as identifiers. Public keys are subject to compromise and rotation, so identifiers derived from key material become invalid when keys change. A `Vlad` replaces the public-key identifier with a random identifier (the signature bytes) plus a cryptographic commitment to a validation function (the signed multiproof container).

This crate contains only the `Vlad` half of the former `bs-multicid` workspace crate. The `Cid` half lives in the standalone `multi-cid` crate. The split lets a downstream crate depend on only the type it needs: `multi-vlad` depends on `multi-key` and `multi-sig` but not on `multi-hash`, which was only required by `Cid`.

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

- `Vlad` newtype over a combined `Multisig`.
- Builder pattern for `Vlad` from a signing key and a multiproof container message.
- Container-form validation: rejects messages whose leading varuint is not the `multiproof-evidence` sigil or whose version tag is not `66`.
- Combined-signature validation: rejects detached signatures (empty message).
- `verify()` against the signing key via `multi-key` and `multi-sig`.
- Multibase encoding via `multi-base` and `multi-util`. `EncodedVlad` detects the encoding on decode and always encodes to `Base32Lower`.
- `container()`: frames the container header the form check reads and appends the container body unchanged.
- `try_build_genesis_ceremony`: the two-leaf genesis ceremony over one ephemeral key.
- Serde integration under the `serde` feature. Human-readable formats give a struct with a `multisig` field; binary formats give the bytes of the one wire form the build enables.
- The two wire forms of the family: the multiformats byte form under the `multiformats` feature, and the sealed VBARE message under the `vbare` feature — `Vlad::seal` and `Vlad::open`, with the combined `Multisig` riding as BARE `data` that holds the sealed message of the nested multisig, with its own version header. One sealed byte string carries two version headers.

## Install

Add this to your `Cargo.toml`:

```toml
[dependencies]
multi-vlad = "0.8"
```

MSRV: Rust 1.99. The `serde` feature takes exactly one wire form: a build with `serde` and neither or both of `multiformats` and `vbare` refuses to compile.

To use serde over the sealed VBARE form, turn off the default features — of this crate AND of the family crates `multi-codec`, `multi-util`, `multi-key`, and `multi-sig` — and enable `vbare`:

```toml
[dependencies]
multi-vlad = { version = "0.8", default-features = false, features = ["std", "serde", "vbare"] }
```

A build selects one wire form for the whole dependency graph: the features of the crate forward through the family crates, and the resolver unifies them across the graph, so every crate of the graph must ride the same form. The family defaults off keeps all crates' forms unified on the sealed side. The `serde` feature still takes exactly one wire form. The default build rides `multiformats`, and the default serde writes the multiformats wire.

## Usage

```rust
use multi_vlad::Builder;
use multi_key::EncodedMultikey;

let mk = EncodedMultikey::try_from(
    "fba2480260874657374206b657901012064e58adf88f85cbec6a0448a0803f9d28cf9231a7141be413f83cf6aa883cd04"
).unwrap().to_inner();
// a multiproof container: the five-octet header the form check
// reads, then the container body
let msg = multi_vlad::container(&[0x0a, 0x0b, 0x0c]);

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

## The Genesis Ceremony

`try_build_genesis_ceremony` mints the genesis signature pair the
container-era genesis records from one ephemeral key: leaf 0 signs the
genesis container as the combined identity commit — the `Vlad` — and leaf 1
signs the detached genesis authorization message the genesis transcript
checks. The pool of the ephemeral key must hold exactly two leaves, the
depth-1 merkle tree: a pool of another size rejects with
`VladError::PoolNotTwoLeaves` before any signature.

```rust
use multi_vlad::try_build_genesis_ceremony;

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

let (vlad, authorization) =
    try_build_genesis_ceremony(&ephemeral, &container, &container).unwrap();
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
| `serde` | yes | Enables plain serde serialization for `Vlad`. Takes exactly one wire form: with neither or both of `multiformats` and `vbare` the build refuses to compile. |
| `multiformats` | yes | The multiformats wire form in `serde::multiformats`: the byte conversions of `Vlad` and `TryDecodeFrom`. |
| `vbare` | no | The sealed VBARE wire form in `serde::vbare`: `Vlad::seal` and `Vlad::open`, the `VladVersioned` envelope, `SCHEMA_VERSION`, and `WireError`. Turns on `std`. |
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

- `examples/xmss.rs` — Build and verify a Vlad with an XMSS-SHA2_10_256 post-quantum ephemeral key pair. XMSS is a stateful hash-based scheme: a single key can sign a bounded number of messages (2^h for height h), which is necessary for a Vlad because the same ephemeral key must sign both the Vlad and the first provenance-log entry. Use this scheme when the same ephemeral key must sign more than two messages. Runnable:
  ```bash
  cargo run --example xmss
  ```

## The Split from `bs-multicid`

The former `bs-multicid` workspace crate contained two types: `Cid` and `Vlad`. These types do not import from each other. They have disjoint dependency sets:

- `Cid` needs `multi-hash` for the `Multihash` field.
- `Vlad` needs `multi-key` and `multi-sig` for the inner `Multisig`.

Splitting the crate lets a downstream crate depend on only the type it needs. One historic consumer of the earlier releases needed `Cid` but not `Vlad`, so it pulled in neither `multi-key` nor `multi-sig`. That consumer retired before the 0.4.0 release.

The `multi-vlad` crate is the `Vlad` half. The `multi-cid` crate is the `Cid` half. `Vlad` does not depend on `multi-hash`. The container message is opaque bytes; the code validates the `multiproof-evidence` sigil and the container version tag. The executor that runs the lock containers lives in `provenance-log`.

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

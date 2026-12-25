# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.11.x  | :white_check_mark: |
| < 0.11  | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 0.11.0 design of the
`multi-vlad` crate. A Vlad binds a set of keys to one identity commit,
and its message is a Multiproof container under the container form
`multi-proof` 0.6.0 defines: the five-octet header — the
`multiproof-evidence` sigil and the container version tag `66` — and the
container body behind it. The canonical encoding rules of the message
are the rules of the `multi-proof` `SECURITY.md`; the acceptance rules
the crate carries of its own are the structural rules the decode and
the validation share.

The structural rules run on every strict decode and on the validation:
the null sentinel rejects (`Vlad::try_decode_allow_null` keeps it for
the producers who mint it), the attribute set of the combined signature
carries exactly `SigData` and `Depth`, a merkle-Lamport signature rides
leaf 0 and only leaf 0, and the container message carries a body behind
its two header fields, bounded by `MAX_MESSAGE_LEN`. The `verify` runs
the same rules first, pins the signature algorithm to the key, and —
under the `pqc` feature — gates the keys through the allowlist of the
seven 384/512-bit hash rows. The known-answer tests of the
provenance-log 9.0.0 KATs pin the genesis wire these rules keep.

A Vlad binds the bytes of its message as they are. The crate gives no
evaluation and carries no secret material: the keys of a Vlad are
public keys. The genesis ceremony drops the ephemeral key's advanced
state after the detached signature — both leaves spent, no key material
returned — through the zeroizing key-material flow, and the caller that
holds the ephemeral key and the seed it came from must destroy them.

## Static Guarantees

The manifest forbids the `unsafe` keyword (`unsafe_code = "forbid"`),
and the crate carries its resolved dependency graph in the committed
`Cargo.lock`: the `cargo audit` and `cargo deny` gates of the CI read
the advisories of the versions the release actually builds against.


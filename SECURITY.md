# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.13.x  | :white_check_mark: |
| < 0.13  | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 0.13.0 design of the
`multi-vlad` crate. A Vlad binds a set of keys to one identity commit,
and its message is a Multiproof container under the container form
`multi-proof` 0.6.0 defines: the five-octet header — the
`multiproof-evidence` sigil and the container version tag `66` — and the
container body behind it. The canonical encoding rules of the message
are the rules of the `multi-proof` `SECURITY.md`; the acceptance rules
the crate carries of its own are the structural rules the decode and
the validation share.

The container's structural rules run on every strict decode: the null
sentinel rejects (`Vlad::try_decode_allow_null` keeps it for the
producers who mint it), and the container message carries a body behind
its two header fields, bounded by `MAX_MESSAGE_LEN`. The form rules of
the identity commit run in `check_commit_form`, which `Vlad::from_commit`
and `Vlad::check_commit` share: the commit is combined, its attribute
set carries no attribute other than `SigData` and `Depth`, and a
merkle-Lamport signature rode leaf 0 and only leaf 0. The decode and
the validation check structure only, so a consumer calls `check_commit`
or `verify`
before it trusts a VLAD. The `verify` runs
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

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).


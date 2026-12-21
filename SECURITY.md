# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.6.x   | :white_check_mark: |
| < 0.6   | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 0.6.0 design of the
`multi-vlad` crate. A Vlad binds a set of keys to one identity commit,
and its message is a Multiproof container under the container form
`multi-proof` 0.6.0 defines: the five-octet header — the
`multiproof-evidence` sigil and the container version tag `66` — and the
container body behind it. The container-form rules, the decode caps, and
the canonical encoding of the message are the rules of the `multi-proof`
`SECURITY.md`, and this crate adds no container rules of its own.

A Vlad binds the bytes of its message as they are. The crate gives no
evaluation and carries no secret material: the keys of a Vlad are
public keys. The genesis ceremony drops the ephemeral key's advanced
state after the detached signature — both leaves spent, no key material
returned — through the zeroizing key-material flow, and the caller that
holds the ephemeral key and the seed it came from must destroy them.

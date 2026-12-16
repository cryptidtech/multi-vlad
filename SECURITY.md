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
`multi-vlad` crate. A Vlad binds a set of verifier keys to one
identity commit, and its message is a verifier Multiproof container
under the two-role form of `multi-proof` 0.6.0: the six-octet verifier
header with the container version tag `65`, and the container body
behind it. The container-form rules, the decode caps, and the canonical
encoding of the message are the rules of the `multi-proof`
`SECURITY.md`, and this crate adds no container rules of its own.

A Vlad binds the bytes of its message as they are. The crate gives no
evaluation and carries no secret material: the keys of a Vlad are
public keys, and the genesis ceremony destroys its ephemeral signing
key after its last signature.

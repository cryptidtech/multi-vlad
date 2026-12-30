# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.13.0] - 2026-12-30

The audit-fix release. multi-vlad moves to the new family majors —
multi-cid 0.9.0 (CID-07/CID-08), multi-key 7.0.0, and multi-sig
6.0.0 — and VL-07 puts the decode contract in the documentation. No
call site moves: vlad uses the cid Builder methods that survive
0.9.0 and calls neither multi-key breaking shape.

### Security

- **VL-07.** The commit-digest list, the validation, and the
  structural check now document that the decode and the validation
  check structure only, and that a consumer calls `check_commit` or
  `verify` before it trusts a VLAD. The wrong statements that
  `Vlad::validate` applies the pqc gate give way to the check_commit
  names in the error doc, the README feature table, the manifest
  comment, and the CI job comment, and the wire-decode test pins the
  permissive decode with the rejection at the binding under pqc.
- The shared changes land with the release: X4 (pinned msrv and fuzz
  toolchains), XC-16 (licenses gate), XC-11 (CI trust model), and
  XC-13 (the supported table names 0.13.x).

multi-vlad 0.13.0 is source-incompatible with 0.12.0 through the
family pin raise: update multi-cid, multi-key, multi-sig, and
multi-vlad together.

## [0.12.0] - 2026-12-28

The identifier release. A VLAD carries the container message and the
64-octet digest of the combined identity commit, not the commit. The
commit — a one-time Lamport² signature of ~98 KiB under the `pqc`
profile — rides beside the record that verifies it, and the VLAD that
every log entry, peer id, and record names is a few hundred octets: a
VLAD over the 148-octet genesis lock of provenance-log is 218 octets,
down from 98,534.

The release carries the five 0.11.0 audit rules onto the compact form.
The commit rules — the leaf-0 rule (VL-01), the `SigData`/`Depth`
attribute set (VL-02) — run on the identity commit at `from_commit`,
`check_commit`, `verify`, and the builder; the null sentinel rejects
every strict decode and the validation (VL-03), with
`Vlad::try_decode_allow_null` as the explicit path that keeps it; the
container-form check rejects a header-only message and a message over
`MAX_MESSAGE_LEN` (VL-04) at the VLAD and at the commit alike; the
crate forbids `unsafe` (VL-05); and the lock carries the 2.0 family
majors (XC-09). The known-answer pins of the provenance-log 9.0.0
commits decode as commits, mint the pinned compact VLAD under BLAKE3,
and verify against the re-minted ephemeral key.

Why a digest, and why keep the message. The VLAD is a random identifier
plus a commitment to a validation function. The randomness is the
signature's; its digest keeps the randomness and the binding (the
digest commits to the message and the signature bytes), while the
message stays readable so a verifier can mount the first lock without
the commit in hand. The commit material is needed where genesis is
verified and nowhere else, so it moves there. A VLAD still binds to the
genesis lock and the ephemeral key: `check_commit` recomputes the digest
of the commit under the digest's own codec and compares, and rejects a
commit whose embedded message is not the VLAD's.

### Changed

- **Breaking — the `Vlad` form.** `Vlad` is a struct of two fields, the
  container `message` and the commit `digest` (a `multi_hash::Multihash`),
  not a newtype over a `Multisig`. `Vlad::new(message, commit)` builds one
  from its parts, `Vlad::from_commit(&multisig, codec)` builds the VLAD a
  commit mints, `Vlad::message()` keeps its meaning, and `Vlad::commit()`
  returns the digest. `Vlad::multisig()` leaves with the field.
- **Breaking — the wire form.** The multiformats bytes are the Vlad sigil
  varuint, the length-prefixed container message, and the multiformats
  bytes of the commit multihash. The readable serde struct carries a
  `message` multibase string and a `commit` multihash in place of the
  `multisig` field. The null sentinel encodes as the five octets
  `87 24 00 00 00`.
- **Breaking — `Vlad::verify(commit, mk)`.** The verify takes the commit
  it checks. It runs `check_commit` first, then the `pqc` key gate, the
  codec pin, and the signature check, as before.
- **Breaking — the builder returns `Minted { vlad, commit }`.**
  `Builder::try_build` returns the pair, and `Builder::try_build_advance`
  returns the pair and the advanced key. The encoded builders
  (`try_build_encoded`, `try_build_advance_encoded`, `with_base_encoding`)
  leave: wrap the VLAD in `EncodedVlad::new(base, minted.vlad)`.
- **Breaking — `try_build_genesis_ceremony` takes the commit codec** as
  its fourth argument and returns `(Minted, Multisig)`.
- **The validation reads the VLAD alone.** `Vlad::validate` checks the
  container form and the digest length; under `pqc` the signature
  allowlist moves to `check_commit`, where the commit is.
- The `pqc` feature forwards to `multi-hash/pqc` beside the multi-key
  and multi-sig profiles.

### Added

- `Vlad::check_commit(&Multisig)`: the binding of a commit to the VLAD.
  The commit must be combined, embed the VLAD's message, pass the `pqc`
  allowlist under the profile, and hash to the digest under the digest's
  codec. It runs no signature check, so a verifier that holds the
  public key alone can bind the commit and run its own signature check.
- `commit_digest(&Multisig, Codec)`: the digest rule of a commit, at the
  64-octet output.
- `COMMIT_DIGEST_CODECS`: the five codecs a commit digest rides (BLAKE3,
  SHAKE256, SHA2-512, SHA3-512, BLAKE2b-512), enforced at the decode, the
  validation, the digest, and the builder in every build, so a VLAD is
  canonical given its codec. `COMMIT_DIGEST_LEN` (64) and
  `DEFAULT_COMMIT_CODEC` (BLAKE3).
- **`Vlad::verify` takes the public key.** The `pqc` key gate admits the
  public and the private rows of the seven hash rows and reads the depth
  off the commit's own attribute, and the codec pin maps the
  merkle-Lamport public rows to their signature rows, so a verifier of a
  published log — whose ceremony destroyed the private ephemeral —
  verifies the commit with the public key alone.
- `Vlad::new` validates: it returns `Result` and runs the structural
  rules, so a constructed VLAD is always a valid one.
- `Builder::with_commit_codec(Codec)`: the digest codec of the build.
- The `VladError` variants `CommitDigestLength(usize)`,
  `CommitDigestCodec(Codec)`, `CommitMismatch`, and `MessageMismatch`, and
  the `Error` variants `Multihash` and `Multiutil`.
- The `multi-hash` dependency (`blake2`, `blake3`, `sha2`, `sha3`, `shake`),
  already in the tree through multi-key.
- `Vlad::cid(Codec)`: the content identifier of the VLAD, the CIDv1 the
  entry addresses ride. The target codec is the vlad sigil (`0x1207`),
  and the digest is the multihash of the canonical multiformats bytes of
  the VLAD itself under one codec of `COMMIT_DIGEST_CODECS` at the
  `COMMIT_DIGEST_LEN` output. The null VLAD rejects
  (`VladError::Null`), a codec outside the set rejects
  (`VladError::CommitDigestCodec`), and the multi-cid errors ride the
  new `Error::Multicid` variant. The method rides the `multiformats`
  feature and re-exports `Cid` at the crate root, and the KAT pins
  carry the BLAKE3 and SHA2-512 entry addresses of the pinned KAT VLAD.
- **The migration list of the downstream ports.** The genesis entry
  carries the compact VLAD and its combined commit; a later entry
  carries only the VLAD CID this release mints as the `/vlad` value,
  and that CID is the lookup key that resolves the VLAD of the entry.
  The entry addresses ride the BLAKE3 digest at 64 octets, with
  SHA2-512 the digest codec of the `fips` builds.

### Dependencies

- Added `multi-cid` 0.8, so `Vlad::cid` mints the VLAD CID. The `std`,
  `multiformats`, `serde`, and `pqc` features forward under the
  matching multi-vlad features.
- Raised the requirements `multi-key` 6.0 → 6.1 and `multi-sig` 5.0 →
  5.0.1, and refreshed the lock to the latest family versions:
  `multi-hash` 6.0.1, `multi-trait` 2.0.1, and `multi-util` 4.0.1. No
  public API changes.

## [0.11.0] - 2026-12-25

The security-audit release. The strict decode and the validation close
the five audit findings of the VLAD layer: the leaf-0 rule of the
merkle-Lamport signature, the attribute set of the combined signature,
the null sentinel, the container body, and the unsafe lint. The known
-answer tests of the provenance-log 9.0.0 KATs pin the wire the fixes
keep, and the release resolves the 0.11.0 family majors the audit
carried.

### Security

- **The re-wrapped leaf-1 signature of the genesis ceremony rejects
  (VL-01).** The ephemeral identity key carries exactly two leaves, the
  genesis ceremony spends leaf 0 on the combined vlad commit, and only
  leaf 0 signs a vlad. The validation reads the consumed leaf of the
  `SigData` attribute — byte 1 of the merkle-Lamport signature wire,
  inside the signed structure — and a vlad whose signature rode another
  leaf rejects with `VladError::LeafIndex` before the allowlist gates
  anything. The `verify` inherits the rule through the validation. The
  known-answer tests pin the genesis wire the rule keeps: the pinned
  combined commits of the provenance-log 9.0.0 KATs decode, validate,
  verify against the re-minted ephemeral key, and re-encode to the
  pinned bytes.
- **The combined vlad signature carries exactly `SigData` and `Depth`
  (VL-02).** The payload wrappers, the threshold attributes, and the
  fields of other schemes ride a detached authorization signature, not
  an identity commit, and a vlad carrying one fed them to the multiproof
  executor. The structural check the decode and the validation share now
  rejects every attribute outside the set and names it with
  `VladError::ExtraAttribute`. A signature that carries neither
  attribute stays outside the check: the signature check rejects it when
  the data it would verify cannot come.
- **The null sentinel decodes no more (VL-03).** Every strict decode —
  the multiformats exact-slice and stream forms, the binary serde form,
  and the readable serde form — and the validation rejected the null
  wire as the vlad it is not. The structural check rejects the sentinel
  first with `VladError::Null`, and `Vlad::try_decode_allow_null` is the
  explicit path that keeps the sentinel for the producers who mint it.
  The allow-null decode never skips the checks of a value with content.
- **The container message carries a body (VL-04).** The container-form
  check read only the two header varuints and accepted everything behind
  them, so a header-only message crossed the parse and the builder
  paths as a container. The check now rejects a message over
  `MAX_MESSAGE_LEN` before any byte decodes — at the 16 MiB bound the
  multiproof evidence decode of the family enforces — and the body
  behind the two varuints rejects when it is empty. The body content
  stays the container producer's.
- **The crate forbids the `unsafe` keyword (VL-05).** The rust lint
  table of the manifest sets `unsafe_code = "forbid"`, so a code change
  that would introduce unsafety fails to build.
- **The release resolves the family majors (XC-09).** The committed lock
  carries multi-base 2.0.0, multi-codec 5.0.0, multi-key 6.0.0,
  multi-sig 5.0.0, multi-trait 2.0.0, and multi-util 4.0.0, with
  multi-hash 6.0.0 behind the codec. The lock is committed and the
  ignore rule is gone, so the advisory gate reads the resolved
  dependency graph of the release.

### Changed

- **The encoded builds surface the encode error of `multi-util` 4.**
  `EncodedVlad::new` turns fallible on the 2.0 family majors, so
  `Builder::try_build_encoded` and `try_build_advance_encoded` map the
  multi-util and multi-key error chains into the crate's error.
- The empty-message, attribute-set, leaf-0, null, and container-form
  checks run on the structural path every decode route shares; the
  builder keeps its container-form check and its own checks, and its
  leaf-1 detached builds keep succeeding for the genesis ceremony.
- The header-only builder test of 0.10.0 pinned the old rule and flips:
  a header-only message rejects, and an oversize message rejects before
  its bytes decode.

### Added

- `Vlad::try_decode_allow_null`, the sentinel-keeping decode.
- The `MAX_MESSAGE_LEN` container cap constant.
- The `VladError` variants `LeafIndex(u8)` and `ExtraAttribute(&'static str)`.
- The `kat_pins` test target with the pinned genesis wire of the
  provenance-log KATs.

### Dependencies

- `multi-base` 1.1 → 2.0.
- `multi-codec` 4.2 → 5.0.
- `multi-key` 5.0 → 6.0.
- `multi-sig` 4.1 → 5.0.
- `multi-trait` 1.1 → 2.0.
- `multi-util` 3.0 → 4.0; `multi-hash` rides 6.0 behind the codec.

## [0.10.0] - 2026-12-22

The pq-hardening release. The weak checks close: the verify path rejects
the null sentinel and pins the signature algorithm to the key, the
builder refuses the stateful keys on the stateless path, and the `pqc`
profile carries the Lamport² allowlist.

### Security

- **`Vlad::verify` rejects the null VLAD.** The sentinel carries no
  signature, so nothing about it could verify. The decode and
  `Vlad::validate` keep accepting the sentinel, so the provenance-log
  decodes keep working.
- **`Vlad::verify` pins the algorithm.** The path validates the VLAD
  first and then compares the signature codec of the combined multisig
  with the signature codec `multi_key::signature_codec` reports for the
  key. A mismatch rejects with `VladError::CodecMismatch`, which carries
  both codecs, before any signature check.
- **The stateless builder refuses the stateful keys.** The merkle-Lamport
  keys and the XMSS keys consume one leaf per signature, so a stateless
  build on them could never hand the consumed state back.
  `Builder::try_build` rejects with `VladError::StatefulKey`, which
  carries the key codec, before any sign call. `Builder::try_build_advance`
  stays the stateful path, and the genesis ceremony keeps signing
  directly through the multi-key views, so it stays out of the gate.
- **The `pqc` profile carries the Lamport² allowlist.** With the
  `pqc` feature on, `Vlad::validate`, `Vlad::verify`, and the builder
  accept only the merkle-Lamport keys and the depth-1 signatures of the
  seven 384/512-bit hash rows: sha2-384, sha2-512, sha3-384, sha3-512,
  blake2b-512, blake3-512, and shake256. Another key codec or signature
  codec rejects with `VladError::KeyNotAllowed`, and a merkle-Lamport
  signature of an allowed codec from a deeper tree rejects the same
  way. The decode stays permissive: the wire form runs the structural
  checks only, so a VLAD whose signature rides another codec still
  decodes, and the checks reject it.

### Changed

- **`TryFrom<&[u8]>` rejects trailing bytes.** One multiformats byte
  string is exactly one VLAD: an input that continues behind the
  multisig rejects with `multi_codec::Error::TrailingData`, which
  carries the consumed and the remaining byte counts. The
  `TryDecodeFrom` stream form keeps returning the rest.
- The binary and the readable serde decodes run the structural rules
  only, so a `pqc` build decodes the wire form of any scheme and the
  checks reject it.
- `examples/xmss.rs` signs through `try_build_advance`, the stateful
  path the XMSS key needs, and shows the advanced key state.

### Added

- The `pqc` feature: `multi-key/pqc` and `multi-sig/pqc`.
- The `VladError` variants `Null`, `CodecMismatch { signature, key }`,
  `KeyNotAllowed(Codec)`, and `StatefulKey(Codec)`.
- The `checks` test target with the weak-check regressions of this
  release.

### Dependencies

- `multi-codec` 4.1 → 4.2.
- `multi-key` 4.0 → 5.0.
- `multi-sig` 4.0 → 4.1.

## [0.9.0] - 2026-12-21

The multiformats-only release. The crate carries one wire form: the
multiformats byte form. The sealed VBARE wire form leaves with
everything that existed only for it.

### Removed

- **Breaking — the sealed VBARE wire form.** The `vbare` feature, the
  `anyhow` and `vbare` runtime dependencies, the `vbare-compiler` build
  dependency, `build.rs`, and the `schemas/vbare/vlad/v1.bare` schema
  leave. `serde::vbare` leaves with `Vlad::seal` and `Vlad::open`, the
  `VbareValue` implementation of `Vlad`, the `VladVersioned` envelope,
  the `SCHEMA_VERSION` constant, and `WireError`. The `WireError`
  re-export and the `Error::Wire` variant leave the error type with it.
  Encode the multiformats bytes instead; the byte conversions stay.
- **The `serde_vbare`, `vbare_tests`, and `cross_form_tests` test
  targets.** They existed for the sealed form. The multiformats serde
  suites stay.
- The one-wire-form `compile_error!` gate. `serde` now enables
  `multiformats`, so a build with `serde` cannot carry zero wire forms.

### Changed

- **The `serde` feature enables `multiformats`.** The binary serde
  pass writes the multiformats wire, and the readable pass carries the
  multisig struct as before.

### CI

- The `VBARE` and `BOTH_FORMS` feature sets and the steps that used
  them leave. The workflow returns to `--all-features` steps.

## [0.8.0] - 2026-12-21

The two wire forms release. The `multiformats` feature carries the
multiformats byte form, which the default features kept, and the new
`vbare` feature adds the sealed VBARE form. The `serde` feature takes
exactly one wire form.

### Added

- **The sealed VBARE wire form behind the `vbare` feature.** `Vlad::seal`
  and `Vlad::open` ride the `VbareValue` trait of `multi-util`, the
  `VladVersioned` envelope of the `schemas/vbare/vlad/v1.bare` schema, the
  `SCHEMA_VERSION` constant, and `WireError`. One sealed message is the
  schema version as a little-endian `u16` of two bytes, and then the BARE
  body. The combined `Multisig` rides as BARE `data` that holds the sealed
  message of the nested multisig, with its own version header, so one
  sealed byte string carries two version headers: the header of the vlad
  schema at the start, and the header of the nested multisig behind the
  length varuint of the `data`.
- The `std` feature. The default features are `std`, `serde`, and
  `multiformats`, and the `vbare` feature turns on `std`.

### Changed

- **The `serde` feature takes exactly one wire form.** A build with
  `serde` and neither or both of `multiformats` and `vbare` refuses to
  compile. The binary serde pass carries the bytes of the one wire form
  the build enables, and it is strict about trailing bytes: one
  serialized value is one VLAD. The human-readable pass carries the
  struct of the multisig, the same struct every wire-form build of the
  same crate version carries.
- **The multiformats byte conversions and the decode rules moved to
  `serde::multiformats`.** The `EncodeInto` byte conversions and
  `TryDecodeFrom` of `Vlad` live there now, behind the `multiformats`
  feature.
- **The family dependencies sit at multi-codec 4.1, multi-util 3.0,
  multi-key 4.0, and multi-sig 4.0**, with their default features off, and
  their features forwarded through the features of this crate.

## [0.7.0] - 2026-12-19

The container form version 66 release. The container header carries two
checked values now: the `multiproof-evidence` sigil and the container
version tag `66`. The header reads as the five octets `81 80 c1 06 42`,
and the container body appends unchanged behind it. The genesis
ceremony requires the ephemeral key's pool to hold exactly two leaves.
The crate moves to edition 2024. No compatibility path with the
container form version 65 ships.

### Changed

- **Breaking — the container form version moves to 66, and the header
  loses the role field.** `check_container_form` reads two values: the
  leading varuint decodes to the `multiproof-evidence` sigil, and the
  second varuint reads the container version tag `66`. The body stays
  opaque. `VERIFIER_ROLE` leaves the constants, and `verifier_container`
  becomes `container`, the framing helper for the two-field header and
  the opaque body. Container version `65` — the 0.6.0 form — is a
  retired version: a message whose version field carries `65`, or any
  unknown version, rejects with `VladError::ContainerForm` as it does
  today for the retired and unknown versions together.
- **Breaking — the genesis ceremony requires a pool of exactly two
  leaves.** The pool preflight rejects a key whose merkle capacity is
  not exactly two leaves with the new `VladError::PoolNotTwoLeaves`
  variant before any signature. A key whose pool holds one leaf
  rejects as it does today: the high-water mark and the leaf guard of
  the detached signature stay in place.
- **Packaging.** The crate moves to edition 2024. The migration
  changes no code: the 0.6.0 code already compiles under the 2024
  rules, and the formatter reorders the imports of the files the move
  touches. No behavior changes with the edition.
- **Packaging.** The `proptest` dev-dependency leaves: no test uses
  it. The `xmss` cargo feature leaves: it mapped to `multi-key/xmss`,
  which the `multi-key` dependency's own feature list already enables,
  so the feature had no effect. `multi-key` keeps its `xmss` feature,
  and the `examples/xmss.rs` example keeps working. The stale
  `Cargo.lock.map` artifact leaves the repo.

### Fixed

- The 0.6.0 release notes stated that a retired or an unknown version
  tag rejects with dedicated `VladError` arms. The code has one arm for
  both: `VladError::ContainerForm` is the error, and the 0.6.0 release
  notes now state that.
- The CI workflow comment named `docs/ci-test-budget.md`, a file this
  repository does not carry, and described a test list the workflow
  replaced with `--all-features`. The comment leaves.
- The `SECURITY.md` stated that the genesis ceremony destroys its
  ephemeral signing key. The ceremony drops the advanced key state of
  the ephemeral key after the detached signature and returns no key
  material: the caller holds the ephemeral key the ceremony takes as
  its argument and destroys it. The `SECURITY.md` states both sides
  now, and the README carries the ceremony with the same duty.

## [0.6.0] - 2026-12-15

The container form version 65 release. The VLAD's message is a verifier
multiproof container under the two-role form of `multi-proof` 0.6.0: a
three-field six-octet header — the `multiproof-evidence` sigil, the
container version tag `65`, and the verifier role id — with the
container body appended unchanged behind it. No compatibility path with
the 0.5.0 form ships.

### Changed

- **Breaking — the container form version moves to 65.** The header
  stays the three fields, but the version tag reads `65` and the body
  passes through unchanged. The 0.5.0 skeleton that
  `verifier_container` appended — the family id, the purpose id, the
  empty comment varbytes, the zero attribute count, and the framed
  family payload varbytes — is gone: the purpose, the family, the
  public values, and the transcript are body data of the container
  producer (multi-proof 0.6.0), and a producer frames whatever body the
  container carries. A 0.5.0 VLAD's message rejects at the version tag,
  and no re-encoder exists.
- **The version check rejects the retired and the unknown versions.** A
  message whose second field is a retired version tag or an unknown
  version tag rejects with `VladError::ContainerForm`, the one named
  error of the container form, and `try_build_genesis_ceremony` rejects
  the retired and unknown versions at its container-form gate before
  any signing state runs.
- **Dependencies**: `multi-key` 3.2, with `multi-base` 1.1,
  `multi-codec` 2.0, `multi-sig` 3.0, `multi-trait` 1.1, and
  `multi-util` 2.0 unchanged.

## [0.5.0] - 2026-11-29

The genesis ceremony release. The genesis builders of 0.4.0 retire: a
builder method cannot model a two-leaf ceremony that destroys its own
key, so the ceremony becomes a free-function construction. No
compatibility path with the 0.4.0 genesis builders ships.

### Added

- `try_build_genesis_ceremony(mk, container_message, leaf_1_message)`.
  The ceremony mints the genesis Vlad of the container-era genesis and
  the detached genesis authorization signature from one ephemeral
  two-leaf key in one call: leaf 0 signs the genesis container's
  canonical verifier bytes combined (the VLAD carries the combined
  identity commit), leaf 1 signs the second message detached, and the
  advanced state drops after the second signature — the ceremony
  returns no key, and no later signature of the same key exists. Both
  messages gate through the container-form check before any signing
  state runs. The pool preflight aborts with
  `VladError::LeafBelowHighWater` when the key's next index sits above
  zero — the ceremony starts at leaf 0 — and `VladError::PoolExhausted`
  when the last leaf is gone before the detached signature. The
  Zeroizing key-material flow drops the spent pool out of scope.

### Removed

- **Breaking — the genesis builder methods.** `try_build_genesis`,
  `try_build_genesis_advance`, `try_build_genesis_encoded`, and
  `try_build_genesis_advance_encoded` leave the `Builder`. The
  `VladError::RootPattern` variant leaves with them: the log-foot
  genesis pattern they guarded has no successor in the ceremony class,
  and the ceremony takes the caller's container messages verbatim.
- **Breaking — the error variants.** `LeafBelowHighWater` and
  `PoolExhausted` join `VladError` as the ceremony's leaf-budget
  errors.

### Changed

- The `examples/lamport_merkle.rs` example and the crate docs follow
  the ceremony construction.

## [0.4.0] - 2026-11-26

The verifier-container release. The VLAD message becomes the verifier
multiproof container of the `multi-proof` 0.4.0 container redesign, the
WASM message forms leave, the serde surface drops its last CBOR
plumbing, and the dependency graph moves to the next-generation
`multi-*` releases after the post-quantum hardening.

### Added

- Genesis builders for the log-foot genesis: `Builder::try_build_genesis`,
  `try_build_genesis_advance`, `try_build_genesis_encoded`, and
  `try_build_genesis_advance_encoded`. A log-foot genesis authorizes the
  log's first entry under the VLAD first lock, and that first lock is the
  root key path's verifier container of the genesis install, so the
  genesis Vlad's message carries the verifier multiproof container form
  of the root pattern. The shared duty checks the message before the
  signing state (a missing message reports the same
  `VladError::MissingMessage` the build path reports) and then builds
  through the matching plain builder: the advance variants return the
  advanced key state for persistence, exactly like `try_build_advance`.
- `multi_vlad::verifier_container(payload)`. It frames the minimal
  verifier container: the `multiproof-evidence` sigil (`0xd04001`, the
  varuint `81 80 c1 06`), the container version tag `64`, the verifier
  role id `0`, and the framed payload. The canonical empty-payload form
  encodes as the eleven octets `81 80 c1 06 40 00 00 00 00 00 00`.

### Changed

- The VLAD message is now the verifier multiproof container the
  multi-proof 0.4.0 container redesign defines. The message opens with
  the `multiproof-evidence` multicodec sigil (`0xd04001`, the varuint
  `0x81 0x80 0xc1 0x06`), carries the container version tag `64` and the
  verifier role id `0` behind it, and frames the encoded verifier program
  the provenance-log executor consumes as its family payload. The
  `check_component_form` function is replaced by `check_container_form`,
  which reads the three header fields only: a message whose leading
  varuint, whose version tag, or whose role id is anything else rejects
  at `Vlad::validate`, at `Vlad::try_decode_from`, and at every builder
  path (`try_build`, `try_build_advance`, and the encoded and genesis
  variants). The family, purpose, comment, attribute table, and payload
  are the container producer's business and are not checked.
- The WASM message forms reject. The 0.3.0 rule accepted any `\0asm`
  message; this release reads no WASM at all. VLADs built with the WASM
  component message form (the `\0asm` magic and the `0x0d` component
  version byte) reject at build and verify with
  `VladError::ContainerForm`. Rebuild the message as the verifier
  multiproof container — `multi_vlad::verifier_container` frames the
  minimal form — and build the Vlad again. The signing path is
  unchanged: the message bytes sign exactly as before.
- `VladError::ContainerForm` is the one named error for a message that is
  not the verifier multiproof container form; it replaces the 0.3.0
  `InvalidWasm` error. `RootPattern` stays reserved for the genesis
  first-lock duty. The genesis builders keep their signatures and
  semantics: the genesis duty still checks the message before the
  signing state, and the message they build is the container form.
- Updated the `multi-*` dependencies to their next-generation crates.io
  releases: `multi-codec` 1.6 → 2.0, `multi-key` 2.2 → 3.2, `multi-sig`
  1.6 → 3.0, `multi-util` 1.2 → 2.0. The `Multikey` returned by the
  advance builders and consumed by `Vlad::verify` now carries the
  `multi-key` 3.x type, so downstream callers that name `Multikey`
  directly follow the major bumps.
- Dev-dependency bumps: `proptest` 1.11 → 1.12, `zeroize` 1 → 1.9.

### Removed

- `Vlad::wasm()`. The message is no longer WASM bytes; call
  `Vlad::message()`.
- The `dag_cbor` cargo feature and the `multi-cbor` dependency, the
  optional dependency and the dev-dependency alike. `default` is now
  `["serde", "xmss"]`, so no `multi-cbor` dependency remains, and serde
  remains a plain Rust serialization: human-readable formats give the
  struct with a `multisig` field and binary formats give the raw bytes.
  Callers that enabled `dag_cbor` to round-trip a Vlad through CBOR lose
  that path in this release.

### Security

- Removed `sad-rsa` from the dependency graph (RUSTSEC-2026-0583, CVSS 5.3 medium, denial of service): RSA private-key construction, validation, and re-encoding panic on malformed primes, factors, and exponents, and on re-encoding of certain valid keys. The patch releases live in `sad-rsa` 0.10.4+, which is unreachable through a version bump: `multi-key` 3.1.0, the newest release when the advisory published, still requires `sad-rsa ^0.2.3`. The `multi-key` dependency now lists its feature set explicitly with the `rsa` feature excluded, so the crate keeps the same signature surface except RSA, and no code in the crate touches RSA keys. `sad-rsa` and the `pkcs1` 0.8.0-rc.4 pin leave the lockfile with it. A downstream that needs RSA keys enables `multi-key/rsa` explicitly and waits for a multi-key release that depends on the fixed sad-rsa. `cargo audit` reports no findings against this lockfile.

### CI

- Rebuilt the workflow for the self-hosted multi-arch pool. An `msrv` job pinned to Rust 1.99.1 (`rust-version` itself stays 1.99) gates a Linux build matrix — x86_64-unknown-linux-gnu on stable, aarch64-unknown-linux-gnu and riscv64gc-unknown-linux-gnu on nightly, cross-tested on the x64 host through the image's target std, linkers, and qemu-user runners — and a new macOS build job covering aarch64-apple-darwin and x86_64-apple-darwin on the self-hosted macOS runner pool. Clippy keeps `--all-features` per target so the gated code stays lint-checked; the test jobs run an explicit feature list instead of `--all-features` to keep the cross-arch runs inside their budgets; rustfmt runs on the host stable toolchain.
- Removed the `pkcs1` 0.8.0-rc.4 pin steps from every job.
- Removed the coverage job and the Codecov upload.
- The Security Audit job now waits for the build jobs and skips `cargo install cargo-audit` when the binary is already present.
- Added `.github/dependabot.yml`: weekly cargo updates for direct and indirect dependencies, grouped by patch and minor bump type, labeled and with the `deps` commit prefix.

## [0.3.0] - 2026-10-08

### Changed

- Raised `rust-version` from 1.96 to 1.99 in line with the toolchain floor of the `multi-*` crates. The CI MSRV job installs Rust 1.99.0 and the README MSRV line reads 1.99. This is a minor release under the 0.x rule: a raised MSRV is possibly breaking per the Cargo book rules. No public API changes.

## [0.2.3] - 2026-10-07

### Changed

- Migrated view construction in `Vlad::verify`, `Builder::try_build`, `Builder::try_build_advance`, the unit tests, and the merkle example from `multi_key::Views` to `multi_key::ViewBuilder`. Requirements `multi-key` 2.0 → 2.1 and `multi-sig` 1.4 → 1.5. No public API changes.

## [0.2.2] - 2026-10-06

### Changed

- Updated dependencies: `multi-codec` 1.3 → 1.5, `multi-key` 1.2 → 2.0, `multi-sig` 1.3 → 1.4. No public API changes.

## [0.2.1] - 2026-09-03

### Changed

- Bumped the crate version to 0.2.1. No public API or dependency changes.

## [0.2.0] - 2026-09-01

### Added

- `Builder::try_build_advance` and `Builder::try_build_advance_encoded` for stateful signature schemes. They sign the WASM first-lock script with `SignView::sign_advance` and return the Vlad (or encoded Vlad) AND the advanced `Multikey`. The caller must persist the advanced key so the consumed one-time slot is never reused. The advanced key verifies the Vlad exactly like the original key (the merkle root does not change on advance). Plain `try_build`/`try_build_encoded` are unchanged and keep working for stateless keys (Ed25519, XMSS).
- `examples/lamport_merkle.rs` — build and verify a Vlad with a merkle-tree Lamport `lamport-merkle-blake3-256` ephemeral key at depth 1 (two one-time leaves: one for the Vlad, one for the first provenance-log entry), using `try_build_advance`.
- Three tests covering the merkle flow: sign/verify with both keys plus state introspection, tree exhaustion after two signatures (and the `UnsupportedAlgorithm` error from the stateless path), and rejection of a tampered depth attribute.

### Changed

- Updated dependencies: `multi-codec` 1.2 → 1.3, `multi-key` 1.1 → 1.2, `multi-sig` 1.2 → 1.3.
- Raised `rust-version` from 1.95 to 1.96 (required by `multi-key` 1.2 / `lamport_signature_plus` 0.5.0) and updated the CI MSRV job to 1.96.
- `examples/xmss.rs` doc comment updated: one-time Lamport cannot sign a Vlad, but merkle-tree Lamport can.
- README updated: `lamport-merkle-blake3-256` at depth 1 documented as the recommended ephemeral key type.

### Notes

- Merkle-tree Lamport keys (`LamportMerkle*Priv`) reject `Builder::try_build` by design: `SignView::sign` errors with `UnsupportedAlgorithm` and directs the caller to `try_build_advance`, which returns the advanced key state for persistence.

## [0.1.2] - 2026-08-18

### Changed

- `multi-base`, `multi-codec`, `multi-key`, `multi-sig`, `multi-trait`, and `multi-util` dependencies repointed from the local `bettersign` workspace `bs-*` packages to their published crates.io versions (`multi-base` 1.0, `multi-codec` 1.2, `multi-key` 1.1, `multi-sig` 1.2, `multi-trait` 1.0, `multi-util` 1.1). The crate no longer depends on a local checkout of the `bettersign` workspace.
- `proptest` dev-dependency bumped from 1.4 to 1.11.
- MSRV raised to 1.95 (required by `multi-key`). The `Verify MSRV` CI job now installs Rust 1.95.0.

## [0.1.1] - 2026-08-17

### Added

- `xmss` cargo feature (default). Enables XMSS post-quantum signature support via `multi-key`. A Vlad is created by signing the WASM first-lock script with an ephemeral key, and the same key is later used to sign the first provenance-log entry, so the key must support at least two signatures. XMSS-SHA2_10_256 (h=10) can sign up to 1024 messages per key, which is sufficient.
- `examples/xmss.rs`: a runnable example that builds and verifies a Vlad with a random XMSS-SHA2_10_256 ephemeral key pair.

### Removed

- `examples/lamport.rs` and the `lamport` cargo feature. Lamport keys are one-time (one signature per key) and cannot be used for a Vlad, which requires at least two signatures from the same ephemeral key (the Vlad plus the first plog entry).

### Changed

- `multi-key` dependency repointed to the local `../multi-key` crate (v1.1.0) which includes the XMSS signing view. `multi-sig` repointed to the local `../multi-sig` crate (v1.2.0) which includes the XMSS dispatch arms.

## [0.1.0] - 2026-08-13

### Added

- Initial standalone release of `multi-vlad` on crates.io.
- `Vlad`, `EncodedVlad`, the `Builder`, and `VladError`. Re-exported from the crate root.
- `Vlad::new(multisig)` constructor for callers that build a `Multisig` directly (e.g. via a signing view) rather than through the `Builder`.
- `Vlad::wasm()` accessor as an alias for `Vlad::message()`, named for the plog use case.
- `serde` cargo feature (default). Human-readable formats give a struct with a `multisig` field; binary formats give the raw bytes.
- `dag_cbor` cargo feature (default). Enables CBOR support for `Vlad` via `multi-cbor`.
- `[lints.clippy]` config in `Cargo.toml` with `pedantic`, `nursery`, and `cargo` groups.
- `examples/ed25519.rs`: a runnable example that builds and verifies a Vlad with a random Ed25519 ephemeral key pair.

### Changed

- Extracted from the `bs-multicid` workspace crate (`bettersign/crates/multicid/src/vlad.rs` and the `VladError` portion of `error.rs`). The crate is renamed from `bs-multicid` to `multi-vlad`. All `use bs_multicid::...` references now use `use multi_vlad::...`.
- The `Cid` type and its dependencies (`multi-hash`) are removed. `Cid` lives in the standalone `multi-cid` crate. The `Error` enum no longer has `Multihash`, `Cid`, or `CidError` variants. The `CidError` enum is removed.
- The `Error::kind()` method no longer returns `"Multihash"`, `"Cid"`, `"Multikey"`, `"Multisig"`, or `"Vlad"` for the removed variants.
- The `serde` module no longer has `Serialize`/`Deserialize` impls for `Cid`. The `serde` tests for `Cid` are removed.
- The `repository` field points at `https://github.com/cryptidtech/multi-vlad.git`.
- The MSRV is declared as 1.87 (required by `multi-key`).

### Changed

- Made `validate_inner` public as `Vlad::validate`. A verifier can now validate a decoded Vlad (combined signature + WASM magic) without needing to verify against a signing key. The serde `Deserialize` impl and `TryDecodeFrom` impl call `validate` instead of the former `validate_inner`.
- Added `Vlad::wasm()` as an alias for `Vlad::message()`. This names the accessor for the plog use case: the plog `Log` builder calls `vlad.wasm()` to seed `first_lock = Script::Bin(root_key, vlad.wasm())`.
- Improved docs on `Vlad::verify`, `Vlad::multisig`, `Vlad::message`, and `Vlad::wasm` to document the plog verification flow: extract the WASM first-lock script, verify the signature over the WASM against the signing key, and run the WASM through the wacc VM to authorize the genesis entry.
- Added a `test_plog_verification_flow` test that demonstrates the full plog verification usage pattern: validate, extract WASM, verify against the signing key, round-trip through bytes, and re-verify.

### Fixed

- Adapted to the published crates.io APIs of `multi-codec`, `multi-sig`, and `multi-trait`. The published `Codec` and `Multisig` types impl `From<*> for Vec<u8>` and `TryDecodeFrom` but not `EncodeIntoBuffer`. The `From<Vlad> for Vec<u8>` impl now builds the byte representation via `extend_from_slice` on `Vec<u8>` obtained from `From<Codec>` and `From<Multisig>`, instead of delegating to `EncodeIntoBuffer` on `Codec` and `Multisig`.

### Notes

- The `multi-base`, `multi-codec`, `multi-key`, `multi-sig`, `multi-trait`, and `multi-util` dependencies use the published crates.io versions. `multi-vlad` does not declare `multi-hash` as a dependency; it appears transitively via `multi-key`.

[0.4.0]: https://github.com/cryptidtech/multi-vlad/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cryptidtech/multi-vlad/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/cryptidtech/multi-vlad/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/cryptidtech/multi-vlad/compare/v0.2.0...v0.2.2
[0.2.0]: https://github.com/cryptidtech/multi-vlad/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/cryptidtech/multi-vlad/releases/tag/v0.1.2
[0.1.1]: https://github.com/cryptidtech/multi-vlad/releases/tag/v0.1.1
[0.1.0]: https://github.com/cryptidtech/multi-vlad/releases/tag/v0.1.0
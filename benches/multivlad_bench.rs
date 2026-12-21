// SPDX-License-Identifier: Apache-2.0
//! Performance benchmarks for multi-vlad

use criterion::{Criterion, criterion_group, criterion_main};
use multi_codec::Codec;
use multi_key::Builder as MkBuilder;
use multi_vlad::Builder as VladBuilder;
#[cfg(not(feature = "multiformats"))]
use multi_vlad::Vlad;
use std::hint::black_box;

fn bench_vlad_encoding(c: &mut Criterion) {
    // the ed25519 seed of the fixed ephemeral test key
    let seed: [u8; 32] = [
        0x64, 0xe5, 0x8a, 0xdf, 0x88, 0xf8, 0x5c, 0xbc, 0xec, 0x6a, 0x04, 0x48, 0xa0, 0x80, 0x3f,
        0x9d, 0x28, 0xcf, 0x92, 0x31, 0xa7, 0x14, 0x1b, 0xe4, 0x13, 0xf8, 0x3c, 0xf6, 0xaa, 0x88,
        0x3c, 0xd0,
    ];
    let signing_key = MkBuilder::new(Codec::Ed25519Priv)
        .with_key_bytes(&seed)
        .try_build()
        .unwrap();
    let vlad = VladBuilder::default()
        .with_signing_key(&signing_key)
        .with_message(&multi_vlad::container(&[0x0a, 0x0b, 0x0c]))
        .try_build()
        .unwrap();

    // the wire bytes of the build's one form: the multiformats bytes
    // behind the `multiformats` feature, the sealed VBARE message behind
    // the `vbare` feature
    #[cfg(feature = "multiformats")]
    c.bench_function("vlad_to_bytes", |b| {
        b.iter(|| {
            let _bytes: Vec<u8> = black_box(&vlad).clone().into();
        });
    });

    #[cfg(not(feature = "multiformats"))]
    c.bench_function("vlad_to_sealed_bytes", |b| {
        b.iter(|| {
            let sealed: Vec<u8> =
                <Vlad as multi_util::serde::vbare::VbareValue>::seal(black_box(&vlad));
            black_box(sealed)
        });
    });
}

criterion_group!(benches, bench_vlad_encoding);
criterion_main!(benches);

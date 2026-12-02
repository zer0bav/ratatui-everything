//! Benchmarks for the binary path: ELF/PE analysis, strings, entropy, hex rendering.

mod common;

use criterion::{Criterion, criterion_group, criterion_main};

fn placeholder(c: &mut Criterion) {
    let data = common::random_bytes(1 << 20, 7);
    c.bench_function("entropy/1MiB", |b| {
        b.iter(|| ratatui_everything::widgets::entropy(&data))
    });
}

criterion_group!(benches, placeholder);
criterion_main!(benches);

//! Benchmarks for the data path: detection, JSON/YAML/TOML/CSV parsing, logs, rendering.

mod common;

use criterion::{Criterion, criterion_group, criterion_main};

fn placeholder(c: &mut Criterion) {
    c.bench_function("detect/json_small", |b| {
        b.iter(|| ratatui_everything::detect::detect(Some("a.json"), br#"{"a":1}"#))
    });
}

criterion_group!(benches, placeholder);
criterion_main!(benches);

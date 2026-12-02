//! Benchmarks for the binary path: ELF/PE analysis, strings, entropy, hex rendering, the
//! binary explorer and the directory explorer's preview.
//!
//! Inputs are generated in memory or read from real binaries:
//! - `examples/sample.exe` (PE), `examples/hello.elf` (ELF)
//! - a large ELF: `$RTE_BENCH_ELF`, else the first 10..=64 MiB ELF from a short list of common
//!   system binaries, else this bench's own executable.
//!
//! The directory bench builds its fixture on disk under
//! `$HOME/.cache/claude-build/rte-bench-fixtures/` (never /tmp, which may be RAM).

mod common;

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui_everything::analysis::{binfmt, strings};
use ratatui_everything::snapshot::{self, Format};
use ratatui_everything::source::{self, Bytes};
use ratatui_everything::viewer::binary::{self, BinaryViewer};
use ratatui_everything::viewer::dir::DirViewer;
use ratatui_everything::viewer::hex::{self, HexViewer};
use ratatui_everything::viewer::{Input, Viewer};
use ratatui_everything::widgets;

const MIB: usize = 1 << 20;

fn example(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// A real, large ELF read into memory (see the module docs for how it is chosen).
fn big_elf() -> (String, Vec<u8>) {
    let is_elf = |d: &[u8]| d.starts_with(b"\x7fELF");
    if let Ok(p) = std::env::var("RTE_BENCH_ELF") {
        let d = std::fs::read(&p).expect("RTE_BENCH_ELF");
        return (p, d);
    }
    const CANDIDATES: &[&str] = &[
        "/usr/bin/niri",
        "/usr/bin/containerd",
        "/usr/bin/ctr",
        "/usr/bin/docker",
        "/usr/bin/dockerd",
        "/usr/bin/kubectl",
        "/usr/bin/gh",
        "/usr/bin/lazygit",
        "/usr/bin/node",
        "/usr/bin/rust-analyzer",
        "/usr/lib/libLLVM.so",
    ];
    for c in CANDIDATES {
        let Ok(m) = std::fs::metadata(c) else {
            continue;
        };
        if (10 * MIB as u64..=64 * MIB as u64).contains(&m.len())
            && let Ok(d) = std::fs::read(c)
            && is_elf(&d)
        {
            return (c.to_string(), d);
        }
    }
    let exe = std::env::current_exe().unwrap();
    let d = std::fs::read(&exe).unwrap();
    (exe.display().to_string(), d)
}

/// 16 MiB-ish mix of random bytes, ASCII strings (words, paths, URLs) and UTF-16LE strings,
/// roughly what a big executable's data looks like to `strings`.
fn strings_mix(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: &[&str] = &[
        "kernel32.dll",
        "https://example.com/api/v1/update",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "GetProcAddress",
        "error: %s at line %d",
        "HKEY_LOCAL_MACHINE\\Software\\Vendor",
        "connect 10.0.0.1:8080",
        "the quick brown fox jumps over the lazy dog",
        "password",
        "admin@example.org",
    ];
    let mut r = common::Rng::new(seed);
    let mut out = Vec::with_capacity(len + 256);
    while out.len() < len {
        match r.below(8) {
            0..=3 => {
                let n = 16 + r.below(240) as usize;
                out.extend((0..n).map(|_| r.next_u64() as u8));
            }
            4..=5 => {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                out.extend_from_slice(w.as_bytes());
                out.push(0);
            }
            6 => {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                for b in w.bytes() {
                    out.extend_from_slice(&[b, 0]);
                }
                out.extend_from_slice(&[0, 0]);
            }
            _ => {
                let n = 8 + r.below(64) as usize;
                out.extend(std::iter::repeat_n(0u8, n));
            }
        }
    }
    out.truncate(len);
    out
}

fn input(name: &str, data: &[u8]) -> Input {
    Input {
        name: name.into(),
        path: None,
        bytes: source::owned(data.to_vec()),
    }
}

fn key(c: char) -> KeyEvent {
    KeyEvent::from(KeyCode::Char(c))
}

fn type_keys(v: &mut dyn Viewer, s: &str) {
    for k in snapshot::parse_keys(s) {
        v.handle_key(k);
    }
}

fn term() -> Terminal<TestBackend> {
    Terminal::new(TestBackend::new(120, 40)).unwrap()
}

fn draw(t: &mut Terminal<TestBackend>, v: &mut dyn Viewer) {
    t.draw(|f| v.render(f, f.area())).unwrap();
}

fn analyze(c: &mut Criterion) {
    let (big_name, big) = big_elf();
    eprintln!("large ELF: {big_name} ({} bytes)", big.len());
    let mut g = c.benchmark_group("analyze");
    for (name, data) in [
        ("sample.exe", example("sample.exe")),
        ("hello.elf", example("hello.elf")),
        ("big_elf", big),
    ] {
        g.throughput(Throughput::Bytes(data.len() as u64));
        if data.len() > MIB {
            g.sample_size(20);
        }
        g.bench_function(name, |b| {
            b.iter(|| binfmt::analyze(black_box(&data)).unwrap())
        });
    }
    g.finish();
}

fn strings_bench(c: &mut Criterion) {
    let mix = strings_mix(16 * MIB, 11);
    let (_, big) = big_elf();
    let mut g = c.benchmark_group("strings");
    g.sample_size(20);
    for (name, data) in [("mix_16MiB", &mix), ("big_elf", &big)] {
        g.throughput(Throughput::Bytes(data.len() as u64));
        g.bench_function(name, |b| {
            b.iter(|| strings::extract(black_box(data), 4, 150_000))
        });
    }
    // Few strings: measures the scan itself rather than String building.
    let random = common::random_bytes(16 * MIB, 5);
    g.throughput(Throughput::Bytes(random.len() as u64));
    g.bench_function("random_16MiB_min8", |b| {
        b.iter(|| strings::extract(black_box(&random), 8, 150_000))
    });
    g.finish();
}

fn entropy(c: &mut Criterion) {
    let data = common::random_bytes(MIB, 7);
    // Kept as a top-level name so it stays comparable with the original placeholder.
    c.bench_function("entropy/1MiB", |b| {
        b.iter(|| widgets::entropy(black_box(&data)))
    });
    let big = strings_mix(16 * MIB, 3);
    let mut g = c.benchmark_group("entropy");
    g.throughput(Throughput::Bytes(big.len() as u64));
    g.bench_function("profile_16MiB", |b| {
        b.iter(|| binary::entropy_profile(black_box(&big), 512))
    });
    g.finish();
}

fn hex_bench(c: &mut Criterion) {
    let mut g = c.benchmark_group("hex");
    let small = strings_mix(64 * 1024, 9);
    g.throughput(Throughput::Bytes(small.len() as u64));
    g.bench_function("hexdump_64KiB", |b| {
        b.iter(|| hex::hexdump(black_box(&small), 0, small.len()))
    });

    // 16 MiB of random bytes with the needles planted once near the end, so a search scans
    // nearly everything (and wraps for the backward case).
    let mut big = common::random_bytes(16 * MIB, 21);
    let at = big.len() - 4096;
    big[at..at + 13].copy_from_slice(b"needle-in-hay");
    big[at + 100..at + 108].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe]);
    big[1000..1006].copy_from_slice(&[0xba, 0xad, 0xf0, 0x0d, 0x13, 0x37]);
    g.throughput(Throughput::Bytes(big.len() as u64));
    g.bench_function("find_text_16MiB", |b| {
        b.iter(|| hex::find(black_box(&big), b"needle-in-hay", 0, true))
    });
    let bytes_needle = hex::parse_needle("x:de ad be ef ca fe ba be");
    g.bench_function("find_bytes_16MiB", |b| {
        b.iter(|| hex::find(black_box(&big), &bytes_needle, 0, true))
    });
    // Backward from the end for a needle planted near the start.
    let back_needle = hex::parse_needle("x:ba ad f0 0d 13 37");
    g.bench_function("find_back_16MiB", |b| {
        b.iter(|| hex::find(black_box(&big), &back_needle, big.len() - 1, false))
    });

    // Full-screen renders (one 120x40 frame).
    let (_, elf) = big_elf();
    let bytes: Bytes = source::owned(elf);
    g.throughput(Throughput::Elements(1));
    let mut t = term();
    let mut plain = HexViewer::new("big", bytes.clone());
    plain.goto(0x2000);
    g.bench_function("render_120x40", |b| b.iter(|| draw(&mut t, &mut plain)));

    // Search active, with dense matches on screen: the screen is a zero-filled region of
    // the file and the needle is 16 zero bytes.
    let zeros = Arc::new(source::Blob::Owned({
        let mut d = common::random_bytes(4 * MIB, 4);
        d[MIB..MIB + 64 * 1024].fill(0);
        d
    }));
    let mut searching = HexViewer::new("zeros", zeros);
    searching.goto(MIB + 1024);
    type_keys(
        &mut searching,
        "/x:00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00<enter>",
    );
    g.bench_function("render_120x40_search16", |b| {
        b.iter(|| draw(&mut t, &mut searching))
    });
    let mut text_search = HexViewer::new("big", bytes.clone());
    type_keys(&mut text_search, "/GLIBC<enter>");
    g.bench_function("render_120x40_search_text", |b| {
        b.iter(|| draw(&mut t, &mut text_search))
    });
    // Worst case for per-byte match tests: a 64-byte needle over near-misses (runs of 63
    // zeros), so every byte has 64 candidate starts that each compare ~63 bytes.
    let near_miss = Arc::new(source::Blob::Owned(
        (0..MIB).map(|i| u8::from(i % 64 == 63)).collect(),
    ));
    let mut long_search = HexViewer::new("near-miss", near_miss);
    type_keys(&mut long_search, &format!("/x:{}<enter>", "00".repeat(64)));
    long_search.goto(4096);
    g.bench_function("render_120x40_search64_nearmiss", |b| {
        b.iter(|| draw(&mut t, &mut long_search))
    });

    // The headless snapshot path end to end (App chrome, one draw per replayed key).
    let snap_keys = snapshot::parse_keys("/x:00 00 00 00 00 00 00 00<enter>");
    g.bench_function("snapshot_120x40", |b| {
        b.iter(|| {
            snapshot::render(
                Box::new(HexViewer::new("big", bytes.clone())),
                120,
                40,
                &[],
                Format::Text,
            )
            .unwrap()
        })
    });
    g.bench_function("snapshot_120x40_search", |b| {
        b.iter(|| {
            snapshot::render(
                Box::new(HexViewer::new("big", bytes.clone())),
                120,
                40,
                &snap_keys,
                Format::Text,
            )
            .unwrap()
        })
    });
    g.finish();
}

fn binary_view(c: &mut Criterion) {
    let (_, big) = big_elf();
    let inputs = [
        ("sample.exe", input("sample.exe", &example("sample.exe"))),
        ("big_elf", input("big_elf", &big)),
    ];
    drop(big);
    let mut g = c.benchmark_group("binary_view");
    for (name, inp) in &inputs {
        if inp.bytes.len() > MIB {
            g.sample_size(10);
        }
        g.throughput(Throughput::Bytes(inp.bytes.len() as u64));
        g.bench_function(format!("open/{name}"), |b| {
            b.iter(|| BinaryViewer::new(inp).unwrap())
        });
        let mut v = BinaryViewer::new(inp).unwrap();
        let mut t = term();
        g.throughput(Throughput::Elements(1));
        for tab in '1'..='7' {
            v.handle_key(key(tab));
            g.bench_function(format!("render/{name}/tab{tab}"), |b| {
                b.iter(|| draw(&mut t, &mut v))
            });
        }
    }
    g.finish();
}

/// On-disk fixture: a few small files plus large ones the preview pane must not choke on.
fn dir_fixture() -> PathBuf {
    let home = std::env::var("HOME").expect("HOME");
    let dir = PathBuf::from(home).join(".cache/claude-build/rte-bench-fixtures/dir");
    std::fs::create_dir_all(&dir).unwrap();
    let write_if_missing = |name: &str, make: &dyn Fn() -> Vec<u8>| {
        let p = dir.join(name);
        if !p.exists() {
            std::fs::write(&p, make()).unwrap();
        }
    };
    write_if_missing("a_small.json", &|| {
        br#"{"a": [1, 2, 3], "b": "x"}"#.to_vec()
    });
    write_if_missing("b_big.bin", &|| common::random_bytes(50 * MIB, 77));
    write_if_missing("c_big.log", &|| {
        let mut r = common::Rng::new(5);
        let mut s = String::with_capacity(50 * MIB + 200);
        let lv = ["INFO", "WARN", "ERROR", "DEBUG"];
        let mut i = 0u64;
        while s.len() < 50 * MIB {
            s.push_str(&format!(
                "2026-12-02T10:{:02}:{:02}Z {} worker-{} request id={} took {}ms\n",
                (i / 60) % 60,
                i % 60,
                lv[r.below(4) as usize],
                r.below(16),
                r.next_u64() % 1_000_000,
                r.below(5000)
            ));
            i += 1;
        }
        s.into_bytes()
    });
    write_if_missing("d_big.elf", &|| {
        let (_, d) = big_elf();
        d
    });
    write_if_missing("e_notes.md", &|| b"# Notes\n\nhello *world*\n".to_vec());
    write_if_missing("f_hello.elf", &|| example("hello.elf"));
    dir
}

fn dir_bench(c: &mut Criterion) {
    let dir = dir_fixture();
    let mut g = c.benchmark_group("dir");
    g.sample_size(10);
    g.bench_function("open", |b| b.iter(|| DirViewer::new(&dir).unwrap()));
    // Walk the selection over every entry (j), drawing a frame after each key like the
    // event loop does; then back to the top.
    g.bench_function("walk_all_entries", |b| {
        b.iter_batched(
            || DirViewer::new(&dir).unwrap(),
            |mut v| {
                let mut t = term();
                for _ in 0..7 {
                    draw(&mut t, &mut v);
                    v.handle_key(key('j'));
                }
                draw(&mut t, &mut v);
                v
            },
            BatchSize::PerIteration,
        )
    });
    // The same walk with the interactive UI's preview debounce: keys arriving faster than
    // the debounce (key repeat) never build previews of the large files they pass.
    g.bench_function("walk_all_entries_interactive", |b| {
        b.iter_batched(
            || {
                let mut v = DirViewer::new(&dir).unwrap();
                v.set_preview_delay(Some(std::time::Duration::from_millis(150)));
                v
            },
            |mut v| {
                let mut t = term();
                for _ in 0..7 {
                    draw(&mut t, &mut v);
                    v.tick();
                    v.handle_key(key('j'));
                }
                draw(&mut t, &mut v);
                v
            },
            BatchSize::PerIteration,
        )
    });
    g.finish();
}

criterion_group!(
    benches,
    analyze,
    strings_bench,
    entropy,
    hex_bench,
    binary_view,
    dir_bench
);
criterion_main!(benches);

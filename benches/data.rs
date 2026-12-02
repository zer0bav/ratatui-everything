//! Benchmarks for the data path: detection, JSON/YAML/TOML/CSV parsing, logs, rendering.
//!
//! All inputs are generated in memory from a fixed seed, so runs are comparable.

mod common;

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use ratatui::crossterm::event::KeyEvent;
use ratatui_everything::detect::{self, Kind};
use ratatui_everything::snapshot::{self, Format};
use ratatui_everything::source;
use ratatui_everything::viewer::code::CodeViewer;
use ratatui_everything::viewer::log::{LogViewer, parse_line};
use ratatui_everything::viewer::markdown::{MarkdownViewer, render_markdown};
use ratatui_everything::viewer::table::TableViewer;
use ratatui_everything::viewer::tree::{TreeViewer, parse_value};
use ratatui_everything::viewer::{Input, Viewer};
use ratatui_everything::widgets::DataTable;
use serde_json::{Value, json};

use common::Rng;

// ───────────────────────────── generators ─────────────────────────────

const WORDS: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    "uniform", "victor", "whiskey", "xray", "yankee", "zulu", "orbital", "kernel", "packet",
    "cache", "token", "latency",
];
const CITIES: &[&str] = &[
    "Berlin", "Lisbon", "Osaka", "Toronto", "Nairobi", "Lima", "Oslo", "Austin", "Pune", "Kraków",
];
const EVENTS: &[&str] = &["login", "logout", "purchase", "refund", "view", "search"];

fn word(r: &mut Rng) -> &'static str {
    WORDS[r.below(WORDS.len() as u64) as usize]
}

fn sentence(r: &mut Rng, n: usize) -> String {
    let mut s = String::new();
    for i in 0..n {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(word(r));
    }
    s
}

fn record(r: &mut Rng, i: usize) -> Value {
    json!({
        "id": i,
        "name": format!("{} {}", word(r), word(r)),
        "email": format!("{}.{}@example.com", word(r), i),
        "active": r.below(2) == 0,
        "score": r.below(100_000) as f64 / 100.0,
        "tags": (0..r.below(4)).map(|_| word(r)).collect::<Vec<_>>(),
        "address": {
            "street": format!("{} {} St", r.below(999), word(r)),
            "city": CITIES[r.below(CITIES.len() as u64) as usize],
            "geo": { "lat": r.below(18_000) as f64 / 100.0 - 90.0, "lng": r.below(36_000) as f64 / 100.0 - 180.0 },
        },
        "history": (0..3).map(|_| json!({
            "ts": 1_700_000_000 + r.below(10_000_000),
            "event": EVENTS[r.below(EVENTS.len() as u64) as usize],
            "note": sentence(r, 4),
        })).collect::<Vec<_>>(),
    })
}

/// `{"meta": {...}, "records": [...]}` with roughly `target` bytes of pretty JSON.
fn json_value(target: usize, seed: u64) -> Value {
    let mut r = Rng::new(seed);
    // A pretty-printed record is ~700 bytes.
    let n = (target / 700).max(1);
    let records: Vec<Value> = (0..n).map(|i| record(&mut r, i)).collect();
    json!({
        "meta": { "generator": "rte-bench", "seed": seed, "count": n },
        "records": records,
    })
}

fn csv_text(rows: usize, seed: u64) -> String {
    let mut r = Rng::new(seed);
    let mut s = String::from("id,name,email,city,age,score,joined,note\n");
    for i in 0..rows {
        let note = if r.below(5) == 0 {
            format!("\"{}, {}\"", word(&mut r), word(&mut r))
        } else {
            sentence(&mut r, 3)
        };
        s.push_str(&format!(
            "{i},{} {},{}{}@example.com,{},{},{}.{:02},2024-{:02}-{:02},{note}\n",
            word(&mut r),
            word(&mut r),
            word(&mut r),
            r.below(10_000),
            CITIES[r.below(CITIES.len() as u64) as usize],
            18 + r.below(70),
            r.below(1000),
            r.below(100),
            1 + r.below(12),
            1 + r.below(28),
        ));
    }
    s
}

fn log_text(lines: usize, seed: u64) -> String {
    let mut r = Rng::new(seed);
    let levels = ["INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR", "TRACE"];
    let mut s = String::with_capacity(lines * 90);
    for i in 0..lines {
        let lv = levels[r.below(levels.len() as u64) as usize];
        let (h, m, sec) = (i / 3600 % 24, i / 60 % 60, i % 60);
        match r.below(10) {
            0 | 1 => s.push_str(&format!(
                "{{\"time\":\"2024-03-01T{h:02}:{m:02}:{sec:02}Z\",\"level\":\"{}\",\"msg\":\"{}\",\"user\":\"{}\",\"ms\":{},\"ok\":{}}}\n",
                lv.to_lowercase(),
                sentence(&mut r, 4),
                word(&mut r),
                r.below(5000),
                r.below(2) == 0
            )),
            2 => s.push_str(&format!(
                "[{lv}] {} {} id={}\n",
                word(&mut r),
                sentence(&mut r, 6),
                r.below(1 << 20)
            )),
            3 => s.push_str(&format!(
                "ts={i} level={} msg=\"{}\"\n",
                lv.to_lowercase(),
                sentence(&mut r, 5)
            )),
            _ => s.push_str(&format!(
                "2024-03-01 {h:02}:{m:02}:{sec:02}.{:03} {lv:<5} [{}] {} took={}ms\n",
                r.below(1000),
                word(&mut r),
                sentence(&mut r, 7),
                r.below(900)
            )),
        }
    }
    s
}

fn markdown_text(sections: usize, seed: u64) -> String {
    let mut r = Rng::new(seed);
    let mut s = String::from("# Benchmark document\n\nIntro paragraph.\n\n");
    for i in 0..sections {
        s.push_str(&format!("## Section {i}: {}\n\n", sentence(&mut r, 3)));
        for _ in 0..3 {
            s.push_str(&format!(
                "{} *{}* **{}** `{}` [{}](https://example.com/{}) {}.\n{}\n\n",
                sentence(&mut r, 12),
                word(&mut r),
                word(&mut r),
                word(&mut r),
                word(&mut r),
                word(&mut r),
                sentence(&mut r, 10),
                sentence(&mut r, 15),
            ));
        }
        s.push_str(&format!(
            "- {}\n- {}\n  - {}\n1. {}\n2. {}\n\n> {}\n\n",
            sentence(&mut r, 5),
            sentence(&mut r, 5),
            sentence(&mut r, 5),
            sentence(&mut r, 5),
            sentence(&mut r, 5),
            sentence(&mut r, 20)
        ));
        match i % 3 {
            0 => s.push_str(&format!(
                "```rust\nfn {}(x: u32) -> u32 {{\n    let y = x * {};\n    // {}\n    y + 1\n}}\n```\n\n",
                word(&mut r),
                r.below(100),
                sentence(&mut r, 5)
            )),
            1 => s.push_str(&format!(
                "```python\ndef {}(x):\n    return [i * {} for i in range(x)]  # {}\n```\n\n",
                word(&mut r),
                r.below(100),
                word(&mut r)
            )),
            _ => s.push_str(&format!(
                "| key | value | n |\n|-----|:-----:|--:|\n| {} | {} | {} |\n| {} | {} | {} |\n\n",
                word(&mut r),
                sentence(&mut r, 3),
                r.below(1000),
                word(&mut r),
                sentence(&mut r, 2),
                r.below(1000)
            )),
        }
    }
    s
}

fn rust_source(target: usize, seed: u64) -> String {
    let mut r = Rng::new(seed);
    let mut s =
        String::from("//! Generated source for benchmarks.\n\nuse std::collections::HashMap;\n\n");
    let mut i = 0;
    while s.len() < target {
        s.push_str(&format!(
            "/// {doc}\n#[derive(Debug, Clone)]\npub struct {n}{i} {{\n\tpub {a}: u64,\n\tpub {b}: String,\n}}\n\nimpl {n}{i} {{\n    pub fn {f}(&self, m: &mut HashMap<String, u64>) -> Option<u64> {{\n        let k = format!(\"{{}}-{{}}\", self.{b}, {lit});\n        if self.{a} > {lit} {{ m.insert(k, self.{a} * 2); }} // {c}\n        m.get(\"{w}\").copied()\n    }}\n}}\n\n",
            doc = sentence(&mut r, 8),
            n = "Thing",
            a = word(&mut r),
            b = format!("{}_name", word(&mut r)),
            f = word(&mut r),
            lit = r.below(1 << 16),
            c = sentence(&mut r, 5),
            w = word(&mut r),
        ));
        i += 1;
    }
    s
}

fn input(name: &str, bytes: Vec<u8>) -> Input {
    Input {
        name: name.into(),
        path: None,
        bytes: source::owned(bytes),
    }
}

fn keys(s: &str) -> Vec<KeyEvent> {
    snapshot::parse_keys(s)
}

const MB: usize = 1 << 20;

// ───────────────────────────── detect ─────────────────────────────

fn bench_detect(c: &mut Criterion) {
    let json = serde_json::to_vec_pretty(&json_value(10 * MB, 1)).unwrap();
    let mut json_bad = json.clone();
    json_bad.truncate(json_bad.len() - 2);
    let csv = csv_text(100_000, 2).into_bytes();
    let log = log_text(100_000, 3).into_bytes();
    let text = {
        let mut r = Rng::new(4);
        (0..60_000)
            .map(|_| sentence(&mut r, 10))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes()
    };
    let mut g = c.benchmark_group("detect");
    g.sample_size(20);
    for (id, name, data) in [
        ("json_ext", Some("x.json"), &json),
        ("json_noext", None, &json),
        ("json_invalid_noext", None, &json_bad),
        ("csv_noext", None, &csv),
        ("log_noext", None, &log),
        ("text_noext", None, &text),
    ] {
        g.throughput(Throughput::Bytes(data.len() as u64));
        g.bench_function(id, |b| b.iter(|| detect::detect(name, black_box(data))));
    }
    // The JSON validity check alone, next to the serde_json check it replaced, so the two
    // are compared under the same machine load.
    g.throughput(Throughput::Bytes(json.len() as u64));
    g.bench_function("is_json_10MB", |b| {
        b.iter(|| detect::is_json(black_box(&json)))
    });
    g.bench_function("serde_ignored_any_10MB", |b| {
        b.iter(|| serde_json::from_slice::<serde::de::IgnoredAny>(black_box(&json)).is_ok())
    });
    g.finish();
}

// ───────────────────────────── tree ─────────────────────────────

fn bench_tree(c: &mut Criterion) {
    let value = json_value(10 * MB, 11);
    let json = serde_json::to_vec_pretty(&value).unwrap();
    let small = json_value(2 * MB, 12);
    let yaml = serde_norway::to_string(&small).unwrap().into_bytes();
    let toml = toml::to_string(&small).unwrap().into_bytes();

    let mut g = c.benchmark_group("tree");
    g.sample_size(10);
    for (id, kind, data) in [
        ("parse_json_10MB", Kind::Json, &json),
        ("parse_yaml_2MB", Kind::Yaml, &yaml),
        ("parse_toml_2MB", Kind::Toml, &toml),
    ] {
        g.throughput(Throughput::Bytes(data.len() as u64));
        g.bench_function(id, |b| {
            b.iter(|| parse_value(black_box(data), kind).unwrap())
        });
    }
    g.throughput(Throughput::Bytes(json.len() as u64));
    g.bench_function("from_value_10MB", |b| {
        b.iter_batched(
            || value.clone(),
            |v| TreeViewer::from_value("x.json", Kind::Json, v, json.len()),
            BatchSize::LargeInput,
        )
    });
    // Expand everything (`E`) then draw; a second `j` forces another full rebuild-free frame.
    let expand = keys("E");
    g.bench_function("expand_all_render_10MB", |b| {
        b.iter_batched(
            || {
                Box::new(TreeViewer::from_value(
                    "x.json",
                    Kind::Json,
                    value.clone(),
                    0,
                ))
            },
            |v| snapshot::render(v, 120, 40, &expand, Format::Text).unwrap(),
            BatchSize::LargeInput,
        )
    });
    // Toggle a node near the bottom of a fully expanded tree: one rebuild per key.
    let toggle = keys("EG<space><space>");
    g.bench_function("expand_all_toggle_end_10MB", |b| {
        b.iter_batched(
            || {
                Box::new(TreeViewer::from_value(
                    "x.json",
                    Kind::Json,
                    value.clone(),
                    0,
                ))
            },
            |v| snapshot::render(v, 120, 40, &toggle, Format::Text).unwrap(),
            BatchSize::LargeInput,
        )
    });
    // Search the whole document and jump to the first match.
    let search = keys("/kilo<enter>");
    g.bench_function("search_10MB", |b| {
        b.iter_batched(
            || TreeViewer::from_value("x.json", Kind::Json, value.clone(), 0),
            |mut v| {
                for k in &search {
                    v.handle_key(*k);
                }
                v
            },
            BatchSize::LargeInput,
        )
    });
    // Plain first frame of a small document (default expansion to depth 3).
    let doc = json_value(64 << 10, 13);
    g.throughput(Throughput::Elements(1));
    g.bench_function("render_frame_64KB", |b| {
        b.iter_batched(
            || Box::new(TreeViewer::from_value("x.json", Kind::Json, doc.clone(), 0)),
            |v| snapshot::render(v, 120, 40, &[], Format::Text).unwrap(),
            BatchSize::SmallInput,
        )
    });
    // Scrolling through a fully expanded document: 40 frames of page-down.
    let scroll = keys(&format!("E{}", "<pgdn>".repeat(40)));
    g.bench_function("scroll_40_pages_64KB", |b| {
        b.iter_batched(
            || Box::new(TreeViewer::from_value("x.json", Kind::Json, doc.clone(), 0)),
            |v| snapshot::render(v, 120, 40, &scroll, Format::Text).unwrap(),
            BatchSize::SmallInput,
        )
    });
    g.finish();
}

// ───────────────────────────── table ─────────────────────────────

fn split_csv(text: &str) -> (Vec<String>, Vec<Vec<String>>) {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers = rdr.headers().unwrap().iter().map(str::to_string).collect();
    let rows = rdr
        .records()
        .map(|r| r.unwrap().iter().map(str::to_string).collect())
        .collect();
    (headers, rows)
}

fn bench_table(c: &mut Criterion) {
    let csv = csv_text(100_000, 21);
    let bytes = csv.clone().into_bytes();
    let (headers, rows) = split_csv(&csv);
    let mut g = c.benchmark_group("table");
    g.sample_size(10);
    g.throughput(Throughput::Bytes(bytes.len() as u64));
    g.bench_function("parse_100k", |b| {
        b.iter_batched(
            || input("x.csv", bytes.clone()),
            |i| TableViewer::parse(&i, Kind::Csv).unwrap(),
            BatchSize::LargeInput,
        )
    });
    g.throughput(Throughput::Elements(rows.len() as u64));
    let new_table = || DataTable::new(headers.clone(), rows.clone());
    // Column 1 is text, column 5 is numeric.
    for (id, ks) in [
        ("sort_text_100k", "ls"),
        ("sort_num_100k", "llllls"),
        ("filter_3chars_100k", "/kil"),
        ("filter_nomatch_100k", "/zzz"),
    ] {
        let ks = keys(ks);
        g.bench_function(id, |b| {
            b.iter_batched(
                new_table,
                |mut t| {
                    for k in &ks {
                        t.handle_key(*k);
                    }
                    t
                },
                BatchSize::LargeInput,
            )
        });
    }
    g.finish();
}

// ───────────────────────────── log ─────────────────────────────

fn bench_log(c: &mut Criterion) {
    let text = log_text(200_000, 31);
    let lines: Vec<&str> = text.lines().collect();
    let mut g = c.benchmark_group("log");
    g.sample_size(10);
    g.throughput(Throughput::Elements(lines.len() as u64));
    g.bench_function("parse_line_200k", |b| {
        b.iter(|| {
            for l in &lines {
                black_box(parse_line(l));
            }
        })
    });
    g.throughput(Throughput::Bytes(text.len() as u64));
    let bytes = text.clone().into_bytes();
    g.bench_function("ingest_200k", |b| {
        b.iter_batched(
            || input("x.log", bytes.clone()),
            |i| LogViewer::from_input(&i),
            BatchSize::LargeInput,
        )
    });
    // Level threshold + text filter: each key rebuilds the view over all lines.
    let ks = keys("L/took");
    g.bench_function("filter_200k", |b| {
        b.iter_batched(
            || LogViewer::from_input(&input("x.log", bytes.clone())),
            |mut v| {
                for k in &ks {
                    v.handle_key(*k);
                }
                v
            },
            BatchSize::LargeInput,
        )
    });
    g.finish();
}

// ───────────────────────────── markdown ─────────────────────────────

fn bench_markdown(c: &mut Criterion) {
    let md = markdown_text(1500, 41);
    let mut g = c.benchmark_group("markdown");
    g.sample_size(10);
    g.throughput(Throughput::Bytes(md.len() as u64));
    g.bench_function("render_1500_sections", |b| {
        b.iter(|| render_markdown(black_box(&md), 100))
    });
    // Opening renders at the default width, the first frame re-renders at the terminal's.
    let bytes = md.clone().into_bytes();
    g.bench_function("open_first_frame_1500_sections", |b| {
        b.iter_batched(
            || input("doc.md", bytes.clone()),
            |i| {
                let v = Box::new(MarkdownViewer::new(&i));
                snapshot::render(v, 120, 40, &[], Format::Text).unwrap()
            },
            BatchSize::LargeInput,
        )
    });
    g.finish();
}

// ───────────────────────────── code ─────────────────────────────

fn bench_code(c: &mut Criterion) {
    let big = rust_source(3 * MB + MB / 2, 51).into_bytes();
    let small = rust_source(256 << 10, 52).into_bytes();
    // Warm syntect's lazily loaded syntax set so it is not timed.
    let _ = CodeViewer::new(&input("w.rs", b"fn main() {}\n".to_vec()), false, None);
    let mut g = c.benchmark_group("code");
    g.sample_size(10);
    g.throughput(Throughput::Bytes(big.len() as u64));
    g.bench_function("open_render_top_3.5MB", |b| {
        b.iter_batched(
            || input("big.rs", big.clone()),
            |i| {
                let v = Box::new(CodeViewer::new(&i, false, None));
                snapshot::render(v, 120, 40, &[], Format::Text).unwrap()
            },
            BatchSize::LargeInput,
        )
    });
    g.throughput(Throughput::Bytes(small.len() as u64));
    let end = keys("G");
    g.bench_function("highlight_to_end_256KB", |b| {
        b.iter_batched(
            || input("small.rs", small.clone()),
            |i| {
                let v = Box::new(CodeViewer::new(&i, false, None));
                snapshot::render(v, 120, 40, &end, Format::Text).unwrap()
            },
            BatchSize::LargeInput,
        )
    });
    // Search highlighting re-scans every visible line each frame.
    let search = keys(&format!("/self<enter>{}", "<pgdn>".repeat(20)));
    g.bench_function("search_scroll_256KB", |b| {
        b.iter_batched(
            || input("small.rs", small.clone()),
            |i| {
                let v = Box::new(CodeViewer::new(&i, false, None));
                snapshot::render(v, 120, 40, &search, Format::Text).unwrap()
            },
            BatchSize::LargeInput,
        )
    });
    g.finish();
}

criterion_group!(
    benches,
    bench_detect,
    bench_tree,
    bench_table,
    bench_log,
    bench_markdown,
    bench_code
);
criterion_main!(benches);

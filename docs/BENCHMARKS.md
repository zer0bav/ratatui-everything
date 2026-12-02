# Benchmarks

Two layers:

- **`benches/cli.sh`**: end to end with [hyperfine](https://github.com/sharkdp/hyperfine). This is
  what a person or an agent (through MCP) actually waits for: process start, read, detect, parse,
  render one frame.
- **`cargo bench`**: criterion micro benchmarks of the hot paths (`benches/data.rs`,
  `benches/binary.rs`). Inputs are generated in memory and are deterministic.

```sh
cargo build --release
benches/cli.sh target/release/rte                 # one binary
benches/cli.sh old/rte new/rte                    # compare two builds in one run
cargo bench --bench data                          # detect, tree, table, log, markdown, code
cargo bench --bench binary                        # analyze, strings, entropy, hex, binary view, dir
```

`cli.sh` writes its inputs once to `~/.cache/rte-bench` (about 150 MB, on disk): a 15 MB JSON
document with 120k objects, a 200k row CSV, a 300k line log (10% JSON lines), a 2k section
markdown file, 32 MiB of random bytes, and the largest shared library it finds (here
`libLLVM.so`, 165 MB).

## End to end, v0.1.0 → current

Mean wall time, both binaries in the same hyperfine run (Linux, x86-64, release build).

| Command | before | after | speedup |
|---|---:|---:|---:|
| `rte inspect libLLVM.so` (165 MB ELF) | 2363 ms | 970 ms | **2.4×** |
| `rte snapshot libLLVM.so --keys 4` (imports tab) | 1894 ms | 832 ms | **2.3×** |
| `rte snapshot libLLVM.so --keys 6` (strings tab) | 1916 ms | 814 ms | **2.4×** |
| `rte snapshot random.bin` + hex search `de ad be ef` (32 MiB) | 115 ms | 21.5 ms | **5.4×** |
| `rte inspect big.log` (300k lines) | 297 ms | 149 ms | **2.0×** |
| `rte snapshot big.log --keys /ERROR<enter>` | 467 ms | 191 ms | **2.4×** |
| `rte snapshot big.csv` sorted by a column (200k rows) | 564 ms | 238 ms | **2.4×** |
| `rte snapshot big.md` | 796 ms | 337 ms | **2.4×** |
| `rte inspect big.json` (15 MB) | 562 ms | 522 ms | 1.1× |
| `rte snapshot big.json` | 487 ms | 498 ms | — |
| `rte snapshot big.json --keys E` (expand all) | 576 ms | 589 ms | — |
| `rte inspect big.csv` | 574 ms | 599 ms | — |

The JSON rows are dominated by building the `serde_json::Value` tree, which did not change.
Interactive expand/collapse in the tree is now incremental (only the toggled subtree is touched)
instead of rebuilding every visible row, which matters while browsing, not in a one-shot snapshot.

## Hot paths (criterion medians)

| Benchmark | before | after |
|---|---:|---:|
| `strings/random_16MiB_min8` | 205.6 ms | 19.2 ms |
| `strings/mix_16MiB` (ASCII + UTF-16 + noise) | 246.9 ms | 54.4 ms |
| `strings/big_elf` | 227.1 ms | 77.5 ms |
| `hex/find_text_16MiB` | 53.9 ms | 1.14 ms |
| `hex/find_bytes_16MiB` | 50.1 ms | 1.18 ms |
| `hex/find_back_16MiB` | 45.0 ms | 6.6 ms |
| `hex/hexdump_64KiB` | 3.53 ms | 0.45 ms |
| `hex/render_120x40_search64_nearmiss` | 890 µs | 491 µs |
| `analyze/big_elf` (25 MB) | 54.7 ms | 34.2 ms |
| `binary_view/open/big_elf` | 388.7 ms | 156.2 ms |
| `entropy/profile_16MiB` | 11.2 ms | 9.0 ms |
| `dir/walk_all_entries_interactive` (holding `j` over 50 MB files) | 538 ms | 1.57 ms |

## What changed

- **Strings**: a 64-byte bitmask scan for printable runs instead of a byte loop, `memchr` for
  UTF-16LE candidates, no allocation until a run qualifies, allocation-free IOC tagging.
- **Toolchain detection**: one pass in 256 KiB blocks with prebuilt finders, instead of up to 17
  full `memmem` passes over the file.
- **Hex**: `memmem` search; matches computed once per frame for the visible window instead of a
  needle check at every byte; no per-byte `format!`.
- **Explorer**: files over 1 MiB are previewed after the selection rests on them for 150 ms, so
  scrolling past big files no longer blocks. Headless rendering (`snapshot`, MCP) still builds
  every preview synchronously, so output stays deterministic.
- **Detection**: a single-pass JSON validator replaces a full `serde_json` parse (fuzzed to agree
  with serde_json on every input).
- **Tree**: incremental expand/collapse, one reused pointer buffer, faster hash set.
- **Table**: sort keys computed once per row, allocation-free case-insensitive filtering.
- **Logs**: JSON log lines parsed without building a full `Value`; raw text kept only for JSON
  lines; `memchr` line splitting.
- **Markdown**: fewer allocations per rendered line.

Every optimization is checked against the previous implementation in unit tests, and the
`rte snapshot` / `rte inspect` output of all fixtures was compared byte for byte before and after.
The one intended difference: image dominant colors with equal counts used to come out in
`HashMap` order (random per run); ties are now broken by color.

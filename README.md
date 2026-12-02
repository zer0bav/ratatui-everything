# ratatui-everything

**Open anything as a TUI.** One command, auto-detected: JSON, YAML, TOML, CSV, markdown,
source code, logs, live streams, images, directories, and **ELF / PE / Mach-O binaries** with
checksec-style hardening checks and capability findings. It also ships an **MCP server**, so AI
agents get the same engine you do.

```sh
rte data.json            # collapsible tree, search, copy jq paths
rte users.csv            # sortable, filterable table
rte suspicious.exe       # PE/ELF/Mach-O: hardening, findings, sections, imports, strings, hex
rte app.log              # level colors, filters, follows the file like tail -f
tail -f app.log | rte    # live stream with a lines/sec sparkline
curl -s api/users | rte  # piped JSON opens as a tree
rte README.md            # rendered markdown with highlighted code blocks
rte logo.png             # kitty / sixel / iTerm2 / halfblocks, picked automatically
rte                      # file explorer with a live preview of everything above
```

<p align="center"><img src="docs/pe.svg" alt="PE binary overview: hardening checks, findings, section entropy" width="860"></p>

## Why

Every format has its own viewer: `jq`, `less`, `csvlook`, `readelf`, `checksec`, `strings`,
`xxd`, `glow`, `lnav`, `ranger`... `rte` is one binary and one set of keys for all of them, and it
picks the right view for you. Press `Enter` on anything and it opens a nested view: a JSON string
that is itself JSON, a CSV row, a JSON log line, a file in the explorer. `Esc` goes back.

## Install

```sh
cargo install --git https://github.com/zer0bav/ratatui-everything
```

The binary is called `rte`. Rust 1.88+.

## What it opens

| Input | View |
|---|---|
| JSON, JSON Lines, YAML (multi-doc), TOML | Collapsible tree, depth levels `1-9`, search, `y` copies the jq path (OSC 52), `Enter` on a JSON-in-a-string opens it |
| CSV / TSV (delimiter sniffed) | Table with sort (`s`), filter (`/`), column navigation, `Enter` shows the row as a tree |
| **ELF / PE / Mach-O** | Overview (header, hardening, findings, section entropy, file entropy profile), Sections, Symbols (Rust symbols demangled), Imports (tagged by capability), Exports, Strings (IOC tags), Hex. `Enter` on a section, symbol, export or string jumps into the hex view |
| Any other binary | Colored hex + ASCII, goto (`:` `0x400`, `+0x10`), search text or bytes (`/x:de ad be ef`), value inspector, block entropy |
| Logs, piped stdin | Live follow, level colors, `/` filter (`!text` excludes), `L` minimum level, JSON log lines reformatted, rate sparkline |
| Markdown | Headings, lists, task lists, quotes, tables, syntax-highlighted code blocks, outline (`o`), heading jumps (`[` `]`) |
| Source code / text | Syntax highlighting (syntect), line numbers, search, goto line |
| Images (png, jpg, gif, webp, bmp, ico, tiff, qoi, pnm, tga) | Best graphics protocol your terminal supports, metadata, dominant colors |
| Directories | Explorer with live preview of any of the above, filter, hidden files, sort by name/size/time |

<p align="center"><img src="docs/explorer.svg" alt="File explorer with live JSON preview" width="760"></p>

<details>
<summary>More screenshots</summary>

<p align="center"><img src="docs/json.svg" alt="JSON tree" width="640"></p>
<p align="center"><img src="docs/csv.svg" alt="CSV table sorted by a column" width="700"></p>
<p align="center"><img src="docs/log.svg" alt="Log viewer with level colors" width="700"></p>
<p align="center"><img src="docs/elf-imports.svg" alt="ELF imports tab" width="760"></p>

</details>

### Binary analysis

The binary viewer is a small triage tool on its own:

- **Hardening**: PIE, NX, RELRO (partial/full), stack canary, FORTIFY, stripped, RPATH for ELF;
  ASLR, high-entropy VA, DEP, CFG, SEH, Authenticode signature, .NET for PE; PIE, NX stack,
  canary, ARC, code signature, encryption for Mach-O.
- **Findings**: capabilities from imports (process injection, credential access, keylogging,
  downloader, anti-debugging, privilege changes, persistence, dynamic API resolution,
  network, crypto...), W^X sections, high-entropy (packed/encrypted) sections, packer section
  names (UPX, ASPack, Themida, VMProtect...), entry point outside code, PE overlays, TLS callbacks,
  suspiciously few imports.
- **Toolchain hints**: Rust, Go, GCC, Clang, MSVC (Rich header), .NET, PyInstaller, Nuitka,
  Delphi, AutoIt, Electron, MinGW.
- **Strings** tagged as `url`, `ip`, `path`, `registry`, `module`, `email`, `secret?`, `format`.

## For AI agents: MCP server

`rte mcp` speaks the [Model Context Protocol](https://modelcontextprotocol.io) over stdio, so
Claude Code, opencode, Codex, Cursor, Gemini CLI and any other MCP client can read files the way
you do. No daemon, no network, read-only. Tested end to end with Claude Code and opencode.

**Claude Code**

```sh
claude mcp add rte -- rte mcp            # add --scope user to have it in every project
```

**opencode** (`opencode.json`)

```json
{ "mcp": { "rte": { "type": "local", "command": ["rte", "mcp"] } } }
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.rte]
command = "rte"
args = ["mcp"]
```

**Cursor, Gemini CLI, Claude Desktop, Windsurf...** (`mcpServers` block)

```json
{ "mcpServers": { "rte": { "command": "rte", "args": ["mcp"] } } }
```

| Tool | What it returns |
|---|---|
| `detect` | Kind, MIME type and size (reads 8 KiB) |
| `inspect` | Structured JSON summary: data shape and keys, CSV column stats, log level counts and first errors, markdown outline, image colors, binary hardening/findings/sections/imports/strings, typed directory listing |
| `render` | The TUI rendered as text, after an optional key script (`"3"`, `"/error<enter>"`, `"jj<enter>"`) — the agent sees exactly what you see |
| `hexdump` | `hexdump -C` of a byte range |
| `strings` | Strings with offsets and IOC tags, filterable |
| `query` | JSON-pointer lookup in JSON / JSONL / YAML / TOML |

Clients prefix tools with the server name, so they show up as `mcp__rte__inspect` in Claude Code
and `rte_inspect` in opencode. Relative paths resolve against the directory the client starts the
server in (normally your project). Example prompts that work well:

> *Triage ./dropper.exe with rte: hardening, capability findings, suspicious strings.*
> *Use rte to render app.log filtered to errors and tell me what failed first.*

The same output is available without MCP:

```sh
rte inspect malware.exe | jq .findings
rte snapshot data.json --size 100x30 --keys "E/version<enter>"
rte snapshot app.log --format ansi      # with colors
rte snapshot sample.exe --format svg > shot.svg
```

The screenshots in this README were made with `rte snapshot --format svg`.

## Keys

Same keys everywhere; `?` shows the ones specific to the current view.

| Key | Action |
|---|---|
| `j` `k` / arrows | move |
| `g` `G`, `PgUp` `PgDn`, `Ctrl-d` `Ctrl-u` | top / bottom, page, half page |
| `/` | search or filter |
| `n` `N` | next / previous match |
| `Enter` | open / drill in |
| `Esc` / `q` | back (closes a nested view) |
| `Q` / `Ctrl-C` | quit |
| `Tab`, `1-7` | switch tab (binaries) |
| `?` | help |

## Options

```text
rte [TARGET] [--as KIND]       open TARGET (file, dir or - for stdin)
rte inspect TARGET [--compact] JSON summary
rte snapshot TARGET [--size WxH] [--keys KEYS] [--format text|ansi|svg]
rte mcp                        MCP server on stdio
```

`--as` forces a viewer: `json jsonl yaml toml csv tsv markdown image elf pe macho code text log hex dir`.

Image protocol detection only queries terminals that are likely to answer (kitty, WezTerm,
ghostty, iTerm2, foot, Konsole, Windows Terminal...). Set `RTE_GRAPHICS=1` to force the query or
`RTE_GRAPHICS=0` to always use halfblocks.

## Building

```sh
cargo build --release
cargo test
examples/build-fixtures.sh   # rebuilds the sample ELF/PE (needs clang, lld, llvm-dlltool)
cargo bench                  # criterion benches; benches/cli.sh for end-to-end hyperfine runs
```

Numbers and what was optimized: [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Opening a 165 MB
`libLLVM.so` takes under a second.

`examples/` has one file of every kind to try: `rte examples`.
`examples/sample.exe` is a harmless fixture: it imports injection and network APIs so the
findings light up, but never calls them.

Built with [ratatui](https://ratatui.rs), [goblin](https://github.com/m4b/goblin),
[syntect](https://github.com/trishume/syntect), [pulldown-cmark](https://github.com/pulldown-cmark/pulldown-cmark)
and [ratatui-image](https://github.com/benjajaja/ratatui-image).

## License

MIT

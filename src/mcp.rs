//! Model Context Protocol server over stdio (JSON-RPC 2.0, newline-delimited).
//! Gives AI agents the same engine: detect, inspect, render the TUI as text, hexdump, strings, query.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};

use crate::detect::{self, Kind};
use crate::source;
use crate::viewer::{self, hex, tree};
use crate::{analysis, snapshot};

const SUPPORTED: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "ratatui-everything (rte) understands almost any file: JSON/YAML/TOML/JSONL, CSV/TSV, \
markdown, source code, logs, images, ELF/PE/Mach-O binaries and directories. Start with inspect for a structured \
summary (binaries include hardening checks, capability findings from imports, sections with entropy and interesting \
strings). Use render to see exactly what the TUI shows a human, query for JSON-pointer lookups in structured \
data, and hexdump / strings for raw bytes.";

fn tools() -> Value {
    let path = json!({"type": "string", "description": "File or directory path (absolute, relative to the server's cwd, or starting with ~)"});
    let kinds: Vec<&str> = <Kind as clap::ValueEnum>::value_variants()
        .iter()
        .map(|k| k.name())
        .collect();
    let as_kind = json!({"type": "string", "enum": kinds, "description": "Force a viewer instead of auto-detecting"});
    json!([
        {
            "name": "detect",
            "title": "Detect file kind",
            "description": "Detect what a file or directory is (kind, MIME type, size). Cheap: reads only the first 8 KiB.",
            "inputSchema": {"type": "object", "properties": {"path": path}, "required": ["path"]},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "inspect",
            "title": "Inspect anything",
            "description": "Structured JSON summary of a file or directory. JSON/YAML/TOML: shape and top-level keys. CSV: column types and stats. Logs: level counts, first errors, tail. Markdown: outline and links. Images: size and dominant colors. ELF/PE/Mach-O: header, hardening (PIE/NX/RELRO/canary/ASLR/DEP/CFG/signature), capability findings from imports (injection, anti-debug, network...), packer hints, sections with entropy, imports/exports, interesting strings (URLs, IPs, paths, registry keys). Directories: typed listing.",
            "inputSchema": {"type": "object", "properties": {"path": path, "as": as_kind}, "required": ["path"]},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "render",
            "title": "Render the TUI as text",
            "description": "Render the interactive terminal UI for a file headlessly and return the screen as plain text — exactly what a human sees in rte. Optionally replay keys first, e.g. '3' (imports tab of a binary), '/error<enter>' (filter a log), 'jjj<enter>' (navigate a tree). Special keys: <enter> <esc> <tab> <s-tab> <up> <down> <left> <right> <pgup> <pgdn> <home> <end> <bs> <space> <c-d>.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "width": {"type": "integer", "minimum": 40, "maximum": 400, "default": 120},
                    "height": {"type": "integer", "minimum": 10, "maximum": 200, "default": 40},
                    "keys": {"type": "string", "description": "Key script to replay before rendering"},
                    "as": as_kind
                },
                "required": ["path"]
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "hexdump",
            "title": "Hex dump",
            "description": "hexdump -C style dump of a byte range of a file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "offset": {"type": "integer", "minimum": 0, "default": 0, "description": "Start offset (bytes)"},
                    "length": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 256}
                },
                "required": ["path"]
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "strings",
            "title": "Extract strings",
            "description": "Extract ASCII and UTF-16LE strings with file offsets and tags (url, ip, path, registry, module, email, secret?, format).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "min_len": {"type": "integer", "minimum": 3, "default": 5},
                    "filter": {"type": "string", "description": "Case-insensitive substring filter"},
                    "tagged_only": {"type": "boolean", "default": false, "description": "Only return strings with an IOC-style tag"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 5000, "default": 300}
                },
                "required": ["path"]
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "query",
            "title": "Query structured data",
            "description": "Read a value from JSON, JSON Lines, YAML or TOML by JSON pointer (RFC 6901), e.g. '/dependencies/serde' or '/items/0/name'. Empty pointer returns the whole document (truncated if large).",
            "inputSchema": {
                "type": "object",
                "properties": {"path": path, "pointer": {"type": "string", "default": ""}, "as": as_kind},
                "required": ["path"]
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }
    ])
}

fn resolve(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/")
        && let Ok(h) = std::env::var("HOME")
    {
        return PathBuf::from(h).join(rest);
    }
    PathBuf::from(p)
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn arg_u64(a: &Value, k: &str, default: u64) -> u64 {
    a.get(k).and_then(Value::as_u64).unwrap_or(default)
}

fn arg_kind(a: &Value) -> Result<Option<Kind>> {
    match arg_str(a, "as") {
        None | Some("") => Ok(None),
        Some(s) => <Kind as clap::ValueEnum>::from_str(s, true)
            .map(Some)
            .map_err(|e| anyhow!(e)),
    }
}

fn truncate_json(v: &Value, max: usize) -> String {
    let s = serde_json::to_string_pretty(v).unwrap_or_default();
    if s.len() <= max {
        s
    } else {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        format!(
            "{}\n… (truncated, {} bytes total; narrow it with a deeper pointer)",
            &s[..cut],
            s.len()
        )
    }
}

pub fn call_tool(name: &str, a: &Value) -> Result<String> {
    // Tool names used to carry an `rte_` prefix; clients already namespace them by server.
    let name = name.strip_prefix("rte_").unwrap_or(name);
    let path = resolve(arg_str(a, "path").context("missing 'path'")?);
    match name {
        "detect" => {
            let meta = std::fs::metadata(&path).with_context(|| format!("{}", path.display()))?;
            let kind = viewer::dir::quick_kind(&path).unwrap_or(Kind::Hex);
            let mime = if meta.is_dir() {
                None
            } else {
                let mut buf = vec![0u8; 8192];
                let n = std::io::Read::read(&mut std::fs::File::open(&path)?, &mut buf)?;
                infer::get(&buf[..n]).map(|t| t.mime_type().to_string())
            };
            Ok(serde_json::to_string_pretty(&json!({
                "path": path.display().to_string(),
                "kind": kind.name(),
                "mime": mime,
                "size": if meta.is_dir() { Value::Null } else { json!(meta.len()) },
            }))?)
        }
        "inspect" => {
            let v = viewer::open_path(&path, arg_kind(a)?)?;
            Ok(truncate_json(&v.inspect(), 200_000))
        }
        "render" => {
            let v = viewer::open_path(&path, arg_kind(a)?)?;
            let w = arg_u64(a, "width", 120).clamp(40, 400) as u16;
            let h = arg_u64(a, "height", 40).clamp(10, 200) as u16;
            let keys = snapshot::parse_keys(arg_str(a, "keys").unwrap_or(""));
            snapshot::render(v, w, h, &keys, snapshot::Format::Text)
        }
        "hexdump" => {
            let data = source::read_file(&path)?;
            let off = arg_u64(a, "offset", 0) as usize;
            let len = arg_u64(a, "length", 256).clamp(1, 65536) as usize;
            if off >= data.len() && !data.is_empty() {
                return Err(anyhow!(
                    "offset {off} is past the end of the file ({} bytes)",
                    data.len()
                ));
            }
            Ok(hex::hexdump(&data, off, len))
        }
        "strings" => {
            let data = source::read_file(&path)?;
            let min = arg_u64(a, "min_len", 5).max(3) as usize;
            let limit = arg_u64(a, "limit", 300).clamp(1, 5000) as usize;
            let filter = arg_str(a, "filter").unwrap_or("").to_lowercase();
            let tagged = a
                .get("tagged_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let all = analysis::strings::extract(&data, min, 500_000);
            let total = all.len();
            let mut out = String::new();
            let mut n = 0;
            for s in all.iter().filter(|s| {
                (!tagged || !s.tag.is_empty())
                    && (filter.is_empty() || s.text.to_lowercase().contains(&filter))
            }) {
                if n == limit {
                    out.push_str("… (limit reached)\n");
                    break;
                }
                let tag = if s.tag.is_empty() {
                    String::new()
                } else {
                    format!("[{}] ", s.tag)
                };
                out.push_str(&format!(
                    "0x{:08x} {} {tag}{}\n",
                    s.offset,
                    if s.wide { "W" } else { "A" },
                    s.text
                ));
                n += 1;
            }
            Ok(format!(
                "{n} shown of {total} strings (min_len {min})\n{out}"
            ))
        }
        "query" => {
            let data = source::read_file(&path)?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let kind = arg_kind(a)?.unwrap_or_else(|| detect::detect(Some(&name), &data));
            if !matches!(kind, Kind::Json | Kind::Jsonl | Kind::Yaml | Kind::Toml) {
                return Err(anyhow!(
                    "query needs JSON, JSONL, YAML or TOML; this file looks like {}",
                    kind.name()
                ));
            }
            let root = tree::parse_value(&data, kind)?;
            let ptr = arg_str(a, "pointer").unwrap_or("");
            let v = root
                .pointer(ptr)
                .ok_or_else(|| anyhow!("pointer {ptr:?} not found"))?;
            Ok(truncate_json(v, 100_000))
        }
        other => Err(anyhow!("unknown tool {other}")),
    }
}

fn handle(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(SUPPORTED[0]);
            let version = if SUPPORTED.contains(&asked) {
                asked
            } else {
                SUPPORTED[0]
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "ratatui-everything", "title": "rte — open anything", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            // Panics in a parser must not kill the server.
            let res = std::panic::catch_unwind(|| call_tool(name, &args))
                .unwrap_or_else(|_| Err(anyhow!("internal error while handling {name}")));
            Ok(match res {
                Ok(text) => json!({"content": [{"type": "text", "text": text}], "isError": false}),
                Err(e) => {
                    json!({"content": [{"type": "text", "text": format!("error: {e:#}")}], "isError": true})
                }
            })
        }
        "resources/list" => Ok(json!({"resources": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, msg)) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
        }
    })
}

pub fn serve() -> Result<()> {
    std::panic::set_hook(Box::new(|_| {}));
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(Value::Array(batch)) => {
                let r: Vec<Value> = batch.iter().filter_map(handle).collect();
                (!r.is_empty()).then(|| Value::Array(r))
            }
            Ok(req) => handle(&req),
            Err(e) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}}),
            ),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{}", serde_json::to_string(&r)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

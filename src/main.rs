//! rte — ratatui-everything: open anything as a TUI.

mod analysis;
mod app;
mod detect;
mod mcp;
mod snapshot;
mod source;
mod theme;
mod viewer;
mod widgets;

use std::io::IsTerminal;

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};

use detect::Kind;
use source::Target;

#[derive(Parser)]
#[command(
    name = "rte",
    version,
    about = "ratatui-everything: open anything as a TUI",
    long_about = "Open anything as a TUI: JSON, YAML, TOML, CSV, markdown, code, logs, images, \
ELF/PE/Mach-O binaries, directories and piped stdin. One command, auto-detected.\n\n\
Examples:\n  rte data.json\n  rte ./target/release/app\n  rte malware.exe\n  tail -f app.log | rte\n  \
curl -s api.example.com/users | rte\n  rte inspect suspicious.bin\n  rte snapshot README.md --size 100x30\n  rte mcp",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// File, directory or `-` for stdin. Default: stdin when piped, else the current directory
    target: Option<String>,
    /// Force a viewer instead of auto-detecting
    #[arg(long = "as", value_enum)]
    as_kind: Option<Kind>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print a structured JSON summary of TARGET (what AI agents see)
    Inspect {
        target: String,
        #[arg(long = "as", value_enum)]
        as_kind: Option<Kind>,
        /// Single-line JSON
        #[arg(long)]
        compact: bool,
    },
    /// Render TARGET's TUI to stdout without a terminal
    Snapshot {
        target: String,
        /// Screen size as WIDTHxHEIGHT
        #[arg(long, default_value = "120x40")]
        size: String,
        /// Keys to replay first, e.g. "3" or "/error<enter>"
        #[arg(long, default_value = "")]
        keys: String,
        /// Keep colors (ANSI escape codes); same as --format ansi
        #[arg(long)]
        ansi: bool,
        /// Output format: plain text, ANSI colors, or an SVG screenshot
        #[arg(long, value_enum, default_value = "text")]
        format: snapshot::Format,
        #[arg(long = "as", value_enum)]
        as_kind: Option<Kind>,
    },
    /// Run the MCP server on stdio, for AI agents (e.g. `claude mcp add rte -- rte mcp`)
    Mcp,
}

fn default_target(t: Option<String>) -> Target {
    match t {
        Some(s) => Target::parse(&s),
        None if !std::io::stdin().is_terminal() => Target::Stdin,
        None => Target::Path(".".into()),
    }
}

fn parse_size(s: &str) -> Result<(u16, u16)> {
    let (w, h) = s
        .split_once(['x', 'X'])
        .ok_or_else(|| anyhow!("size must look like 120x40"))?;
    Ok((w.trim().parse()?, h.trim().parse()?))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(Cmd::Mcp) => mcp::serve(),
        Some(Cmd::Inspect {
            target,
            as_kind,
            compact,
        }) => {
            let v = viewer::open(&Target::parse(&target), as_kind, false)?;
            let j = v.inspect();
            println!(
                "{}",
                if compact {
                    serde_json::to_string(&j)?
                } else {
                    serde_json::to_string_pretty(&j)?
                }
            );
            Ok(())
        }
        Some(Cmd::Snapshot {
            target,
            size,
            keys,
            ansi,
            format,
            as_kind,
        }) => {
            let format = if ansi { snapshot::Format::Ansi } else { format };
            let (w, h) = parse_size(&size)?;
            let v = viewer::open(&Target::parse(&target), as_kind, false)?;
            print!(
                "{}",
                snapshot::render(v, w, h, &snapshot::parse_keys(&keys), format)?
            );
            Ok(())
        }
        None => {
            if !std::io::stdout().is_terminal() {
                return Err(anyhow!(
                    "stdout is not a terminal; use `rte inspect` or `rte snapshot` for non-interactive output"
                ));
            }
            let target = default_target(cli.target);
            app::run(|| viewer::open(&target, cli.as_kind, true))
        }
    }
}

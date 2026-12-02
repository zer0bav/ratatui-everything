//! The `Viewer` trait and the dispatcher that picks one for any input.

pub mod binary;
pub mod code;
pub mod dir;
pub mod hex;
pub mod image;
pub mod log;
pub mod markdown;
pub mod table;
pub mod tree;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::KeyEvent;
use ratatui::layout::Rect;
use serde_json::{Value, json};

use crate::detect::{self, Kind};
use crate::source::{self, Bytes, StdinData, Target};

/// What a viewer wants the app to do after a key press.
pub enum Action {
    /// The viewer did not use the key; the app may apply global bindings.
    Unhandled,
    None,
    Push(Box<dyn Viewer>),
    Status(String),
}

pub trait Viewer {
    /// Short title for the breadcrumb bar.
    fn title(&self) -> String;
    fn kind(&self) -> Kind;
    fn render(&mut self, f: &mut Frame, area: Rect);
    fn handle_key(&mut self, key: KeyEvent) -> Action;
    /// Key hints shown in the footer and the help screen.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        Vec::new()
    }
    /// Structured summary for `rte inspect` and the MCP server.
    fn inspect(&self) -> Value;
    /// Called periodically; return true if a redraw is needed (streaming input).
    fn tick(&mut self) -> bool {
        false
    }
    /// True while a text prompt is focused, so global keys such as `q` are typed instead.
    fn capturing(&self) -> bool {
        false
    }
}

/// Everything known about an input before choosing a viewer.
pub struct Input {
    pub name: String,
    pub path: Option<PathBuf>,
    pub bytes: Bytes,
}

/// Open any target with an optional forced kind.
pub fn open(target: &Target, forced: Option<Kind>, interactive: bool) -> Result<Box<dyn Viewer>> {
    match target {
        Target::Path(p) => open_path(p, forced),
        Target::Stdin => {
            // Interactive: decide quickly whether stdin is a document or a stream.
            let wait = if interactive && forced.is_none() {
                Some(Duration::from_millis(400))
            } else {
                None
            };
            match source::read_stdin(wait) {
                StdinData::Complete(data) => {
                    let kind = forced.unwrap_or_else(|| detect::detect(None, &data));
                    open_bytes(
                        Input {
                            name: "stdin".into(),
                            path: None,
                            bytes: source::owned(data),
                        },
                        kind,
                    )
                }
                StdinData::Streaming { prefix, rx } => {
                    Ok(Box::new(log::LogViewer::streaming("stdin", prefix, rx)))
                }
            }
        }
    }
}

pub fn open_path(path: &Path, forced: Option<Kind>) -> Result<Box<dyn Viewer>> {
    let meta = std::fs::metadata(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    if meta.is_dir() {
        return Ok(Box::new(dir::DirViewer::new(path)?));
    }
    let bytes = source::read_file(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let kind = forced.unwrap_or_else(|| detect::detect(Some(&name), &bytes));
    open_bytes(
        Input {
            name,
            path: Some(path.to_path_buf()),
            bytes,
        },
        kind,
    )
}

/// Build the viewer for `kind`, falling back to text or hex if parsing fails.
pub fn open_bytes(input: Input, kind: Kind) -> Result<Box<dyn Viewer>> {
    let built: Result<Box<dyn Viewer>> = match kind {
        Kind::Dir => match &input.path {
            Some(p) => dir::DirViewer::new(p).map(|v| Box::new(v) as Box<dyn Viewer>),
            None => Err(anyhow::anyhow!("not a directory")),
        },
        Kind::Json | Kind::Jsonl | Kind::Yaml | Kind::Toml => {
            tree::TreeViewer::parse(&input, kind).map(|v| Box::new(v) as _)
        }
        Kind::Csv | Kind::Tsv => table::TableViewer::parse(&input, kind).map(|v| Box::new(v) as _),
        Kind::Markdown => Ok(Box::new(markdown::MarkdownViewer::new(&input))),
        Kind::Image => image::ImageViewer::new(&input).map(|v| Box::new(v) as _),
        Kind::Elf | Kind::Pe | Kind::Macho => {
            binary::BinaryViewer::new(&input).map(|v| Box::new(v) as _)
        }
        Kind::Code | Kind::Text => Ok(Box::new(code::CodeViewer::new(
            &input,
            kind == Kind::Text,
            None,
        ))),
        Kind::Log => Ok(Box::new(log::LogViewer::from_input(&input))),
        Kind::Hex => Ok(Box::new(hex::HexViewer::new(
            &input.name,
            input.bytes.clone(),
        ))),
    };
    match built {
        Ok(v) => Ok(v),
        Err(e) => {
            let note = format!("could not open as {}: {e:#}", kind.name());
            if detect::is_binary(&input.bytes[..input.bytes.len().min(8192)]) {
                let mut h = hex::HexViewer::new(&input.name, input.bytes.clone());
                h.notice = Some(note);
                Ok(Box::new(h))
            } else {
                Ok(Box::new(code::CodeViewer::new(&input, true, Some(note))))
            }
        }
    }
}

/// Common header for inspect output.
pub fn base_info(name: &str, kind: Kind, size: usize) -> Value {
    json!({ "name": name, "kind": kind.name(), "size": size })
}

/// Merge `extra` object keys into `base`.
pub fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(b), Value::Object(e)) = (base.as_object_mut(), extra) {
        b.extend(e);
    }
    base
}

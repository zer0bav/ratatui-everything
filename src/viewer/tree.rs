//! Collapsible tree for JSON, JSON Lines, YAML and TOML (all normalized to `serde_json::Value`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

use anyhow::{Context, Result};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use unicode_width::UnicodeWidthStr;

use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::Kind;
use crate::theme;
use crate::widgets::{LowerFinder, Prompt, PromptEvent, Scroll, ellipsize, osc52_copy};

/// Pointers of expanded containers. Looked up once per container on every rebuild, so it uses
/// a fast non-cryptographic hash (FxHash) instead of SipHash.
type PtrSet = HashSet<String, BuildHasherDefault<FxHasher>>;

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(K);
        }
        for &b in chunks.remainder() {
            self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(K);
        }
    }
    fn write_u8(&mut self, b: u8) {
        self.write(&[b]);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

struct Row {
    ptr: String,
    depth: usize,
    label: Label,
}

/// How a row is labelled; key text is recovered from the row's pointer when drawn.
#[derive(Clone, Copy)]
enum Label {
    Root,
    Key,
    Index(usize),
}

fn is_container(v: &Value) -> bool {
    matches!(v, Value::Object(_) | Value::Array(_))
}

/// Append `/key` (escaped as a JSON pointer segment) to `ptr`.
fn push_key(ptr: &mut String, k: &str) {
    ptr.push('/');
    if k.contains(['~', '/']) {
        ptr.push_str(&esc(k));
    } else {
        ptr.push_str(k);
    }
}

/// Append `/i` to `ptr`.
fn push_index(ptr: &mut String, i: usize) {
    use std::fmt::Write;
    let _ = write!(ptr, "/{i}");
}

/// Append the row of `v` (at `ptr`) and the rows of its open descendants, in display order.
fn push_rows(
    v: &Value,
    ptr: &mut String,
    depth: usize,
    label: Label,
    exp: &PtrSet,
    rows: &mut Vec<Row>,
) {
    rows.push(Row {
        ptr: ptr.clone(),
        depth,
        label,
    });
    if is_container(v) && exp.contains(ptr.as_str()) {
        push_children(v, ptr, depth, exp, rows);
    }
}

/// Rows for the children of the open container `v` shown at `depth`.
fn push_children(v: &Value, ptr: &mut String, depth: usize, exp: &PtrSet, rows: &mut Vec<Row>) {
    let base = ptr.len();
    match v {
        Value::Object(o) => {
            for (k, c) in o {
                push_key(ptr, k);
                push_rows(c, ptr, depth + 1, Label::Key, exp, rows);
                ptr.truncate(base);
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                push_index(ptr, i);
                push_rows(c, ptr, depth + 1, Label::Index(i), exp, rows);
                ptr.truncate(base);
            }
        }
        _ => {}
    }
}

pub struct TreeViewer {
    name: String,
    kind: Kind,
    root: Value,
    size: usize,
    expanded: PtrSet,
    rows: Vec<Row>,
    scroll: Scroll,
    page: usize,
    prompt: Prompt,
    needle: String,
    matches: Vec<String>,
    match_idx: usize,
}

/// Parse any supported structured text into a JSON value.
pub fn parse_value(bytes: &[u8], kind: Kind) -> Result<Value> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    Ok(match kind {
        Kind::Jsonl => {
            let text = String::from_utf8_lossy(bytes);
            Value::Array(
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| {
                        serde_json::from_str(l).unwrap_or_else(|_| Value::String(l.to_string()))
                    })
                    .collect(),
            )
        }
        Kind::Yaml => {
            let mut docs = Vec::new();
            for de in serde_norway::Deserializer::from_slice(bytes) {
                docs.push(Value::deserialize(de).context("invalid YAML")?);
            }
            match docs.len() {
                0 => Value::Null,
                1 => docs.pop().unwrap_or(Value::Null),
                _ => Value::Array(docs),
            }
        }
        Kind::Toml => {
            let text = std::str::from_utf8(bytes).context("TOML must be UTF-8")?;
            toml_to_json(text.parse::<toml::Table>().context("invalid TOML")?.into())
        }
        _ => serde_json::from_slice(bytes).context("invalid JSON")?,
    })
}

fn toml_to_json(v: toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Float(f) => json!(f),
        toml::Value::Boolean(b) => Value::Bool(b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => {
            Value::Object(t.into_iter().map(|(k, v)| (k, toml_to_json(v))).collect())
        }
    }
}

fn esc(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

fn unesc(k: &str) -> String {
    k.replace("~1", "/").replace("~0", "~")
}

/// `/a/0/b c` → `.a[0]["b c"]`
pub fn jq_path(ptr: &str) -> String {
    if ptr.is_empty() {
        return ".".into();
    }
    let mut out = String::new();
    for seg in ptr.split('/').skip(1) {
        let seg = unesc(seg);
        if seg.chars().all(|c| c.is_ascii_digit()) && !seg.is_empty() {
            out.push_str(&format!("[{seg}]"));
        } else if seg.chars().all(|c| c.is_alphanumeric() || c == '_') && !seg.is_empty() {
            out.push('.');
            out.push_str(&seg);
        } else {
            out.push_str(&format!(
                "[{}]",
                serde_json::to_string(&seg).unwrap_or_default()
            ));
        }
    }
    if out.starts_with('[') {
        out.insert(0, '.');
    }
    out
}

fn parent(ptr: &str) -> Option<&str> {
    ptr.rfind('/').map(|i| &ptr[..i])
}

fn count_nodes(v: &Value, cap: usize) -> usize {
    let mut n = 0;
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        n += 1;
        if n > cap {
            break;
        }
        match v {
            Value::Array(a) => stack.extend(a.iter()),
            Value::Object(o) => stack.extend(o.values()),
            _ => {}
        }
    }
    n
}

fn max_depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(max_depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(max_depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Infer a compact schema: objects merge keys across array items.
pub fn shape(v: &Value, depth: usize) -> Value {
    if depth == 0 {
        return json!(type_name(v));
    }
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .take(60)
                .map(|(k, v)| (k.clone(), shape(v, depth - 1)))
                .collect(),
        ),
        Value::Array(a) => {
            if a.is_empty() {
                return json!([]);
            }
            let mut merged: Option<Value> = None;
            for item in a.iter().take(50) {
                let s = shape(item, depth - 1);
                merged = Some(match (merged, s) {
                    (None, s) => s,
                    (Some(Value::Object(mut m)), Value::Object(n)) => {
                        for (k, v) in n {
                            m.entry(k).or_insert(v);
                        }
                        Value::Object(m)
                    }
                    (Some(m), s) if m == s => m,
                    (Some(m), s) => {
                        let a = m
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| type_name(&m).to_string());
                        let b = s
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| type_name(&s).to_string());
                        if a == b { m } else { json!(format!("{a}|{b}")) }
                    }
                });
            }
            json!([merged.unwrap_or(Value::Null)])
        }
        _ => json!(type_name(v)),
    }
}

impl TreeViewer {
    pub fn parse(input: &Input, kind: Kind) -> Result<Self> {
        let root = parse_value(&input.bytes, kind)?;
        Ok(Self::from_value(&input.name, kind, root, input.bytes.len()))
    }

    pub fn from_value(name: &str, kind: Kind, root: Value, size: usize) -> Self {
        let mut t = TreeViewer {
            name: name.to_string(),
            kind,
            root,
            size,
            expanded: PtrSet::default(),
            rows: Vec::new(),
            scroll: Scroll::default(),
            page: 10,
            prompt: Prompt::default(),
            needle: String::new(),
            matches: Vec::new(),
            match_idx: 0,
        };
        let level = if count_nodes(&t.root, 3000) < 3000 {
            3
        } else {
            1
        };
        t.expand_to(level);
        t
    }

    fn expand_to(&mut self, level: usize) {
        self.expanded.clear();
        // Only containers are ever inserted, so leaves are skipped without building a pointer.
        fn go(v: &Value, ptr: &mut String, d: usize, level: usize, out: &mut PtrSet) {
            if d >= level {
                return;
            }
            let base = ptr.len();
            match v {
                Value::Object(o) => {
                    if d + 1 < level {
                        for (k, c) in o.iter().filter(|(_, c)| is_container(c)) {
                            push_key(ptr, k);
                            go(c, ptr, d + 1, level, out);
                            ptr.truncate(base);
                        }
                    }
                    out.insert(ptr.clone());
                }
                Value::Array(a) => {
                    if d + 1 < level {
                        for (i, c) in a.iter().enumerate().take(10_000) {
                            if is_container(c) {
                                push_index(ptr, i);
                                go(c, ptr, d + 1, level, out);
                                ptr.truncate(base);
                            }
                        }
                    }
                    out.insert(ptr.clone());
                }
                _ => {}
            }
        }
        go(&self.root, &mut String::new(), 0, level, &mut self.expanded);
        self.rebuild();
    }

    fn rebuild(&mut self) {
        let sel_ptr = self.rows.get(self.scroll.sel).map(|r| r.ptr.clone());
        let mut rows = Vec::new();
        push_rows(
            &self.root,
            &mut String::new(),
            0,
            Label::Root,
            &self.expanded,
            &mut rows,
        );
        self.rows = rows;
        if let Some(p) = sel_ptr {
            self.select_ptr(&p);
        }
        self.scroll.clamp(self.rows.len());
    }

    /// Open or close the container shown at row `i`, touching only the rows of its subtree.
    /// Same result as updating `expanded` and calling `rebuild`, without re-walking everything.
    fn set_open(&mut self, i: usize, open: bool) {
        let Some(row) = self.rows.get(i) else {
            return;
        };
        let depth = row.depth;
        let mut ptr = row.ptr.clone();
        if open {
            if !self.expanded.insert(ptr.clone()) {
                return;
            }
            let Some(v) = self.root.pointer(&ptr) else {
                return;
            };
            let mut sub = Vec::new();
            push_children(v, &mut ptr, depth, &self.expanded, &mut sub);
            self.rows.splice(i + 1..i + 1, sub);
        } else {
            if !self.expanded.remove(&ptr) {
                return;
            }
            let end = self.rows[i + 1..]
                .iter()
                .position(|r| r.depth <= depth)
                .map_or(self.rows.len(), |p| i + 1 + p);
            self.rows.drain(i + 1..end);
        }
        self.scroll.clamp(self.rows.len());
    }

    fn select_ptr(&mut self, ptr: &str) {
        if let Some(i) = self.rows.iter().position(|r| r.ptr == ptr) {
            self.scroll.sel = i;
        }
    }

    fn reveal(&mut self, ptr: &str) {
        let mut p = parent(ptr);
        while let Some(q) = p {
            self.expanded.insert(q.to_string());
            p = parent(q);
        }
        self.rebuild();
        self.select_ptr(ptr);
    }

    fn sel_value(&self) -> Option<(&Row, &Value)> {
        let r = self.rows.get(self.scroll.sel)?;
        Some((r, self.root.pointer(&r.ptr)?))
    }

    fn run_search(&mut self) {
        self.matches.clear();
        let n = self.needle.to_lowercase();
        if n.is_empty() {
            return;
        }
        // Pointers are built in one reused buffer and only copied for hits.
        fn go(
            v: &Value,
            ptr: &mut String,
            key: Option<&str>,
            f: &mut LowerFinder,
            out: &mut Vec<String>,
        ) {
            if out.len() >= 10_000 {
                return;
            }
            let hit = key.is_some_and(|k| f.is_match(k))
                || match v {
                    Value::String(s) => f.is_match(s),
                    Value::Number(x) => x.to_string().contains(f.needle()),
                    Value::Bool(b) => b.to_string() == f.needle(),
                    _ => false,
                };
            if hit {
                out.push(ptr.clone());
            }
            let base = ptr.len();
            match v {
                Value::Object(o) => {
                    for (k, c) in o {
                        push_key(ptr, k);
                        go(c, ptr, Some(k), f, out);
                        ptr.truncate(base);
                    }
                }
                Value::Array(a) => {
                    for (i, c) in a.iter().enumerate() {
                        push_index(ptr, i);
                        go(c, ptr, None, f, out);
                        ptr.truncate(base);
                    }
                }
                _ => {}
            }
        }
        let mut f = LowerFinder::new(&n);
        go(
            &self.root,
            &mut String::new(),
            None,
            &mut f,
            &mut self.matches,
        );
    }

    fn jump_match(&mut self, delta: isize) -> Action {
        if self.matches.is_empty() {
            return Action::Status(format!("no match for '{}'", self.needle));
        }
        let n = self.matches.len() as isize;
        self.match_idx = ((self.match_idx as isize + delta).rem_euclid(n)) as usize;
        let p = self.matches[self.match_idx].clone();
        self.reveal(&p);
        Action::Status(format!(
            "match {}/{}",
            self.match_idx + 1,
            self.matches.len()
        ))
    }

    fn preview(v: &Value, room: usize) -> Vec<Span<'static>> {
        match v {
            Value::Null => vec![Span::styled("null", theme::json_null())],
            Value::Bool(b) => vec![Span::styled(b.to_string(), theme::json_bool())],
            Value::Number(n) => vec![Span::styled(n.to_string(), theme::json_number())],
            Value::String(s) => {
                let one: String = s.chars().map(|c| if c == '\n' { '⏎' } else { c }).collect();
                vec![Span::styled(
                    format!("\"{}\"", ellipsize(&one, room.saturating_sub(2).max(4))),
                    theme::json_string(),
                )]
            }
            Value::Array(a) => vec![Span::styled(
                format!("[…] {} items", a.len()),
                theme::muted(),
            )],
            Value::Object(o) => vec![Span::styled(
                format!("{{…}} {} keys", o.len()),
                theme::muted(),
            )],
        }
    }
}

impl Viewer for TreeViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        self.kind
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [body, foot] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        let h = body.height as usize;
        self.page = h;
        self.scroll.fit(h, self.rows.len());
        let width = body.width as usize;
        let needle = self.needle.to_lowercase();
        let mut lines = Vec::with_capacity(h);
        for (i, row) in self.rows.iter().enumerate().skip(self.scroll.off).take(h) {
            let Some(v) = self.root.pointer(&row.ptr) else {
                continue;
            };
            let mut spans = Vec::new();
            for _ in 0..row.depth {
                spans.push(Span::styled("│ ", theme::border()));
            }
            let is_container = matches!(v, Value::Object(_) | Value::Array(_));
            let open = self.expanded.contains(&row.ptr);
            spans.push(Span::styled(
                if !is_container {
                    "  "
                } else if open {
                    "▾ "
                } else {
                    "▸ "
                },
                theme::accent(),
            ));
            let label = match row.label {
                Label::Root => None,
                Label::Key => {
                    let seg = row.ptr.rsplit('/').next().unwrap_or("");
                    Some(if seg.contains('~') {
                        Cow::Owned(unesc(seg))
                    } else {
                        Cow::Borrowed(seg)
                    })
                }
                Label::Index(i) => Some(Cow::Owned(format!("[{i}]"))),
            };
            match label {
                Some(l) => {
                    let mut st = if l.starts_with('[') {
                        theme::muted()
                    } else {
                        theme::json_key()
                    };
                    if !needle.is_empty() && l.to_lowercase().contains(&needle) {
                        st = theme::matched();
                    }
                    spans.push(Span::styled(l, st));
                    spans.push(Span::styled(": ", theme::muted()));
                }
                None => spans.push(Span::styled("$ ", theme::muted())),
            }
            let used: usize = spans.iter().map(|s| s.content.width()).sum();
            if is_container && open {
                let n = match v {
                    Value::Object(o) => format!("{{ {} }}", o.len()),
                    Value::Array(a) => format!("[ {} ]", a.len()),
                    _ => String::new(),
                };
                spans.push(Span::styled(n, theme::muted()));
            } else {
                let mut pv = Self::preview(v, width.saturating_sub(used));
                if !needle.is_empty()
                    && !is_container
                    && pv[0].content.to_lowercase().contains(&needle)
                {
                    pv[0].style = theme::matched();
                }
                spans.extend(pv);
            }
            let mut line = Line::from(spans);
            if i == self.scroll.sel {
                line = line.style(theme::selected());
            }
            lines.push(line);
        }
        f.render_widget(Paragraph::new(lines), body);

        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let ptr = self
                .rows
                .get(self.scroll.sel)
                .map(|r| r.ptr.as_str())
                .unwrap_or("");
            let mut s = vec![
                Span::styled(" ", theme::muted()),
                Span::styled(jq_path(ptr), theme::accent()),
                Span::styled(
                    format!("  {}/{}", self.scroll.sel + 1, self.rows.len()),
                    theme::muted(),
                ),
            ];
            if !self.matches.is_empty() {
                s.push(Span::styled(
                    format!("  /{}: {} matches", self.needle, self.matches.len()),
                    theme::muted(),
                ));
            }
            Line::from(s)
        };
        f.render_widget(Paragraph::new(footer), foot);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            match self.prompt.handle(key) {
                PromptEvent::Submit => {
                    self.needle = self.prompt.text.clone();
                    self.run_search();
                    self.match_idx = usize::MAX;
                    return self.jump_match(1);
                }
                PromptEvent::Cancel => {}
                PromptEvent::Changed => {}
            }
            return Action::None;
        }
        let Some((row, v)) = self.sel_value() else {
            return Action::Unhandled;
        };
        let ptr = row.ptr.clone();
        let is_container = is_container(v);
        let open = self.expanded.contains(&ptr);
        let sel = self.scroll.sel;
        match key.code {
            KeyCode::Char(' ') | KeyCode::Tab => {
                if is_container {
                    self.set_open(sel, !open);
                }
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if is_container {
                    if open {
                        // Rows are unchanged; step onto the first child.
                        self.scroll.sel += 1;
                        self.scroll.clamp(self.rows.len());
                    } else {
                        self.set_open(sel, true);
                    }
                } else if let Value::String(s) = v
                    && key.code == KeyCode::Enter
                {
                    // Strings that contain JSON open as a nested tree.
                    let t = s.trim();
                    if (t.starts_with('{') || t.starts_with('['))
                        && let Ok(inner) = serde_json::from_str::<Value>(t)
                    {
                        let title = format!("{}{}", self.name, jq_path(&ptr));
                        return Action::Push(Box::new(TreeViewer::from_value(
                            &title,
                            Kind::Json,
                            inner,
                            s.len(),
                        )));
                    }
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if is_container && open {
                    self.set_open(sel, false);
                } else if let Some(p) = parent(&ptr) {
                    // The parent row always comes before its children.
                    if let Some(i) = self.rows[..sel].iter().rposition(|r| r.ptr == p) {
                        self.scroll.sel = i;
                    }
                }
            }
            KeyCode::Char('E') => {
                self.expand_to(usize::MAX);
            }
            KeyCode::Char('C') => {
                self.expand_to(1);
                self.scroll.sel = 0;
            }
            KeyCode::Char(c @ '1'..='9') => {
                self.expand_to(c as usize - '0' as usize);
            }
            KeyCode::Char('/') => self.prompt.open("search: "),
            KeyCode::Char('n') => return self.jump_match(1),
            KeyCode::Char('N') => return self.jump_match(-1),
            KeyCode::Char('y') => {
                let p = jq_path(&ptr);
                osc52_copy(&p);
                return Action::Status(format!("copied path {p}"));
            }
            KeyCode::Char('Y') => {
                let s = serde_json::to_string(v).unwrap_or_default();
                osc52_copy(&s);
                return Action::Status(format!("copied value ({} bytes)", s.len()));
            }
            KeyCode::Esc if !self.needle.is_empty() => {
                self.needle.clear();
                self.matches.clear();
            }
            _ => {
                return if self.scroll.nav(key, self.rows.len(), self.page) {
                    Action::None
                } else {
                    Action::Unhandled
                };
            }
        }
        Action::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("space", "toggle"),
            ("h/l", "collapse/expand"),
            ("1-9/E/C", "depth"),
            ("/", "search"),
            ("y/Y", "copy path/value"),
            ("⏎", "open embedded JSON"),
        ]
    }

    fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn inspect(&self) -> Value {
        let mut top = Map::new();
        match &self.root {
            Value::Object(o) => {
                for (k, v) in o.iter().take(100) {
                    top.insert(k.clone(), json!(summary(v)));
                }
            }
            Value::Array(a) => {
                top.insert("length".into(), json!(a.len()));
            }
            v => {
                top.insert("value".into(), v.clone());
            }
        }
        merge(
            base_info(&self.name, self.kind, self.size),
            json!({
                "root_type": type_name(&self.root),
                "nodes": count_nodes(&self.root, 10_000_000),
                "max_depth": max_depth(&self.root),
                "top_level": top,
                "shape": shape(&self.root, 4),
                "hint": "use rte_query with a JSON pointer (e.g. /items/0/name) to read values"
            }),
        )
    }
}

fn summary(v: &Value) -> String {
    match v {
        Value::Array(a) => format!("array[{}]", a.len()),
        Value::Object(o) => format!("object{{{}}}", o.len()),
        Value::String(s) => format!("string: {}", ellipsize(s, 60)),
        other => format!("{}: {other}", type_name(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(t: &TreeViewer) -> Vec<(String, usize, String)> {
        t.rows
            .iter()
            .map(|r| {
                let l = match r.label {
                    Label::Root => "$".to_string(),
                    Label::Key => unesc(r.ptr.rsplit('/').next().unwrap_or("")),
                    Label::Index(i) => format!("[{i}]"),
                };
                (r.ptr.clone(), r.depth, l)
            })
            .collect()
    }

    /// Incremental expand/collapse must leave exactly the rows a full rebuild produces.
    #[test]
    fn incremental_toggle_matches_rebuild() {
        let v = json!({
            "a/b": {"~x": [1, {"deep": [[], {}, [3]]}], "s": "t"},
            "list": [{"k": 1}, {"k": [2, 3]}, [], "leaf"],
            "": {"empty key": null},
            "n": 5
        });
        let mut t = TreeViewer::from_value("t", Kind::Json, v, 0);
        let script = "jj<space>jjl<space>h<space>Ejjjjj<space><space>kkh2jjjjjjl<enter>l<left>Gh<tab>C<space>9";
        for key in crate::snapshot::parse_keys(script) {
            t.handle_key(key);
            let (rows, sel) = (snapshot(&t), t.scroll.sel);
            t.rebuild();
            assert_eq!(rows, snapshot(&t), "after {key:?}");
            assert_eq!(sel, t.scroll.sel, "after {key:?}");
        }
        // Labels come back from escaped pointers.
        t.expand_to(usize::MAX);
        let labels: Vec<String> = snapshot(&t).into_iter().map(|r| r.2).collect();
        assert!(labels.contains(&"a/b".to_string()));
        assert!(labels.contains(&"~x".to_string()));
        assert!(labels.contains(&"".to_string()));
    }

    #[test]
    fn paths() {
        assert_eq!(jq_path(""), ".");
        assert_eq!(jq_path("/a/0/b c"), ".a[0][\"b c\"]");
        assert_eq!(jq_path("/0"), ".[0]");
        assert_eq!(jq_path("/x~1y"), ".[\"x/y\"]");
    }

    #[test]
    fn formats() {
        assert_eq!(
            parse_value(b"a: 1\nb: [x]", Kind::Yaml).unwrap(),
            json!({"a":1,"b":["x"]})
        );
        assert_eq!(
            parse_value(b"a = 1\n[t]\nb = \"x\"", Kind::Toml).unwrap(),
            json!({"a":1,"t":{"b":"x"}})
        );
        assert_eq!(
            parse_value(b"{\"a\":1}\n{\"a\":2}", Kind::Jsonl).unwrap(),
            json!([{"a":1},{"a":2}])
        );
        assert_eq!(
            parse_value(b"---\na: 1\n---\nb: 2\n", Kind::Yaml).unwrap(),
            json!([{"a":1},{"b":2}])
        );
    }

    #[test]
    fn shapes() {
        let v = json!([{"a":1},{"b":"x"}]);
        assert_eq!(shape(&v, 3), json!([{"a":"int","b":"string"}]));
    }
}

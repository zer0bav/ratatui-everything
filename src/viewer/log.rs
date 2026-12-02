//! Logs and live streams: follow mode, level colors, filter, level threshold, rate sparkline.
//! Works on files (tails them like `tail -f`) and on piped stdin.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Sparkline};
use serde_json::{Value, json};

use super::code::window_spans;
use super::tree::TreeViewer;
use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::{Kind, starts_with_timestamp};
use crate::theme;
use crate::widgets::{LowerFinder, Prompt, PromptEvent};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    None,
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn style(self) -> Style {
        match self {
            Level::Error => Style::new().fg(theme::BAD).add_modifier(Modifier::BOLD),
            Level::Warn => Style::new().fg(theme::WARN).add_modifier(Modifier::BOLD),
            Level::Info => Style::new().fg(theme::GOOD),
            Level::Debug => Style::new().fg(theme::INFO),
            Level::Trace => theme::muted(),
            Level::None => Style::new(),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Level::None => "all",
            Level::Trace => "trace",
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
    fn from_word(w: &str) -> Option<Level> {
        // Uppercase into a stack buffer: no level name is longer than 8 bytes.
        let mut buf = [0u8; 8];
        let up = buf.get_mut(..w.len())?;
        up.copy_from_slice(w.as_bytes());
        up.make_ascii_uppercase();
        Some(match &*up {
            b"ERROR" | b"ERR" | b"FATAL" | b"CRIT" | b"CRITICAL" | b"PANIC" | b"EMERG"
            | b"ALERT" | b"SEVERE" | b"E" => Level::Error,
            b"WARN" | b"WARNING" | b"W" => Level::Warn,
            b"INFO" | b"NOTICE" | b"I" => Level::Info,
            b"DEBUG" | b"DBG" | b"D" => Level::Debug,
            b"TRACE" | b"VERBOSE" | b"T" => Level::Trace,
            _ => return None,
        })
    }
}

pub struct LogLine {
    pub text: String,
    pub level: Level,
    /// Byte range of the level word inside `text`, for coloring.
    level_at: Option<(usize, usize)>,
    ts_end: usize,
    json: bool,
}

/// The fields of a JSON object in document order. A repeated key keeps its first position and
/// takes the last value, exactly like `serde_json::Map` (with `preserve_order`), but without
/// hashing: log lines have a handful of keys, so linear lookups are cheaper.
struct Fields(Vec<(String, Value)>);

impl Fields {
    fn get(&self, k: &str) -> Option<&Value> {
        self.0.iter().find(|(key, _)| key == k).map(|(_, v)| v)
    }
}

impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Fields;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Fields, A::Error> {
                let mut out: Vec<(String, Value)> = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, Value>()? {
                    match out.iter_mut().find(|(key, _)| *key == k) {
                        Some(e) => e.1 = v,
                        None => out.push((k, v)),
                    }
                }
                Ok(Fields(out))
            }
        }
        d.deserialize_map(V)
    }
}

const LEVEL_KEYS: [&str; 4] = ["level", "lvl", "severity", "loglevel"];
const MSG_KEYS: [&str; 4] = ["msg", "message", "event", "text"];
const TIME_KEYS: [&str; 5] = ["time", "ts", "timestamp", "@timestamp", "t"];

/// Classify a raw line. JSON lines are reformatted as `time LEVEL msg k=v`.
pub fn parse_line(raw: &str) -> LogLine {
    use std::fmt::Write;
    let raw = raw.trim_end_matches('\r');
    if raw.starts_with('{')
        && let Ok(o) = serde_json::from_str::<Fields>(raw)
    {
        let get = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| o.get(k))
                .map(|v| match v.as_str() {
                    Some(s) => Cow::Borrowed(s),
                    None => Cow::Owned(v.to_string()),
                })
        };
        let lvl = get(&LEVEL_KEYS);
        let msg = get(&MSG_KEYS).unwrap_or_default();
        let ts = get(&TIME_KEYS).unwrap_or_default();
        let level = lvl
            .as_deref()
            .and_then(Level::from_word)
            .unwrap_or(Level::None);
        let mut text = String::new();
        if !ts.is_empty() {
            text.push_str(&ts);
            text.push(' ');
        }
        let ts_end = text.len();
        let mut level_at = None;
        if let Some(l) = &lvl {
            let up = l.to_ascii_uppercase();
            level_at = Some((text.len(), text.len() + up.len()));
            let _ = write!(text, "{up:<5} ");
        }
        text.push_str(&msg);
        for (k, v) in &o.0 {
            let k = k.as_str();
            if LEVEL_KEYS.contains(&k) || MSG_KEYS.contains(&k) || TIME_KEYS.contains(&k) {
                continue;
            }
            text.push(' ');
            text.push_str(k);
            text.push('=');
            match v.as_str() {
                Some(s) => text.push_str(s),
                None => {
                    let _ = write!(text, "{v}");
                }
            }
        }
        return LogLine {
            text,
            level,
            level_at,
            ts_end,
            json: true,
        };
    }
    let text = raw.to_string();
    // Find the first level-looking word in the first ~160 bytes.
    let mut level = Level::None;
    let mut level_at = None;
    let lim = text.len().min(160);
    let mut i = 0;
    let b = text.as_bytes();
    while i < lim {
        if b[i].is_ascii_alphabetic() {
            let s = i;
            while i < text.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            let w = &text[s..i];
            // Single letters (E/W/I/D) only count in bracket form like "[E]" or "E/tag" (logcat).
            let single_ok = w.len() > 1
                || (s > 0 && b[s - 1] == b'[' && b.get(i) == Some(&b']'))
                || (s == 0 && b.get(i) == Some(&b'/'));
            let upper = w.chars().all(|c| c.is_ascii_uppercase());
            let kv = s >= 6 && text[..s].ends_with("level=");
            if single_ok
                && (upper || kv)
                && let Some(l) = Level::from_word(w)
            {
                level = l;
                level_at = Some((s, i));
                break;
            }
        } else {
            i += 1;
        }
    }
    let ts_end = if starts_with_timestamp(&text) {
        // Timestamp runs until the first space after the time part.
        let after_colon = text.find(':').unwrap_or(0);
        text[after_colon..]
            .find(' ')
            .map(|p| after_colon + p)
            .unwrap_or(0)
    } else {
        0
    };
    LogLine {
        text,
        level,
        level_at,
        ts_end,
        json: false,
    }
}

pub struct LogViewer {
    name: String,
    lines: Vec<LogLine>,
    raw: Vec<String>,
    partial: Vec<u8>,
    rx: Option<Receiver<Vec<u8>>>,
    live: bool,
    follow: bool,
    filter: String,
    exclude: bool,
    min_level: Level,
    view: Vec<usize>,
    top: usize,
    left: usize,
    height: usize,
    sel: Option<usize>,
    prompt: Prompt,
    counts: [usize; 6],
    rate: VecDeque<u64>,
    sec_start: Instant,
    this_sec: u64,
    size: usize,
}

const MAX_LINES: usize = 1_000_000;

impl LogViewer {
    fn empty(name: &str) -> Self {
        LogViewer {
            name: name.to_string(),
            lines: Vec::new(),
            raw: Vec::new(),
            partial: Vec::new(),
            rx: None,
            live: false,
            follow: false,
            filter: String::new(),
            exclude: false,
            min_level: Level::None,
            view: Vec::new(),
            top: 0,
            left: 0,
            height: 20,
            sel: None,
            prompt: Prompt::default(),
            counts: [0; 6],
            rate: VecDeque::from(vec![0; 120]),
            sec_start: Instant::now(),
            this_sec: 0,
            size: 0,
        }
    }

    pub fn from_input(input: &Input) -> Self {
        let mut v = Self::empty(&input.name);
        v.ingest(&input.bytes);
        v.flush_partial();
        v.size = input.bytes.len();
        v.top = v.view.len().saturating_sub(1);
        v.follow = true;
        if let Some(p) = &input.path
            && crate::app::is_interactive()
        {
            v.rx = Some(tail_file(p.clone(), input.bytes.len() as u64));
            v.live = true;
        }
        v
    }

    pub fn streaming(name: &str, prefix: Vec<u8>, rx: Receiver<Vec<u8>>) -> Self {
        let mut v = Self::empty(name);
        v.ingest(&prefix);
        v.rx = Some(rx);
        v.live = true;
        v.follow = true;
        v
    }

    fn passes(&self, l: &LogLine) -> bool {
        if l.level < self.min_level {
            return false;
        }
        if self.filter.is_empty() {
            return true;
        }
        let hit = l.text.to_lowercase().contains(&self.filter.to_lowercase());
        hit != self.exclude
    }

    fn push_line(&mut self, raw: &str) {
        let l = parse_line(raw);
        self.counts[l.level as usize] += 1;
        self.this_sec += 1;
        let ok = self.passes(&l);
        // The raw text is only needed to reopen JSON lines as a tree; other lines keep an
        // empty (non-allocating) placeholder so indices stay aligned with `lines`.
        self.raw.push(if l.json {
            raw.to_string()
        } else {
            String::new()
        });
        self.lines.push(l);
        if ok {
            self.view.push(self.lines.len() - 1);
        }
    }

    /// Parse every line of `chunk`, which ends with a newline.
    fn push_lines(&mut self, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        for l in text.split_terminator('\n') {
            self.push_line(l);
        }
    }

    fn ingest(&mut self, data: &[u8]) {
        self.size += data.len();
        if self.partial.is_empty() {
            // Common case: parse complete lines straight from `data`, keep only the tail.
            let cut = memchr::memrchr(b'\n', data).map_or(0, |i| i + 1);
            self.push_lines(&data[..cut]);
            self.partial.extend_from_slice(&data[cut..]);
        } else {
            self.partial.extend_from_slice(data);
            if let Some(last_nl) = memchr::memrchr(b'\n', &self.partial) {
                let complete: Vec<u8> = self.partial.drain(..=last_nl).collect();
                self.push_lines(&complete);
            }
        }
        if self.lines.len() > MAX_LINES {
            let drop = self.lines.len() - MAX_LINES + MAX_LINES / 10;
            self.lines.drain(..drop);
            self.raw.drain(..drop);
            self.rebuild();
        }
    }

    fn flush_partial(&mut self) {
        if !self.partial.is_empty() {
            let p = std::mem::take(&mut self.partial);
            self.push_line(&String::from_utf8_lossy(&p));
        }
    }

    fn rebuild(&mut self) {
        // Same test as `passes`, with the lowercased filter prepared once.
        let mut finder =
            (!self.filter.is_empty()).then(|| LowerFinder::new(&self.filter.to_lowercase()));
        self.view = (0..self.lines.len())
            .filter(|&i| {
                let l = &self.lines[i];
                l.level >= self.min_level
                    && finder
                        .as_mut()
                        .is_none_or(|f| f.is_match(&l.text) != self.exclude)
            })
            .collect();
        self.sel = None;
    }

    fn render_line(&self, l: &LogLine, width: usize) -> Line<'static> {
        let mut spans = vec![Span::styled("▎", l.level.style())];
        let t = &l.text;
        let mut parts: Vec<Span<'static>> = Vec::new();
        let mut pos = 0;
        if l.ts_end > 0 && l.ts_end <= t.len() {
            parts.push(Span::styled(t[..l.ts_end].to_string(), theme::muted()));
            pos = l.ts_end;
        }
        if let Some((s, e)) = l.level_at
            && s >= pos
            && e <= t.len()
        {
            parts.push(Span::raw(t[pos..s].to_string()));
            parts.push(Span::styled(t[s..e].to_string(), l.level.style()));
            pos = e;
        }
        let rest_style = match l.level {
            Level::Error => Style::new().fg(Color::LightRed),
            Level::Trace => theme::muted(),
            _ => Style::new(),
        };
        parts.push(Span::styled(t[pos..].to_string(), rest_style));
        let needle = if self.exclude {
            ""
        } else {
            self.filter.as_str()
        };
        spans.extend(window_spans(
            &parts,
            self.left,
            width.saturating_sub(1),
            needle,
        ));
        Line::from(spans)
    }
}

/// Watch a file for appended data (handles truncation/rotation by restarting at 0).
fn tail_file(path: PathBuf, start: u64) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut pos = start;
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let Ok(mut f) = std::fs::File::open(&path) else {
                continue;
            };
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if len < pos {
                pos = 0;
            }
            let mut buf = Vec::new();
            if len > pos && f.seek(SeekFrom::Start(pos)).is_ok() && f.read_to_end(&mut buf).is_ok()
            {
                pos += buf.len() as u64;
            }
            // An empty send doubles as a liveness check: stop when the viewer is gone.
            if tx.send(buf).is_err() {
                return;
            }
        }
    });
    rx
}

impl Viewer for LogViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        Kind::Log
    }

    fn tick(&mut self) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.rx {
            let mut chunks = Vec::new();
            loop {
                match rx.try_recv() {
                    Ok(c) => {
                        if !c.is_empty() {
                            chunks.push(c);
                        }
                        if chunks.len() > 256 {
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.rx = None;
                        self.live = false;
                        self.flush_partial();
                        changed = true;
                        break;
                    }
                }
            }
            for c in chunks {
                self.ingest(&c);
                changed = true;
            }
        }
        if self.sec_start.elapsed() >= Duration::from_secs(1) {
            self.rate.pop_front();
            self.rate.push_back(self.this_sec);
            self.this_sec = 0;
            self.sec_start = Instant::now();
            changed |= self.live;
        }
        changed
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [stats, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(area);
        // Stats bar with a lines/second sparkline on the right.
        let state = if self.live {
            Span::styled(
                " ● LIVE ",
                Style::new()
                    .fg(Color::Black)
                    .bg(theme::GOOD)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(" ■ EOF ", Style::new().fg(Color::Black).bg(theme::MUTED))
        };
        let mut s = vec![
            state,
            Span::styled(format!("  {} lines", self.lines.len()), theme::bold()),
            Span::styled(
                format!("  ✖ {}", self.counts[Level::Error as usize]),
                Level::Error.style(),
            ),
            Span::styled(
                format!("  ▲ {}", self.counts[Level::Warn as usize]),
                Level::Warn.style(),
            ),
            Span::styled(
                format!("  ● {}", self.counts[Level::Info as usize]),
                Level::Info.style(),
            ),
            Span::styled(format!("  level≥{}", self.min_level.name()), theme::muted()),
        ];
        if self.follow {
            s.push(Span::styled("  ⇣ follow", theme::accent()));
        }
        let spark_w = 30u16.min(stats.width / 3);
        let [left, right] =
            Layout::horizontal([Constraint::Min(10), Constraint::Length(spark_w)]).areas(stats);
        f.render_widget(Paragraph::new(Line::from(s)), left);
        let data: Vec<u64> = self
            .rate
            .iter()
            .rev()
            .take(spark_w as usize)
            .rev()
            .copied()
            .collect();
        f.render_widget(
            Sparkline::default()
                .data(&data)
                .style(Style::new().fg(theme::ACCENT2)),
            right,
        );

        self.height = body.height as usize;
        let len = self.view.len();
        if self.follow {
            self.top = len.saturating_sub(self.height);
        }
        self.top = self.top.min(len.saturating_sub(self.height.min(len)));
        if let Some(sel) = self.sel.as_mut() {
            *sel = (*sel).clamp(
                self.top,
                (self.top + self.height)
                    .saturating_sub(1)
                    .min(len.saturating_sub(1)),
            );
        }
        let width = body.width as usize;
        let lines: Vec<Line> = self.view[self.top..(self.top + self.height).min(len)]
            .iter()
            .enumerate()
            .map(|(i, &li)| {
                let l = self.render_line(&self.lines[li], width);
                if self.sel == Some(self.top + i) {
                    l.style(theme::selected())
                } else {
                    l
                }
            })
            .collect();
        if lines.is_empty() {
            let msg = if self.live {
                "waiting for input…"
            } else {
                "(no lines match)"
            };
            f.render_widget(Paragraph::new(Span::styled(msg, theme::muted())), body);
        } else {
            f.render_widget(Paragraph::new(lines), body);
        }

        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let mut v = vec![Span::styled(
                format!(" {}/{} shown", len, self.lines.len()),
                theme::muted(),
            )];
            if !self.filter.is_empty() {
                v.push(Span::styled(
                    format!(
                        "  {}{}",
                        if self.exclude {
                            "exclude: "
                        } else {
                            "filter: "
                        },
                        self.filter
                    ),
                    theme::accent(),
                ));
            }
            Line::from(v)
        };
        f.render_widget(Paragraph::new(footer), foot);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            let ev = self.prompt.handle(key);
            let t = self.prompt.text.clone();
            match ev {
                PromptEvent::Cancel => {
                    self.filter.clear();
                    self.exclude = false;
                }
                _ => {
                    self.exclude = t.starts_with('!');
                    self.filter = t.trim_start_matches('!').to_string();
                }
            }
            self.rebuild();
            return Action::None;
        }
        let page = self.height.max(1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let len = self.view.len();
        let sel = self
            .sel
            .unwrap_or(self.top + self.height.min(len).saturating_sub(1));
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                let n = (sel + 1).min(len.saturating_sub(1));
                self.sel = Some(n);
                if n >= self.top + self.height {
                    self.top += 1;
                }
                self.follow = n + 1 >= len && self.follow;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.follow = false;
                let n = sel.saturating_sub(1);
                self.sel = Some(n);
                if n < self.top {
                    self.top = n;
                }
            }
            KeyCode::PageUp => {
                self.follow = false;
                self.top = self.top.saturating_sub(page);
                self.sel = None;
            }
            KeyCode::Char('u') if ctrl => {
                self.follow = false;
                self.top = self.top.saturating_sub(page / 2);
            }
            KeyCode::PageDown | KeyCode::Char(' ') => self.top += page,
            KeyCode::Char('d') if ctrl => self.top += page / 2,
            KeyCode::Home | KeyCode::Char('g') => {
                self.follow = false;
                self.top = 0;
                self.sel = None;
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.follow = true;
                self.sel = None;
            }
            KeyCode::Char('f') => self.follow = !self.follow,
            KeyCode::Right | KeyCode::Char('l') => self.left += 8,
            KeyCode::Left | KeyCode::Char('h') => self.left = self.left.saturating_sub(8),
            KeyCode::Char('/') => {
                self.prompt.open("filter (!text excludes): ");
                self.prompt.text =
                    format!("{}{}", if self.exclude { "!" } else { "" }, self.filter);
            }
            KeyCode::Char('L') => {
                self.min_level = match self.min_level {
                    Level::None => Level::Debug,
                    Level::Trace | Level::Debug => Level::Info,
                    Level::Info => Level::Warn,
                    Level::Warn => Level::Error,
                    Level::Error => Level::None,
                };
                self.rebuild();
                return Action::Status(format!("showing level ≥ {}", self.min_level.name()));
            }
            KeyCode::Char('c') => {
                self.lines.clear();
                self.raw.clear();
                self.counts = [0; 6];
                self.rebuild();
            }
            KeyCode::Enter => {
                if let Some(&li) = self.sel.and_then(|s| self.view.get(s))
                    && self.lines[li].json
                    && let Ok(v) = serde_json::from_str::<Value>(&self.raw[li])
                {
                    return Action::Push(Box::new(TreeViewer::from_value(
                        &format!("line {}", li + 1),
                        Kind::Json,
                        v,
                        self.raw[li].len(),
                    )));
                }
            }
            KeyCode::Esc if !self.filter.is_empty() || self.min_level != Level::None => {
                self.filter.clear();
                self.exclude = false;
                self.min_level = Level::None;
                self.rebuild();
            }
            _ => return Action::Unhandled,
        }
        Action::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("f", "follow"),
            ("/", "filter"),
            ("L", "min level"),
            ("c", "clear"),
            ("⏎", "open JSON line"),
        ]
    }

    fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn inspect(&self) -> Value {
        let errors: Vec<&str> = self
            .lines
            .iter()
            .filter(|l| l.level == Level::Error)
            .take(20)
            .map(|l| l.text.as_str())
            .collect();
        let warns: Vec<&str> = self
            .lines
            .iter()
            .filter(|l| l.level == Level::Warn)
            .take(10)
            .map(|l| l.text.as_str())
            .collect();
        let tail: Vec<&str> = self
            .lines
            .iter()
            .rev()
            .take(20)
            .rev()
            .map(|l| l.text.as_str())
            .collect();
        merge(
            base_info(&self.name, Kind::Log, self.size),
            json!({
                "lines": self.lines.len(),
                "levels": {
                    "error": self.counts[Level::Error as usize],
                    "warn": self.counts[Level::Warn as usize],
                    "info": self.counts[Level::Info as usize],
                    "debug": self.counts[Level::Debug as usize],
                    "trace": self.counts[Level::Trace as usize],
                    "unleveled": self.counts[Level::None as usize],
                },
                "json_lines": self.lines.iter().filter(|l| l.json).count(),
                "first_errors": errors,
                "first_warnings": warns,
                "tail": tail,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(
            parse_line("2024-01-01 10:00:00 ERROR boom").level,
            Level::Error
        );
        assert_eq!(parse_line("[WARN] disk").level, Level::Warn);
        assert_eq!(parse_line("ts=1 level=info msg=hi").level, Level::Info);
        assert_eq!(parse_line("Errors are fine here").level, Level::None);
        let j = parse_line(r#"{"level":"warn","msg":"slow","ms":900}"#);
        assert_eq!(j.level, Level::Warn);
        assert!(j.text.contains("slow ms=900"));
    }

    #[test]
    fn level_words() {
        for (w, l) in [
            ("error", Some(Level::Error)),
            ("CRITICAL", Some(Level::Error)),
            ("Warning", Some(Level::Warn)),
            ("i", Some(Level::Info)),
            ("dbg", Some(Level::Debug)),
            ("VERBOSE", Some(Level::Trace)),
            ("", None),
            ("CRITICALS", None),
            ("informational", None),
            ("ınfo", None),
        ] {
            assert_eq!(Level::from_word(w), l, "{w}");
        }
    }

    #[test]
    fn json_line_text() {
        let j =
            parse_line(r#"{"ts":"t0","level":"error","msg":"m","n":1.5,"o":{"a":[1]},"s":"x y"}"#);
        assert_eq!(j.text, r#"t0 ERROR m n=1.5 o={"a":[1]} s=x y"#);
        assert_eq!(j.level_at, Some((3, 8)));
        assert_eq!(j.ts_end, 3);
    }

    /// (text, level, level_at, ts_end) of a reformatted JSON line.
    type Formatted = (String, Level, Option<(usize, usize)>, usize);

    /// The previous `serde_json::Value` based formatting of JSON lines.
    fn reference_json(raw: &str) -> Option<Formatted> {
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(raw) else {
            return None;
        };
        let get = |keys: &[&str]| {
            keys.iter().find_map(|k| o.get(*k)).map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string())
            })
        };
        let lvl = get(&LEVEL_KEYS);
        let msg = get(&MSG_KEYS).unwrap_or_default();
        let ts = get(&TIME_KEYS).unwrap_or_default();
        let level = lvl
            .as_deref()
            .and_then(Level::from_word)
            .unwrap_or(Level::None);
        let mut text = String::new();
        if !ts.is_empty() {
            text.push_str(&ts);
            text.push(' ');
        }
        let ts_end = text.len();
        let mut level_at = None;
        if let Some(l) = &lvl {
            let up = l.to_ascii_uppercase();
            level_at = Some((text.len(), text.len() + up.len()));
            text.push_str(&format!("{up:<5} "));
        }
        text.push_str(&msg);
        for (k, v) in &o {
            if LEVEL_KEYS.contains(&k.as_str())
                || MSG_KEYS.contains(&k.as_str())
                || TIME_KEYS.contains(&k.as_str())
            {
                continue;
            }
            let v = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            text.push_str(&format!(" {k}={v}"));
        }
        Some((text, level, level_at, ts_end))
    }

    #[test]
    fn json_lines_match_value_formatting() {
        for raw in [
            r#"{}"#,
            r#"{"msg":"only"}"#,
            r#"{"a":1,"a":2,"b":3,"a":{"x":[1,2]}}"#,
            r#"{"level":"warn","level":"error","msg":"dup level"}"#,
            r#"{"lvl":3,"message":null,"t":1.5e3,"z":true,"y":"s p"}"#,
            r#"{"severity":"ınfo","text":"ü","@timestamp":"2024"}"#,
            r#"{"level":"x","msg":"m","time":"t","ts":"u","event":"e"}"#,
            r#"{"k\"ey":"v\nw","n":-0.0,"big":12345678901234567890}"#,
            r#"{"nested":{"level":"error"},"msg":"n"}"#,
            r#"{"a":1} trailing"#,
            r#"{"a":1,}"#,
            r#"{"#,
            "{\"level\":\"info\",\"msg\":\"cr\"}\r",
        ] {
            let l = parse_line(raw);
            match reference_json(raw.trim_end_matches('\r')) {
                Some((text, level, level_at, ts_end)) => {
                    assert!(l.json, "{raw}");
                    assert_eq!(l.text, text, "{raw}");
                    assert_eq!(l.level, level, "{raw}");
                    assert_eq!(l.level_at, level_at, "{raw}");
                    assert_eq!(l.ts_end, ts_end, "{raw}");
                }
                None => assert!(!l.json, "{raw}"),
            }
        }
    }

    /// Feeding data in arbitrary chunks gives the same lines as feeding it at once,
    /// and only JSON lines keep their raw text.
    #[test]
    fn ingest_chunks() {
        let data = "2024-01-01 10:00:00 INFO a\r\n{\"level\":\"warn\",\"msg\":\"j\"}\n\nplain \u{e9}\n[ERROR] x\npartial";
        let mut whole = LogViewer::empty("w");
        whole.ingest(data.as_bytes());
        whole.flush_partial();
        for step in [1, 2, 3, 7, 100] {
            let mut v = LogViewer::empty("c");
            for chunk in data.as_bytes().chunks(step) {
                v.ingest(chunk);
            }
            v.flush_partial();
            let texts =
                |v: &LogViewer| -> Vec<String> { v.lines.iter().map(|l| l.text.clone()).collect() };
            assert_eq!(texts(&v), texts(&whole));
            assert_eq!(v.raw, whole.raw);
            assert_eq!(v.view, whole.view);
            assert_eq!(v.size, data.len());
        }
        assert_eq!(whole.lines.len(), 6);
        assert_eq!(whole.raw[1], "{\"level\":\"warn\",\"msg\":\"j\"}");
        assert!(
            whole
                .raw
                .iter()
                .enumerate()
                .all(|(i, r)| r.is_empty() == (i != 1))
        );
    }

    #[test]
    fn filter_rebuild() {
        let mut v = LogViewer::empty("f");
        v.ingest(b"INFO Alpha\nERROR beta\nWARN ALPHA beta\nDEBUG \xc3\x89t\xc3\xa9\n");
        v.filter = "alpha".into();
        v.rebuild();
        assert_eq!(v.view, vec![0, 2]);
        v.exclude = true;
        v.rebuild();
        assert_eq!(v.view, vec![1, 3]);
        v.exclude = false;
        v.filter = "\u{e9}t\u{e9}".into();
        v.rebuild();
        assert_eq!(v.view, vec![3]);
        v.filter.clear();
        v.min_level = Level::Warn;
        v.rebuild();
        assert_eq!(v.view, vec![1, 2]);
    }
}

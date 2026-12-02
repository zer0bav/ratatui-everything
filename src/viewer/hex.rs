//! Colored hex + ASCII viewer with goto, byte/text search and a live value inspector.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use serde_json::{Value, json};

use super::{Action, Viewer, base_info, merge};
use crate::detect::Kind;
use crate::source::Bytes;
use crate::theme;
use crate::widgets::{Prompt, PromptEvent, entropy, human_size};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Goto,
    Search,
}

pub struct HexViewer {
    name: String,
    data: Bytes,
    pub cursor: usize,
    top_row: usize,
    bpr: usize,
    rows: usize,
    prompt: Prompt,
    mode: Mode,
    needle: Vec<u8>,
    pub notice: Option<String>,
}

fn class_style(b: u8) -> Style {
    match b {
        0x00 => Style::new().fg(theme::MUTED),
        0x21..=0x7e => Style::new().fg(Color::Cyan),
        b' ' | b'\t' | b'\n' | b'\r' => Style::new().fg(Color::Green),
        0x01..=0x1f | 0x7f => Style::new().fg(Color::Magenta),
        _ => Style::new().fg(Color::Yellow),
    }
}

/// How a byte is shown in the ASCII column (reference for `ascii_str`).
#[cfg(test)]
fn ascii_char(b: u8) -> char {
    match b {
        0x00 => '⋄',
        0x20 => ' ',
        0x21..=0x7e => b as char,
        b'\t' | b'\n' | b'\r' => '_',
        0x01..=0x1f | 0x7f => '•',
        _ => '×',
    }
}

/// `"00".."ff"`, so rendering a byte does not allocate.
static HEX_BYTES: [&str; 256] = {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    static PAIRS: [[u8; 2]; 256] = {
        let mut t = [[0u8; 2]; 256];
        let mut i = 0;
        while i < 256 {
            t[i] = [DIGITS[i >> 4], DIGITS[i & 15]];
            i += 1;
        }
        t
    };
    let mut t = [""; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = match std::str::from_utf8(&PAIRS[i]) {
            Ok(s) => s,
            Err(_) => panic!("hex digits are ASCII"),
        };
        i += 1;
    }
    t
};

/// `ascii_char(b)` as a static string, for the same reason.
fn ascii_str(b: u8) -> &'static str {
    match b {
        0x00 => "⋄",
        0x21..=0x7e => &PRINTABLE_ASCII[b as usize - 0x20..b as usize - 0x1f],
        0x20 => " ",
        b'\t' | b'\n' | b'\r' => "_",
        0x01..=0x1f | 0x7f => "•",
        _ => "×",
    }
}

const PRINTABLE_ASCII: &str = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

/// For each byte of `data[start..end]`, whether it lies inside an occurrence of `needle`
/// (occurrences may overlap and may start before `start` or end after `end`).
fn match_mask(data: &[u8], needle: &[u8], start: usize, end: usize) -> Vec<bool> {
    let mut mask = vec![false; end.saturating_sub(start)];
    let nl = needle.len();
    if nl == 0 || start >= end {
        return mask;
    }
    let from = start.saturating_sub(nl - 1);
    let hay = &data[from..(end + nl - 1).min(data.len())];
    let finder = memchr::memmem::Finder::new(needle);
    let mut at = 0;
    // Every occurrence, overlapping ones included: resume one byte after each hit.
    while let Some(i) = finder.find(&hay[at..]) {
        let s = from + at + i;
        let (a, b) = (s.max(start), (s + nl).min(end));
        if a < b {
            mask[a - start..b - start].fill(true);
        }
        at += i + 1;
    }
    mask
}

/// Parse `0x1f`, `1f h`, `$1f` as hex; plain digits as decimal; `+n`/`-n` relative.
fn parse_offset(s: &str, cur: usize) -> Option<usize> {
    let s = s.trim();
    let (rel, s) = match s.chars().next()? {
        '+' => (1i64, &s[1..]),
        '-' => (-1, &s[1..]),
        _ => (0, s),
    };
    let s = s.trim();
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix('$')) {
        u64::from_str_radix(h, 16).ok()?
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse().ok()?
    } else {
        u64::from_str_radix(s, 16).ok()?
    } as i64;
    let out = match rel {
        0 => v,
        r => cur as i64 + r * v,
    };
    usize::try_from(out.max(0)).ok()
}

/// `x:de ad be ef` or `0xdeadbeef` → bytes, otherwise the literal text.
pub fn parse_needle(s: &str) -> Vec<u8> {
    let hexpart = s.strip_prefix("x:").or_else(|| s.strip_prefix("0x"));
    if let Some(h) = hexpart {
        let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
        if clean.len().is_multiple_of(2) && clean.chars().all(|c| c.is_ascii_hexdigit()) {
            return (0..clean.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
                .collect();
        }
    }
    s.as_bytes().to_vec()
}

/// Find `needle` starting at `from` (inclusive) in the given direction, wrapping around once.
pub fn find(data: &[u8], needle: &[u8], from: usize, forward: bool) -> Option<usize> {
    use memchr::memmem;
    let nl = needle.len();
    if nl == 0 || nl > data.len() {
        return None;
    }
    let last = data.len() - nl;
    if forward {
        // First match at >= start, else the first one before it.
        let start = from.min(last + 1);
        memmem::find(&data[start..], needle)
            .map(|i| start + i)
            .or_else(|| memmem::find(&data[..(start + nl - 1).min(data.len())], needle))
    } else {
        // Last match at <= start, else the last one after it.
        let start = from.min(last);
        memmem::rfind(&data[..start + nl], needle)
            .or_else(|| memmem::rfind(&data[start..], needle).map(|i| start + i))
    }
}

/// Classic `hexdump -C` style text, used by the MCP server.
pub fn hexdump(data: &[u8], offset: usize, len: usize) -> String {
    use std::fmt::Write;
    let end = (offset + len).min(data.len());
    let mut o = offset.min(end);
    let mut out = String::with_capacity((end - o).div_ceil(16) * 78);
    while o < end {
        let chunk = &data[o..(o + 16).min(end)];
        let _ = write!(out, "{o:08x}  ");
        for i in 0..16 {
            match chunk.get(i) {
                Some(&b) => {
                    out.push_str(HEX_BYTES[b as usize]);
                    out.push(' ');
                }
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        out.extend(chunk.iter().map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        }));
        out.push_str("|\n");
        o += 16;
    }
    out
}

impl HexViewer {
    pub fn new(name: &str, data: Bytes) -> Self {
        HexViewer {
            name: name.to_string(),
            data,
            cursor: 0,
            top_row: 0,
            bpr: 16,
            rows: 20,
            prompt: Prompt::default(),
            mode: Mode::Search,
            needle: Vec::new(),
            notice: None,
        }
    }

    pub fn goto(&mut self, off: usize) {
        self.cursor = off.min(self.data.len().saturating_sub(1));
        // Put the target near the top third of the screen.
        let row = self.cursor / self.bpr;
        self.top_row = row.saturating_sub(self.rows / 3);
    }

    fn search(&mut self, forward: bool) -> Option<String> {
        let from = if forward {
            self.cursor + 1
        } else {
            self.cursor.saturating_sub(1)
        };
        match find(&self.data, &self.needle, from, forward) {
            Some(i) => {
                if (forward && i < from) || (!forward && i > from) {
                    self.goto(i);
                    return Some("search wrapped".into());
                }
                self.goto(i);
                None
            }
            None => Some(format!(
                "not found: {}",
                String::from_utf8_lossy(&self.needle)
            )),
        }
    }

    pub fn capturing_input(&self) -> bool {
        self.prompt.active
    }

    pub fn key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            if self.prompt.handle(key) == PromptEvent::Submit {
                let text = self.prompt.text.clone();
                match self.mode {
                    Mode::Goto => match parse_offset(&text, self.cursor) {
                        Some(o) => self.goto(o),
                        None => return Action::Status(format!("bad offset: {text}")),
                    },
                    Mode::Search => {
                        self.needle = parse_needle(&text);
                        if let Some(msg) = self.search(true) {
                            return Action::Status(msg);
                        }
                    }
                }
            }
            return Action::None;
        }
        let len = self.data.len();
        if len == 0 {
            return Action::Unhandled;
        }
        let bpr = self.bpr;
        let page = self.rows.max(1) * bpr;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let c = self.cursor;
        self.cursor = match key.code {
            KeyCode::Left | KeyCode::Char('h') => c.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') => c + 1,
            KeyCode::Down | KeyCode::Char('j') => c + bpr,
            KeyCode::Up | KeyCode::Char('k') => c.saturating_sub(bpr),
            KeyCode::PageDown | KeyCode::Char(' ') => c + page,
            KeyCode::Char('f') if ctrl => c + page,
            KeyCode::Char('d') if ctrl => c + page / 2,
            KeyCode::PageUp => c.saturating_sub(page),
            KeyCode::Char('b') if ctrl => c.saturating_sub(page),
            KeyCode::Char('u') if ctrl => c.saturating_sub(page / 2),
            KeyCode::Home | KeyCode::Char('g') => 0,
            KeyCode::End | KeyCode::Char('G') => len - 1,
            KeyCode::Char('0') | KeyCode::Char('^') => c - c % bpr,
            KeyCode::Char('$') => (c - c % bpr + bpr - 1).min(len - 1),
            KeyCode::Char('w') => c + 4,
            KeyCode::Char('W') => c + 8,
            KeyCode::Char('b') => c.saturating_sub(4),
            KeyCode::Char(':') => {
                self.mode = Mode::Goto;
                self.prompt.open("goto offset (0x.. / dec / +n): ");
                return Action::None;
            }
            KeyCode::Char('/') => {
                self.mode = Mode::Search;
                self.prompt.open("search (text, or x:de ad be ef): ");
                return Action::None;
            }
            KeyCode::Char('n') | KeyCode::Char('N') if !self.needle.is_empty() => {
                return match self.search(key.code == KeyCode::Char('n')) {
                    Some(m) => Action::Status(m),
                    None => Action::None,
                };
            }
            _ => return Action::Unhandled,
        }
        .min(len - 1);
        Action::None
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let [main, info] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        let mut main = main;
        if let Some(n) = &self.notice {
            f.render_widget(
                Paragraph::new(Span::styled(
                    format!(" ⚠ {n}"),
                    Style::new().fg(theme::WARN),
                )),
                Rect { height: 1, ..main },
            );
            main.y += 1;
            main.height = main.height.saturating_sub(1);
        }
        let len = self.data.len();
        let off_digits = if len > 0xffff_ffff { 12 } else { 8 };
        // Pick the widest layout that fits: offset + 3/byte + group gaps + ascii.
        let need = |bpr: usize| off_digits + 2 + bpr * 3 + bpr / 8 + 2 + bpr + 1;
        self.bpr = [32, 24, 16, 8, 4]
            .into_iter()
            .find(|&b| need(b) <= main.width as usize)
            .unwrap_or(4);
        let bpr = self.bpr;
        self.rows = main.height as usize;
        let total_rows = len.div_ceil(bpr).max(1);
        let cur_row = self.cursor / bpr;
        if cur_row < self.top_row {
            self.top_row = cur_row;
        } else if cur_row >= self.top_row + self.rows {
            self.top_row = cur_row + 1 - self.rows;
        }
        self.top_row = self
            .top_row
            .min(total_rows.saturating_sub(self.rows.min(total_rows)));

        // Bytes covered by a search match, for the visible window only.
        let last_row = (self.top_row + self.rows).min(total_rows);
        let win_start = (self.top_row * bpr).min(len);
        let win_end = (last_row * bpr).min(len);
        let matched = match_mask(&self.data, &self.needle, win_start, win_end);
        let mut lines = Vec::with_capacity(self.rows);
        for r in self.top_row..last_row {
            let start = r * bpr;
            let end = (start + bpr).min(len);
            let mut spans = vec![
                Span::styled(format!("{start:0off_digits$x}"), theme::muted()),
                Span::raw("  "),
            ];
            let mut ascii = Vec::with_capacity(bpr);
            for i in 0..bpr {
                if i > 0 && i % 8 == 0 {
                    spans.push(Span::raw(" "));
                }
                let pos = start + i;
                if pos < end {
                    let b = self.data[pos];
                    let mut st = class_style(b);
                    if pos == self.cursor {
                        st = st.add_modifier(Modifier::REVERSED | Modifier::BOLD);
                    } else if matched[pos - win_start] {
                        st = theme::matched();
                    }
                    spans.push(Span::styled(HEX_BYTES[b as usize], st));
                    spans.push(Span::raw(" "));
                    ascii.push(Span::styled(ascii_str(b), st));
                } else {
                    spans.push(Span::raw("   "));
                    ascii.push(Span::raw(" "));
                }
            }
            spans.push(Span::styled("│", theme::border()));
            spans.extend(ascii);
            spans.push(Span::styled("│", theme::border()));
            lines.push(Line::from(spans));
        }
        if len == 0 {
            lines.push(Line::styled("(empty file)", theme::muted()));
        }
        f.render_widget(Paragraph::new(lines), main);

        let line = if self.prompt.active {
            self.prompt.line()
        } else if len == 0 {
            Line::raw("")
        } else {
            let c = self.cursor;
            let b = self.data[c];
            let rd = |n: usize| -> Option<u64> {
                (c + n <= len).then(|| {
                    let mut v = 0u64;
                    for i in (0..n).rev() {
                        v = v << 8 | self.data[c + i] as u64;
                    }
                    v
                })
            };
            let blk_start = c - c % 256;
            let ent = entropy(&self.data[blk_start..(blk_start + 256).min(len)]);
            let mut s = vec![
                Span::styled(" @", theme::muted()),
                Span::styled(format!("0x{c:x}"), theme::accent()),
                Span::styled(format!(" ({c})  "), theme::muted()),
                Span::styled("u8 ", theme::muted()),
                Span::raw(format!("{b} ")),
                Span::styled("i8 ", theme::muted()),
                Span::raw(format!("{} ", b as i8)),
            ];
            if let Some(v) = rd(2) {
                s.push(Span::styled(" u16 ", theme::muted()));
                s.push(Span::raw(v.to_string()));
            }
            if let Some(v) = rd(4) {
                s.push(Span::styled(" u32 ", theme::muted()));
                s.push(Span::raw(format!("0x{v:08x}")));
            }
            if let Some(v) = rd(8) {
                s.push(Span::styled(" u64 ", theme::muted()));
                s.push(Span::raw(format!("0x{v:016x}")));
            }
            let ent_style = Style::new().fg(if ent > 7.2 {
                theme::BAD
            } else if ent > 6.0 {
                theme::WARN
            } else {
                theme::GOOD
            });
            s.push(Span::styled("  H ", theme::muted()));
            s.push(Span::styled(format!("{ent:.2}"), ent_style));
            s.push(Span::styled(
                format!(
                    "  {:.1}% of {}",
                    (c + 1) as f64 * 100.0 / len as f64,
                    human_size(len as u64)
                ),
                theme::muted(),
            ));
            Line::from(s)
        };
        f.render_widget(Paragraph::new(line), info);
    }

    pub fn key_hints() -> Vec<(&'static str, &'static str)> {
        vec![
            ("hjkl", "move"),
            (":", "goto"),
            ("/", "search"),
            ("n/N", "next/prev"),
        ]
    }
}

impl Viewer for HexViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        Kind::Hex
    }
    fn render(&mut self, f: &mut Frame, area: Rect) {
        self.draw(f, area)
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        self.key(key)
    }
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        Self::key_hints()
    }
    fn capturing(&self) -> bool {
        self.prompt.active
    }
    fn inspect(&self) -> Value {
        let data = &self.data;
        let head = &data[..data.len().min(64)];
        let mime = infer::get(&data[..data.len().min(8192)]).map(|t| t.mime_type());
        merge(
            base_info(&self.name, Kind::Hex, data.len()),
            json!({
                "mime": mime,
                "entropy": (entropy(data) * 1000.0).round() / 1000.0,
                "head_hexdump": hexdump(head, 0, head.len()),
                "hint": "use the hexdump / strings tools for more"
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needle() {
        assert_eq!(parse_needle("x:de ad"), vec![0xde, 0xad]);
        assert_eq!(parse_needle("0xBEEF"), vec![0xbe, 0xef]);
        assert_eq!(parse_needle("hi"), b"hi".to_vec());
    }

    #[test]
    fn offsets() {
        assert_eq!(parse_offset("0x10", 0), Some(16));
        assert_eq!(parse_offset("100", 0), Some(100));
        assert_eq!(parse_offset("+0x10", 4), Some(20));
        assert_eq!(parse_offset("-5", 4), Some(0));
    }

    /// The original scan, kept as the reference for `find`.
    fn find_reference(data: &[u8], needle: &[u8], from: usize, forward: bool) -> Option<usize> {
        if needle.is_empty() || needle.len() > data.len() {
            return None;
        }
        let last = data.len() - needle.len();
        let at = |i: usize| &data[i..i + needle.len()] == needle;
        if forward {
            let start = from.min(last + 1);
            (start..=last)
                .find(|&i| at(i))
                .or_else(|| (0..start.min(last + 1)).find(|&i| at(i)))
        } else {
            let start = from.min(last);
            (0..=start)
                .rev()
                .find(|&i| at(i))
                .or_else(|| (start..=last).rev().find(|&i| at(i)))
        }
    }

    #[test]
    fn find_matches_reference() {
        let data = b"aabaabaaabbabaaaabab\x00\x00ab";
        for n in [
            &b"a"[..],
            b"ab",
            b"aab",
            b"ba",
            b"aaab",
            b"x",
            b"",
            b"\x00ab",
        ] {
            for from in 0..data.len() + 3 {
                for fwd in [true, false] {
                    assert_eq!(
                        find(data, n, from, fwd),
                        find_reference(data, n, from, fwd),
                        "{n:?} from {from} fwd {fwd}"
                    );
                }
            }
        }
        assert_eq!(find(b"ab", b"abc", 0, true), None);
    }

    #[test]
    fn match_mask_matches_per_byte_scan() {
        let data = b"xaaaxaaxaaaaay";
        for needle in [&b"aa"[..], b"aaa", b"a", b"xa", b"", b"q"] {
            let nl = needle.len();
            for start in 0..data.len() {
                for end in start..=data.len() {
                    let want: Vec<bool> = (start..end)
                        .map(|i| {
                            nl > 0
                                && (i.saturating_sub(nl - 1)..=i)
                                    .any(|s| s + nl <= data.len() && &data[s..s + nl] == needle)
                        })
                        .collect();
                    assert_eq!(match_mask(data, needle, start, end), want);
                }
            }
        }
    }

    #[test]
    fn static_tables() {
        for b in 0..=255u8 {
            assert_eq!(HEX_BYTES[b as usize], format!("{b:02x}"));
            assert_eq!(ascii_str(b), ascii_char(b).to_string());
        }
    }

    #[test]
    fn finds_with_wrap() {
        let d = b"abcabc";
        assert_eq!(find(d, b"bc", 0, true), Some(1));
        assert_eq!(find(d, b"bc", 2, true), Some(4));
        assert_eq!(find(d, b"bc", 5, true), Some(1));
        assert_eq!(find(d, b"ab", 2, false), Some(0));
    }
}

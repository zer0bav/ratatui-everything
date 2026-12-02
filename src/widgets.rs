//! Small reusable building blocks shared by the viewers.

use std::io::Write;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table};
use unicode_width::UnicodeWidthStr;

use crate::theme;

// ───────────────────────────── prompt ─────────────────────────────

/// A one-line text input used for search, filter and goto.
#[derive(Default)]
pub struct Prompt {
    pub prefix: &'static str,
    pub text: String,
    pub active: bool,
}

#[derive(PartialEq, Eq, Debug)]
pub enum PromptEvent {
    Changed,
    Submit,
    Cancel,
}

impl Prompt {
    pub fn open(&mut self, prefix: &'static str) {
        self.prefix = prefix;
        self.text.clear();
        self.active = true;
    }

    pub fn handle(&mut self, key: KeyEvent) -> PromptEvent {
        match key.code {
            KeyCode::Enter => {
                self.active = false;
                PromptEvent::Submit
            }
            KeyCode::Esc => {
                self.active = false;
                PromptEvent::Cancel
            }
            KeyCode::Backspace => {
                self.text.pop();
                PromptEvent::Changed
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.text.clear();
                PromptEvent::Changed
            }
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                let t = self.text.trim_end();
                let cut = t.rfind(' ').map(|i| i + 1).unwrap_or(0);
                self.text.truncate(cut);
                PromptEvent::Changed
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.text.push(c);
                PromptEvent::Changed
            }
            _ => PromptEvent::Changed,
        }
    }

    pub fn line(&self) -> Line<'static> {
        Line::from(vec![
            Span::styled(self.prefix.to_string(), theme::accent()),
            Span::raw(self.text.clone()),
            Span::styled("█", Style::new().fg(theme::ACCENT)),
        ])
    }
}

// ───────────────────────────── scrolling ─────────────────────────────

/// Selection + viewport offset for any vertical list.
#[derive(Default, Clone, Copy, Debug)]
pub struct Scroll {
    pub sel: usize,
    pub off: usize,
}

impl Scroll {
    pub fn clamp(&mut self, len: usize) {
        if len == 0 {
            self.sel = 0;
            self.off = 0;
        } else if self.sel >= len {
            self.sel = len - 1;
        }
    }

    /// Keep the selection inside a viewport of `height` rows.
    pub fn fit(&mut self, height: usize, len: usize) {
        self.clamp(len);
        let height = height.max(1);
        if self.sel < self.off {
            self.off = self.sel;
        } else if self.sel >= self.off + height {
            self.off = self.sel + 1 - height;
        }
        let max_off = len.saturating_sub(height);
        self.off = self.off.min(max_off);
    }

    /// Standard list navigation. Returns true if the key was handled.
    pub fn nav(&mut self, key: KeyEvent, len: usize, page: usize) -> bool {
        let page = page.max(1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Down | KeyCode::Char('j') if !ctrl => self.sel = self.sel.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') if !ctrl => self.sel = self.sel.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') if !ctrl => {
                self.sel = self.sel.saturating_add(page)
            }
            KeyCode::Char('f') if ctrl => self.sel = self.sel.saturating_add(page),
            KeyCode::PageUp => self.sel = self.sel.saturating_sub(page),
            KeyCode::Char('b') if ctrl => self.sel = self.sel.saturating_sub(page),
            KeyCode::Char('d') if ctrl => self.sel = self.sel.saturating_add(page / 2),
            KeyCode::Char('u') if ctrl => self.sel = self.sel.saturating_sub(page / 2),
            KeyCode::Home | KeyCode::Char('g') if !ctrl => self.sel = 0,
            KeyCode::End | KeyCode::Char('G') if !ctrl => self.sel = len.saturating_sub(1),
            _ => return false,
        }
        self.clamp(len);
        true
    }
}

// ───────────────────────────── data table ─────────────────────────────

pub type CellStyler = Box<dyn Fn(usize, usize, &str) -> Style>;

/// A sortable, filterable, horizontally scrollable table.
pub struct DataTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    view: Vec<usize>,
    pub scroll: Scroll,
    pub col: usize,
    col_off: usize,
    sort: Option<(usize, bool)>,
    filter: String,
    pub prompt: Prompt,
    widths: Vec<u16>,
    numeric: Vec<bool>,
    pub styler: Option<CellStyler>,
    page: usize,
    pub empty_text: &'static str,
}

impl DataTable {
    pub fn new(headers: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        let ncols = headers
            .len()
            .max(rows.iter().map(|r| r.len()).max().unwrap_or(0));
        let mut widths = vec![3u16; ncols];
        let mut numeric = vec![false; ncols];
        for c in 0..ncols {
            let mut w = headers.get(c).map(|h| h.width()).unwrap_or(0) + 2;
            let (mut nums, mut nonempty) = (0, 0);
            for r in rows.iter().take(2000) {
                if let Some(v) = r.get(c) {
                    w = w.max(v.width());
                    if !v.is_empty() {
                        nonempty += 1;
                        if parse_num(v).is_some() {
                            nums += 1;
                        }
                    }
                }
            }
            widths[c] = w.clamp(3, 60) as u16;
            numeric[c] = nonempty > 0 && nums * 10 >= nonempty * 9;
        }
        let view = (0..rows.len()).collect();
        DataTable {
            headers,
            rows,
            view,
            scroll: Scroll::default(),
            col: 0,
            col_off: 0,
            sort: None,
            filter: String::new(),
            prompt: Prompt::default(),
            widths,
            numeric,
            styler: None,
            page: 10,
            empty_text: "(empty)",
        }
    }

    pub fn styled(mut self, f: impl Fn(usize, usize, &str) -> Style + 'static) -> Self {
        self.styler = Some(Box::new(f));
        self
    }

    /// Index into `rows` of the selected row.
    pub fn selected(&self) -> Option<usize> {
        self.view.get(self.scroll.sel).copied()
    }

    pub fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn rebuild(&mut self) {
        let needle = self.filter.to_lowercase();
        self.view = (0..self.rows.len())
            .filter(|&i| {
                needle.is_empty()
                    || self.rows[i]
                        .iter()
                        .any(|c| c.to_lowercase().contains(&needle))
            })
            .collect();
        if let Some((c, asc)) = self.sort {
            let rows = &self.rows;
            self.view.sort_by(|&a, &b| {
                let (x, y) = (
                    rows[a].get(c).map(String::as_str).unwrap_or(""),
                    rows[b].get(c).map(String::as_str).unwrap_or(""),
                );
                let o = match (parse_num(x), parse_num(y)) {
                    (Some(p), Some(q)) => p.partial_cmp(&q).unwrap_or(std::cmp::Ordering::Equal),
                    _ => x.to_lowercase().cmp(&y.to_lowercase()),
                };
                if asc { o } else { o.reverse() }
            });
        }
        self.scroll.clamp(self.view.len());
    }

    /// Returns true if the key was consumed.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if self.prompt.active {
            match self.prompt.handle(key) {
                PromptEvent::Changed => {
                    self.filter = self.prompt.text.clone();
                    self.rebuild();
                }
                PromptEvent::Submit => {}
                PromptEvent::Cancel => {
                    self.filter.clear();
                    self.rebuild();
                }
            }
            return true;
        }
        if self.scroll.nav(key, self.view.len(), self.page) {
            return true;
        }
        let ncols = self.widths.len();
        match key.code {
            KeyCode::Char('/') => {
                self.prompt.open("filter: ");
                self.prompt.text = self.filter.clone();
            }
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.rebuild();
            }
            KeyCode::Left | KeyCode::Char('h') => self.col = self.col.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') => {
                self.col = (self.col + 1).min(ncols.saturating_sub(1))
            }
            KeyCode::Char('0') | KeyCode::Char('^') => self.col = 0,
            KeyCode::Char('$') => self.col = ncols.saturating_sub(1),
            KeyCode::Char('s') => {
                self.sort = match self.sort {
                    Some((c, true)) if c == self.col => Some((c, false)),
                    Some((c, false)) if c == self.col => None,
                    _ => Some((self.col, true)),
                };
                self.rebuild();
            }
            _ => return false,
        }
        true
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect) {
        let [body, foot] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        let ncols = self.widths.len();
        if ncols == 0 {
            f.render_widget(Paragraph::new(self.empty_text).style(theme::muted()), body);
            return;
        }
        self.col = self.col.min(ncols - 1);
        // Horizontal: make sure the selected column is visible.
        if self.col < self.col_off {
            self.col_off = self.col;
        }
        loop {
            let used: u16 = self.widths[self.col_off..=self.col]
                .iter()
                .map(|w| w + 1)
                .sum();
            if used <= body.width || self.col_off == self.col {
                break;
            }
            self.col_off += 1;
        }
        let mut cols = Vec::new();
        let mut used = 0u16;
        for (c, w) in self.widths.iter().enumerate().skip(self.col_off) {
            if used >= body.width {
                break;
            }
            cols.push(c);
            used += w + 1;
        }

        let height = body.height.saturating_sub(1) as usize;
        self.page = height;
        self.scroll.fit(height, self.view.len());

        let header = Row::new(cols.iter().map(|&c| {
            let mut name = self
                .headers
                .get(c)
                .cloned()
                .unwrap_or_else(|| format!("#{c}"));
            if let Some((sc, asc)) = self.sort
                && sc == c
            {
                name.push_str(if asc { " ▲" } else { " ▼" });
            }
            let mut st = theme::header();
            if c == self.col {
                st = st.add_modifier(Modifier::UNDERLINED);
            }
            Cell::from(name).style(st)
        }));

        let rows = self
            .view
            .iter()
            .enumerate()
            .skip(self.scroll.off)
            .take(height)
            .map(|(vi, &ri)| {
                let row = &self.rows[ri];
                let cells = cols.iter().map(|&c| {
                    let v = row.get(c).map(String::as_str).unwrap_or("");
                    // Empty cells stay unstyled, so a reversed selection row does not
                    // turn them into solid colored blocks.
                    let mut st = self
                        .styler
                        .as_ref()
                        .filter(|_| !v.is_empty())
                        .map(|s| s(ri, c, v))
                        .unwrap_or_default();
                    if vi == self.scroll.sel && c == self.col {
                        st = st.add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
                    }
                    let text = if self.numeric[c] {
                        Line::from(v.to_string()).alignment(Alignment::Right)
                    } else {
                        Line::from(v.to_string())
                    };
                    Cell::from(text).style(st)
                });
                let r = Row::new(cells);
                if vi == self.scroll.sel {
                    r.style(theme::selected())
                } else {
                    r
                }
            });

        let widths: Vec<Constraint> = cols
            .iter()
            .map(|&c| Constraint::Length(self.widths[c]))
            .collect();
        let table = Table::new(rows, widths).header(header).column_spacing(1);
        f.render_widget(table, body);

        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let mut spans = vec![Span::styled(
                format!(
                    " {}/{} rows",
                    if self.view.is_empty() {
                        0
                    } else {
                        self.scroll.sel + 1
                    },
                    self.view.len()
                ),
                theme::muted(),
            )];
            if self.view.len() != self.rows.len() {
                spans.push(Span::styled(
                    format!(" (of {})", self.rows.len()),
                    theme::muted(),
                ));
            }
            spans.push(Span::styled(
                format!("  col {}/{}", self.col + 1, ncols),
                theme::muted(),
            ));
            if !self.filter.is_empty() {
                spans.push(Span::styled(
                    format!("  filter: {}", self.filter),
                    theme::accent(),
                ));
            }
            Line::from(spans)
        };
        f.render_widget(Paragraph::new(footer), foot);
    }
}

pub fn parse_num(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(h) = t.strip_prefix("0x") {
        return u64::from_str_radix(h, 16).ok().map(|v| v as f64);
    }
    t.replace('_', "")
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

// ───────────────────────────── text helpers ─────────────────────────────

/// Greedy word wrap of styled spans to `width` columns.
pub fn wrap_spans(
    spans: Vec<Span<'static>>,
    width: usize,
    first: Vec<Span<'static>>,
    cont: Vec<Span<'static>>,
) -> Vec<Line<'static>> {
    let width = width.max(8);
    let pw = |p: &Vec<Span<'static>>| p.iter().map(|s| s.content.width()).sum::<usize>();
    let mut tokens: Vec<(String, Style)> = Vec::new();
    for s in spans {
        let mut cur = String::new();
        let mut ws = None;
        for ch in s.content.chars() {
            let is_ws = ch == ' ';
            if ws.is_some_and(|w| w != is_ws) {
                tokens.push((std::mem::take(&mut cur), s.style));
            }
            ws = Some(is_ws);
            cur.push(ch);
        }
        if !cur.is_empty() {
            tokens.push((cur, s.style));
        }
    }
    let mut lines = Vec::new();
    let mut line: Vec<Span<'static>> = first.clone();
    let mut w = pw(&first);
    let mut has_content = false;
    let cont_w = pw(&cont);
    for (tok, st) in tokens {
        let tw = tok.width();
        let is_ws = tok.starts_with(' ');
        if is_ws {
            if has_content && w + tw <= width {
                line.push(Span::styled(tok, st));
                w += tw;
            }
            continue;
        }
        if has_content && w + tw > width {
            trim_trailing_ws(&mut line);
            lines.push(Line::from(std::mem::replace(&mut line, cont.clone())));
            w = cont_w;
        }
        if w + tw > width {
            // Hard-split very long words.
            let mut chunk = String::new();
            for ch in tok.chars() {
                let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
                if w + cw > width && !chunk.is_empty() {
                    line.push(Span::styled(std::mem::take(&mut chunk), st));
                    lines.push(Line::from(std::mem::replace(&mut line, cont.clone())));
                    w = cont_w;
                }
                chunk.push(ch);
                w += cw;
            }
            line.push(Span::styled(chunk, st));
        } else {
            line.push(Span::styled(tok, st));
            w += tw;
        }
        has_content = true;
    }
    if has_content || lines.is_empty() {
        trim_trailing_ws(&mut line);
        lines.push(Line::from(line));
    }
    lines
}

fn trim_trailing_ws(line: &mut Vec<Span<'static>>) {
    while line
        .last()
        .is_some_and(|s| s.content.trim().is_empty() && !s.content.is_empty() && line.len() > 1)
    {
        line.pop();
    }
}

/// Truncate a string to `w` display columns, adding an ellipsis.
pub fn ellipsize(s: &str, w: usize) -> String {
    if s.width() <= w {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + cw + 1 > w {
            break;
        }
        out.push(ch);
        used += cw;
    }
    out.push('…');
    out
}

pub fn human_size(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// Shannon entropy in bits per byte (0..=8).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let counts = byte_histogram(data);
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Count of each byte value. Four interleaved tables avoid the store-to-load stall a single
/// table hits on runs of the same byte (zero padding, which binaries are full of).
fn byte_histogram(data: &[u8]) -> [u64; 256] {
    let mut c = [[0u32; 256]; 4];
    let mut total = [0u64; 256];
    // u32 counters are faster to clear and add; flush them before they could overflow.
    for block in data.chunks(1 << 30) {
        let (quads, rest) = block.as_chunks::<4>();
        for q in quads {
            c[0][q[0] as usize] += 1;
            c[1][q[1] as usize] += 1;
            c[2][q[2] as usize] += 1;
            c[3][q[3] as usize] += 1;
        }
        for &b in rest {
            c[0][b as usize] += 1;
        }
        for (i, t) in total.iter_mut().enumerate() {
            *t += (c[0][i] + c[1][i] + c[2][i] + c[3][i]) as u64;
        }
        c = [[0u32; 256]; 4];
    }
    total
}

#[cfg(test)]
mod entropy_tests {
    use super::*;

    #[test]
    fn histogram_matches_naive() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut data: Vec<u8> = (0..10_007)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if i % 3 == 0 { 0 } else { x as u8 }
            })
            .collect();
        data.extend([7u8; 4099]);
        for len in [0, 1, 3, 4, 5, 255, data.len()] {
            let d = &data[..len];
            let mut naive = [0u64; 256];
            for &b in d {
                naive[b as usize] += 1;
            }
            assert_eq!(byte_histogram(d), naive);
        }
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[5; 100]), 0.0);
        assert!((entropy(&(0..=255).collect::<Vec<u8>>()) - 8.0).abs() < 1e-12);
    }
}

/// Center a popup of the given percentage inside `area`.
pub fn popup(area: Rect, w_pct: u16, h_pct: u16) -> Rect {
    let w = (area.width * w_pct / 100).max(20).min(area.width);
    let h = (area.height * h_pct / 100).max(5).min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

/// Copy text to the system clipboard through the terminal (OSC 52).
pub fn osc52_copy(text: &str) {
    if !crate::app::is_interactive() {
        return;
    }
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()));
    let _ = out.flush();
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// Format a unix timestamp as UTC.
pub fn fmt_unix(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    // Howard Hinnant's civil_from_days
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(base64(b"hello"), "aGVsbG8=");
        assert_eq!(base64(b"hi!"), "aGkh");
    }

    #[test]
    fn unix() {
        assert_eq!(fmt_unix(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_unix(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn wrap() {
        let l = wrap_spans(vec![Span::raw("aaa bbb ccc ddd")], 8, vec![], vec![]);
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn ent() {
        assert_eq!(entropy(&[0; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}

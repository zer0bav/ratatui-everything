//! Source code and plain text: lazy syntect highlighting, line numbers, search, goto.

use std::sync::OnceLock;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use serde_json::{Value, json};
use syntect::easy::HighlightLines;
use syntect::highlighting::{FontStyle, Theme, ThemeSet};
use syntect::parsing::{SyntaxReference, SyntaxSet};
use unicode_width::UnicodeWidthChar;

use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::{Kind, extension};
use crate::theme;
use crate::widgets::{Prompt, PromptEvent};

static SYNTAXES: OnceLock<SyntaxSet> = OnceLock::new();
static THEME: OnceLock<Theme> = OnceLock::new();

pub fn syntaxes() -> &'static SyntaxSet {
    SYNTAXES.get_or_init(SyntaxSet::load_defaults_newlines)
}

fn syntect_theme() -> &'static Theme {
    THEME.get_or_init(|| {
        let mut ts = ThemeSet::load_defaults();
        ts.themes
            .remove("base16-ocean.dark")
            .unwrap_or_else(|| ts.themes.into_values().next().unwrap_or_default())
    })
}

pub fn syntect_theme_pub() -> &'static Theme {
    syntect_theme()
}

/// Find a syntax by extension, by whole file name (Makefile, Dockerfile...) or by shebang.
pub fn find_syntax(
    file_name: Option<&str>,
    ext: &str,
    text: &str,
) -> Option<&'static SyntaxReference> {
    let ss = syntaxes();
    let real = |s: &'static SyntaxReference| (s.name != "Plain Text").then_some(s);
    if !ext.is_empty()
        && let Some(s) = ss.find_syntax_by_extension(ext).and_then(real)
    {
        return Some(s);
    }
    if let Some(n) = file_name
        && let Some(s) = ss.find_syntax_by_extension(n).and_then(real)
    {
        return Some(s);
    }
    let first = text.lines().next().unwrap_or("");
    if first.starts_with("#!") || first.starts_with("<?") || first.contains("-*-") {
        return ss.find_syntax_by_first_line(first).and_then(real);
    }
    None
}

fn to_color(c: syntect::highlighting::Color) -> Color {
    Color::Rgb(c.r, c.g, c.b)
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Search,
    Goto,
}

pub struct CodeViewer {
    name: String,
    kind: Kind,
    size: usize,
    lines: Vec<String>,
    syntax: Option<&'static SyntaxReference>,
    hl: Option<HighlightLines<'static>>,
    cache: Vec<Vec<Span<'static>>>,
    top: usize,
    left: usize,
    height: usize,
    prompt: Prompt,
    mode: Mode,
    needle: String,
    banner: Option<String>,
}

const HIGHLIGHT_LIMIT: usize = 4 << 20;

impl CodeViewer {
    pub fn new(input: &Input, plain: bool, banner: Option<String>) -> Self {
        let text = String::from_utf8_lossy(&input.bytes);
        let ext = extension(&input.name);
        let syntax = if plain || input.bytes.len() > HIGHLIGHT_LIMIT {
            None
        } else {
            find_syntax(Some(&input.name), &ext, &text)
        };
        let lines: Vec<String> = text.lines().map(|l| l.replace('\t', "    ")).collect();
        let hl = syntax.map(|s| HighlightLines::new(s, syntect_theme()));
        CodeViewer {
            name: input.name.clone(),
            kind: if syntax.is_some() {
                Kind::Code
            } else {
                Kind::Text
            },
            size: input.bytes.len(),
            lines,
            syntax,
            hl,
            cache: Vec::new(),
            top: 0,
            left: 0,
            height: 20,
            prompt: Prompt::default(),
            mode: Mode::Search,
            needle: String::new(),
            banner,
        }
    }

    pub fn language(&self) -> &str {
        self.syntax.map(|s| s.name.as_str()).unwrap_or("Plain Text")
    }

    fn ensure_highlighted(&mut self, upto: usize) {
        let upto = upto.min(self.lines.len());
        while self.cache.len() < upto {
            let i = self.cache.len();
            let line = &self.lines[i];
            let spans = match self.hl.as_mut() {
                Some(h) => {
                    let with_nl = format!("{line}\n");
                    match h.highlight_line(&with_nl, syntaxes()) {
                        Ok(regions) => regions
                            .into_iter()
                            .map(|(st, s)| {
                                let mut style = Style::new().fg(to_color(st.foreground));
                                if st.font_style.contains(FontStyle::BOLD) {
                                    style = style.add_modifier(Modifier::BOLD);
                                }
                                if st.font_style.contains(FontStyle::ITALIC) {
                                    style = style.add_modifier(Modifier::ITALIC);
                                }
                                Span::styled(s.trim_end_matches('\n').to_string(), style)
                            })
                            .filter(|s| !s.content.is_empty())
                            .collect(),
                        Err(_) => vec![Span::raw(line.clone())],
                    }
                }
                None => vec![Span::raw(line.clone())],
            };
            self.cache.push(spans);
        }
    }

    fn find_line(&self, from: usize, forward: bool) -> Option<usize> {
        let n = self.needle.to_lowercase();
        let len = self.lines.len();
        if n.is_empty() || len == 0 {
            return None;
        }
        let hit = |i: usize| self.lines[i].to_lowercase().contains(&n);
        if forward {
            (from..len).chain(0..from.min(len)).find(|&i| hit(i))
        } else {
            (0..=from.min(len - 1))
                .rev()
                .chain((from.min(len - 1) + 1..len).rev())
                .find(|&i| hit(i))
        }
    }

    fn scroll_to(&mut self, line: usize) {
        self.top = line.saturating_sub(self.height / 3);
    }
}

/// Cut `left..left+width` display columns out of styled spans, highlighting `needle`.
pub fn window_spans(
    spans: &[Span<'static>],
    left: usize,
    width: usize,
    needle: &str,
) -> Vec<Span<'static>> {
    let mut chars: Vec<(char, Style)> = spans
        .iter()
        .flat_map(|s| s.content.chars().map(move |c| (c, s.style)))
        .collect();
    if !needle.is_empty() {
        let lower: Vec<char> = chars
            .iter()
            .map(|(c, _)| c.to_lowercase().next().unwrap_or(*c))
            .collect();
        let n: Vec<char> = needle.to_lowercase().chars().collect();
        let mut i = 0;
        while i + n.len() <= lower.len() {
            if lower[i..i + n.len()] == n[..] {
                for ch in &mut chars[i..i + n.len()] {
                    ch.1 = theme::matched();
                }
                i += n.len();
            } else {
                i += 1;
            }
        }
    }
    let mut out: Vec<Span<'static>> = Vec::new();
    let mut col = 0;
    let mut cur = String::new();
    let mut cur_style = None;
    for (c, st) in chars {
        let w = c.width().unwrap_or(0);
        if col < left {
            col += w;
            continue;
        }
        if col + w > left + width {
            break;
        }
        col += w;
        if cur_style != Some(st) {
            if let Some(s) = cur_style {
                out.push(Span::styled(std::mem::take(&mut cur), s));
            }
            cur_style = Some(st);
        }
        cur.push(c);
    }
    if let Some(s) = cur_style {
        out.push(Span::styled(cur, s));
    }
    out
}

impl Viewer for CodeViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        self.kind
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [mut body, foot] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        if let Some(b) = &self.banner {
            f.render_widget(
                Paragraph::new(Span::styled(
                    format!(" ⚠ {b}"),
                    Style::new().fg(theme::WARN),
                )),
                Rect { height: 1, ..body },
            );
            body.y += 1;
            body.height = body.height.saturating_sub(1);
        }
        self.height = body.height as usize;
        let len = self.lines.len();
        self.top = self.top.min(len.saturating_sub(self.height.min(len)));
        self.ensure_highlighted(self.top + self.height);
        let gutter = len.max(1).to_string().len();
        let width = (body.width as usize).saturating_sub(gutter + 3);
        let needle = self.needle.clone();
        let lines: Vec<Line> = (self.top..(self.top + self.height).min(len))
            .map(|i| {
                let mut v = vec![Span::styled(
                    format!("{:>gutter$} │ ", i + 1),
                    theme::muted(),
                )];
                v.extend(window_spans(&self.cache[i], self.left, width, &needle));
                Line::from(v)
            })
            .collect();
        f.render_widget(Paragraph::new(lines), body);
        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let pct = ((self.top + self.height).min(len) * 100)
                .checked_div(len)
                .unwrap_or(100);
            let mut s = vec![
                Span::styled(format!(" {}", self.language()), theme::accent()),
                Span::styled(format!("  {} lines  {pct}%", len), theme::muted()),
            ];
            if self.left > 0 {
                s.push(Span::styled(
                    format!("  col +{}", self.left),
                    theme::muted(),
                ));
            }
            if !self.needle.is_empty() {
                s.push(Span::styled(format!("  /{}", self.needle), theme::muted()));
            }
            Line::from(s)
        };
        f.render_widget(Paragraph::new(footer), foot);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            if self.prompt.handle(key) == PromptEvent::Submit {
                let t = self.prompt.text.trim().to_string();
                match self.mode {
                    Mode::Goto => match t.parse::<usize>() {
                        Ok(n) => self.scroll_to(n.saturating_sub(1)),
                        Err(_) => return Action::Status(format!("bad line number: {t}")),
                    },
                    Mode::Search => {
                        self.needle = t;
                        match self.find_line(self.top, true) {
                            Some(i) => self.scroll_to(i),
                            None => return Action::Status(format!("not found: {}", self.needle)),
                        }
                    }
                }
            }
            return Action::None;
        }
        let len = self.lines.len();
        let page = self.height.max(1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Enter => self.top += 1,
            KeyCode::Up | KeyCode::Char('k') => self.top = self.top.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.top += page,
            KeyCode::Char('f') if ctrl => self.top += page,
            KeyCode::Char('d') if ctrl => self.top += page / 2,
            KeyCode::PageUp => self.top = self.top.saturating_sub(page),
            KeyCode::Char('b') if ctrl => self.top = self.top.saturating_sub(page),
            KeyCode::Char('u') if ctrl => self.top = self.top.saturating_sub(page / 2),
            KeyCode::Home | KeyCode::Char('g') => self.top = 0,
            KeyCode::End | KeyCode::Char('G') => self.top = len.saturating_sub(page),
            KeyCode::Right | KeyCode::Char('l') => self.left += 8,
            KeyCode::Left | KeyCode::Char('h') => self.left = self.left.saturating_sub(8),
            KeyCode::Char('0') => self.left = 0,
            KeyCode::Char('/') => {
                self.mode = Mode::Search;
                self.prompt.open("search: ");
            }
            KeyCode::Char(':') => {
                self.mode = Mode::Goto;
                self.prompt.open("goto line: ");
            }
            KeyCode::Char('n') | KeyCode::Char('N') if !self.needle.is_empty() => {
                let fwd = key.code == KeyCode::Char('n');
                let anchor = self.top + self.height / 3;
                let from = if fwd {
                    anchor + 1
                } else {
                    anchor.saturating_sub(1)
                };
                match self.find_line(from, fwd) {
                    Some(i) => self.scroll_to(i),
                    None => return Action::Status("no more matches".into()),
                }
            }
            KeyCode::Esc if !self.needle.is_empty() => self.needle.clear(),
            _ => return Action::Unhandled,
        }
        Action::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("h/l", "scroll sideways"),
            ("/", "search"),
            ("n/N", "next/prev"),
            (":", "goto line"),
        ]
    }

    fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn inspect(&self) -> Value {
        let longest = self
            .lines
            .iter()
            .map(|l| l.chars().count())
            .max()
            .unwrap_or(0);
        let head: Vec<&String> = self.lines.iter().take(60).collect();
        merge(
            base_info(&self.name, self.kind, self.size),
            json!({
                "language": self.language(),
                "lines": self.lines.len(),
                "longest_line": longest,
                "head": head,
            }),
        )
    }
}

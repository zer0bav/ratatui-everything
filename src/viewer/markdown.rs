//! Markdown rendered in the terminal: headings, lists, quotes, tables, highlighted code blocks.

use std::collections::HashMap;

use pulldown_cmark::{
    Alignment as MdAlign, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd,
};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use serde_json::{Value, json};
use syntect::easy::HighlightLines;
use unicode_width::UnicodeWidthStr;

use super::code::{syntaxes, window_spans};
use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::Kind;
use crate::theme;
use crate::widgets::{Prompt, PromptEvent, ellipsize, wrap_spans};

pub struct Heading {
    pub level: u8,
    pub text: String,
    pub line: usize,
}

#[derive(Default)]
pub struct Doc {
    pub lines: Vec<Line<'static>>,
    pub headings: Vec<Heading>,
    pub links: Vec<String>,
    pub code_langs: Vec<String>,
    pub images: Vec<String>,
}

struct TableBuf {
    align: Vec<MdAlign>,
    rows: Vec<Vec<String>>,
    header_rows: usize,
}

/// Syntax-highlighted lines of code blocks, keyed by (language, body).
///
/// Highlighting is by far the most expensive part of rendering and does not depend on the
/// width, so a viewer keeps one cache and re-renders (e.g. after a resize) reuse it.
#[derive(Default)]
pub struct CodeCache(HashMap<(String, String), Vec<Vec<Span<'static>>>>);

/// Render markdown into styled lines for a given width.
pub fn render_markdown(src: &str, width: usize) -> Doc {
    render_markdown_cached(src, width, &mut CodeCache::default())
}

/// [`render_markdown`], reusing (and filling) `cache` for code blocks.
pub fn render_markdown_cached(src: &str, width: usize, cache: &mut CodeCache) -> Doc {
    let width = width.max(20);
    let mut doc = Doc::default();
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut styles: Vec<Style> = vec![Style::new()];
    let mut lists: Vec<Option<u64>> = Vec::new();
    let mut item_bullet: Option<String> = None;
    let mut quote = 0usize;
    let mut heading: Option<u8> = None;
    let mut code: Option<(String, String)> = None;
    let mut table: Option<TableBuf> = None;
    let mut cell = String::new();
    let mut link_dest: Vec<String> = Vec::new();

    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;

    // Prefix for the first and following lines of a block.
    let prefixes = |quote: usize,
                    lists: &Vec<Option<u64>>,
                    bullet: &mut Option<String>|
     -> (Vec<Span<'static>>, Vec<Span<'static>>) {
        let mut base = String::new();
        let q = "│ ".repeat(quote);
        let indent = "  ".repeat(lists.len().saturating_sub(1));
        base.push_str(&indent);
        let (first, cont) = match bullet.take() {
            Some(b) => {
                let pad = " ".repeat(b.width());
                (format!("{base}{b}"), format!("{base}{pad}"))
            }
            None if !lists.is_empty() => {
                let pad = "  ".to_string();
                (format!("{base}{pad}"), format!("{base}{pad}"))
            }
            None => (base.clone(), base),
        };
        let qs = Span::styled(q, Style::new().fg(theme::ACCENT2));
        (
            vec![
                qs.clone(),
                Span::styled(first, Style::new().fg(theme::ACCENT)),
            ],
            vec![qs, Span::raw(cont)],
        )
    };

    macro_rules! flush {
        () => {
            if !spans.is_empty() {
                let (first, cont) = prefixes(quote, &lists, &mut item_bullet);
                let s = std::mem::take(&mut spans);
                doc.lines.extend(wrap_spans(s, width, first, cont));
            }
        };
    }
    macro_rules! blank {
        () => {
            if doc.lines.last().is_some_and(|l| l.width() > 0) {
                doc.lines.push(Line::raw(""));
            }
        };
    }

    for ev in Parser::new_ext(src, opts) {
        let cur = *styles.last().unwrap_or(&Style::new());
        match ev {
            Event::Start(tag) => match tag {
                Tag::Heading { level, .. } => {
                    flush!();
                    blank!();
                    heading = Some(match level {
                        HeadingLevel::H1 => 1,
                        HeadingLevel::H2 => 2,
                        HeadingLevel::H3 => 3,
                        HeadingLevel::H4 => 4,
                        HeadingLevel::H5 => 5,
                        HeadingLevel::H6 => 6,
                    });
                }
                Tag::Paragraph => {}
                Tag::BlockQuote(_) => {
                    flush!();
                    quote += 1;
                }
                Tag::CodeBlock(kind) => {
                    flush!();
                    let lang = match kind {
                        CodeBlockKind::Fenced(l) => {
                            l.split([',', ' ']).next().unwrap_or("").to_string()
                        }
                        CodeBlockKind::Indented => String::new(),
                    };
                    code = Some((lang, String::new()));
                }
                Tag::List(start) => {
                    flush!();
                    if lists.is_empty() {
                        blank!();
                    }
                    lists.push(start);
                }
                Tag::Item => {
                    flush!();
                    let b = match lists.last_mut() {
                        Some(Some(n)) => {
                            let s = format!("{n}. ");
                            *n += 1;
                            s
                        }
                        _ => ["• ", "◦ ", "▪ "][lists.len().saturating_sub(1) % 3].to_string(),
                    };
                    item_bullet = Some(b);
                }
                Tag::Emphasis => styles.push(cur.add_modifier(Modifier::ITALIC)),
                Tag::Strong => styles.push(cur.add_modifier(Modifier::BOLD)),
                Tag::Strikethrough => styles.push(cur.add_modifier(Modifier::CROSSED_OUT)),
                Tag::Link { dest_url, .. } => {
                    doc.links.push(dest_url.to_string());
                    link_dest.push(dest_url.to_string());
                    styles.push(cur.fg(Color::Blue).add_modifier(Modifier::UNDERLINED));
                }
                Tag::Image { dest_url, .. } => {
                    doc.images.push(dest_url.to_string());
                    spans.push(Span::styled("[img] ", theme::muted()));
                    styles.push(theme::muted().add_modifier(Modifier::ITALIC));
                }
                Tag::Table(align) => {
                    flush!();
                    blank!();
                    table = Some(TableBuf {
                        align,
                        rows: Vec::new(),
                        header_rows: 0,
                    });
                }
                Tag::TableHead | Tag::TableRow => {
                    if let Some(t) = table.as_mut() {
                        t.rows.push(Vec::new());
                    }
                }
                Tag::TableCell => cell.clear(),
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Heading(_) => {
                    let lvl = heading.take().unwrap_or(1);
                    let text: String = spans.iter().map(|s| s.content.as_ref()).collect();
                    doc.headings.push(Heading {
                        level: lvl,
                        text: text.clone(),
                        line: doc.lines.len(),
                    });
                    let st = match lvl {
                        1 => Style::new().fg(theme::ACCENT).add_modifier(Modifier::BOLD),
                        2 => Style::new().fg(theme::ACCENT2).add_modifier(Modifier::BOLD),
                        3 => Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD),
                        _ => theme::bold(),
                    };
                    let marker = match lvl {
                        1 => "█ ",
                        2 => "▌ ",
                        _ => "▸ ",
                    };
                    let s: Vec<Span<'static>> = std::mem::take(&mut spans)
                        .into_iter()
                        .map(|sp| Span::styled(sp.content, sp.style.patch(st)))
                        .collect();
                    doc.lines.extend(wrap_spans(
                        s,
                        width,
                        vec![Span::styled(marker, st)],
                        vec![Span::raw("  ")],
                    ));
                    if lvl <= 2 {
                        let w = if lvl == 1 {
                            width
                        } else {
                            (text.width() + 2).min(width)
                        };
                        doc.lines.push(Line::styled(
                            (if lvl == 1 { "━" } else { "─" }).repeat(w),
                            Style::new().fg(theme::MUTED),
                        ));
                    }
                    doc.lines.push(Line::raw(""));
                }
                TagEnd::Paragraph => {
                    flush!();
                    if lists.is_empty() {
                        doc.lines.push(Line::raw(""));
                    }
                }
                TagEnd::BlockQuote(_) => {
                    flush!();
                    quote = quote.saturating_sub(1);
                    blank!();
                }
                TagEnd::CodeBlock => {
                    if let Some((lang, body)) = code.take() {
                        if !lang.is_empty() {
                            doc.code_langs.push(lang.clone());
                        }
                        render_code_block(&mut doc.lines, lang, body, width, quote, cache);
                        doc.lines.push(Line::raw(""));
                    }
                }
                TagEnd::List(_) => {
                    flush!();
                    lists.pop();
                    if lists.is_empty() {
                        blank!();
                    }
                }
                TagEnd::Item => flush!(),
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::Image => {
                    styles.pop();
                }
                TagEnd::Link => {
                    styles.pop();
                    link_dest.pop();
                }
                TagEnd::TableCell => {
                    if let Some(row) = table.as_mut().and_then(|t| t.rows.last_mut()) {
                        row.push(std::mem::take(&mut cell));
                    }
                }
                TagEnd::TableHead => {
                    if let Some(t) = table.as_mut() {
                        t.header_rows = t.rows.len();
                    }
                }
                TagEnd::Table => {
                    if let Some(t) = table.take() {
                        render_table(&mut doc.lines, &t, width);
                        doc.lines.push(Line::raw(""));
                    }
                }
                _ => {}
            },
            Event::Text(t) => {
                if let Some((_, body)) = code.as_mut() {
                    body.push_str(&t);
                } else if table.is_some() {
                    cell.push_str(&t);
                } else {
                    spans.push(Span::styled(t.into_string(), cur));
                }
            }
            Event::Code(t) => {
                if table.is_some() {
                    cell.push_str(&t);
                } else {
                    spans.push(Span::styled(t.into_string(), cur.fg(Color::Yellow)));
                }
            }
            Event::SoftBreak => {
                if table.is_none() {
                    spans.push(Span::styled(" ", cur));
                }
            }
            Event::HardBreak => flush!(),
            Event::Rule => {
                flush!();
                doc.lines
                    .push(Line::styled("─".repeat(width), theme::muted()));
                doc.lines.push(Line::raw(""));
            }
            Event::TaskListMarker(done) => {
                spans.push(if done {
                    Span::styled("✓ ", Style::new().fg(theme::GOOD))
                } else {
                    Span::styled("○ ", theme::muted())
                });
            }
            Event::Html(h) | Event::InlineHtml(h) => {
                let t = h.trim();
                if !t.is_empty() && !t.starts_with("<!--") {
                    spans.push(Span::styled(t.to_string(), theme::muted()));
                }
                if h.ends_with('\n') {
                    flush!();
                }
            }
            Event::FootnoteReference(r) => {
                spans.push(Span::styled(format!("[^{r}]"), theme::muted()))
            }
            _ => {}
        }
    }
    flush!();
    while doc.lines.last().is_some_and(|l| l.width() == 0) {
        doc.lines.pop();
    }
    doc
}

fn render_code_block(
    out: &mut Vec<Line<'static>>,
    lang: String,
    body: String,
    width: usize,
    quote: usize,
    cache: &mut CodeCache,
) {
    let q = "│ ".repeat(quote);
    let border = Style::new().fg(theme::MUTED);
    let inner = width.saturating_sub(4 + q.width());
    let title = if lang.is_empty() {
        String::new()
    } else {
        format!(" {lang} ")
    };
    out.push(Line::from(vec![
        Span::raw(q.clone()),
        Span::styled("╭─", border),
        Span::styled(title.clone(), theme::accent()),
        Span::styled("─".repeat(inner.saturating_sub(title.width())), border),
    ]));
    let lines = cache
        .0
        .entry((lang, body))
        .or_insert_with_key(|(lang, body)| highlight_block(lang, body));
    for spans in lines.iter() {
        let mut l = vec![Span::raw(q.clone()), Span::styled("│ ", border)];
        l.extend(window_spans(spans, 0, inner + 1, ""));
        out.push(Line::from(l));
    }
    out.push(Line::from(vec![
        Span::raw(q),
        Span::styled(format!("╰{}", "─".repeat(inner + 1)), border),
    ]));
}

/// Highlighted spans for each line of a code block (not yet clipped to any width).
fn highlight_block(lang: &str, body: &str) -> Vec<Vec<Span<'static>>> {
    let ss = syntaxes();
    let syntax = (!lang.is_empty())
        .then(|| ss.find_syntax_by_token(lang))
        .flatten();
    let theme_ = super::code::syntect_theme_pub();
    let mut hl = syntax.map(|s| HighlightLines::new(s, theme_));
    body.lines()
        .map(|line| {
            let line = line.replace('\t', "    ");
            let with_nl = format!("{line}\n");
            match hl
                .as_mut()
                .and_then(|h| h.highlight_line(&with_nl, ss).ok())
            {
                Some(regions) => regions
                    .into_iter()
                    .map(|(st, s)| {
                        Span::styled(
                            s.trim_end_matches('\n').to_string(),
                            Style::new().fg(Color::Rgb(
                                st.foreground.r,
                                st.foreground.g,
                                st.foreground.b,
                            )),
                        )
                    })
                    .collect(),
                None => vec![Span::styled(line, Style::new().fg(Color::Yellow))],
            }
        })
        .collect()
}

fn render_table(out: &mut Vec<Line<'static>>, t: &TableBuf, width: usize) {
    let ncols = t.rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if ncols == 0 {
        return;
    }
    let mut w = vec![1usize; ncols];
    for r in &t.rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.width());
        }
    }
    // Shrink the widest columns until it fits.
    let total = |w: &Vec<usize>| w.iter().sum::<usize>() + 3 * ncols + 1;
    while total(&w) > width {
        let (i, &m) = w
            .iter()
            .enumerate()
            .max_by_key(|(_, v)| **v)
            .unwrap_or((0, &1));
        if m <= 4 {
            break;
        }
        w[i] -= 1;
    }
    let border = Style::new().fg(theme::MUTED);
    let sep = |l: &str, m: &str, r: &str| {
        Line::styled(
            format!(
                "{l}{}{r}",
                w.iter()
                    .map(|x| "─".repeat(x + 2))
                    .collect::<Vec<_>>()
                    .join(m)
            ),
            border,
        )
    };
    out.push(sep("┌", "┬", "┐"));
    for (ri, r) in t.rows.iter().enumerate() {
        let mut spans = vec![Span::styled("│", border)];
        for (i, wi) in w.iter().enumerate() {
            let text = ellipsize(r.get(i).map(String::as_str).unwrap_or(""), *wi);
            let pad = wi - text.width();
            let (l, rr) = match t.align.get(i) {
                Some(MdAlign::Right) => (pad, 0),
                Some(MdAlign::Center) => (pad / 2, pad - pad / 2),
                _ => (0, pad),
            };
            let st = if ri < t.header_rows {
                theme::header()
            } else {
                Style::new()
            };
            spans.push(Span::raw(format!(" {}", " ".repeat(l))));
            spans.push(Span::styled(text, st));
            spans.push(Span::raw(format!("{} ", " ".repeat(rr))));
            spans.push(Span::styled("│", border));
        }
        out.push(Line::from(spans));
        if ri + 1 == t.header_rows {
            out.push(sep("├", "┼", "┤"));
        }
    }
    out.push(sep("└", "┴", "┘"));
}

pub struct MarkdownViewer {
    name: String,
    src: String,
    size: usize,
    doc: Doc,
    width: usize,
    top: usize,
    height: usize,
    outline: bool,
    prompt: Prompt,
    needle: String,
    code_cache: CodeCache,
}

impl MarkdownViewer {
    pub fn new(input: &Input) -> Self {
        let src = String::from_utf8_lossy(&input.bytes).into_owned();
        let mut code_cache = CodeCache::default();
        MarkdownViewer {
            name: input.name.clone(),
            doc: render_markdown_cached(&src, 100, &mut code_cache),
            code_cache,
            src,
            size: input.bytes.len(),
            width: 100,
            top: 0,
            height: 20,
            outline: false,
            prompt: Prompt::default(),
            needle: String::new(),
        }
    }

    fn current_heading(&self) -> Option<usize> {
        self.doc
            .headings
            .iter()
            .rposition(|h| h.line <= self.top + 1)
    }

    fn find(&self, from: usize, fwd: bool) -> Option<usize> {
        let n = self.needle.to_lowercase();
        let text = |i: usize| -> String {
            self.doc.lines[i]
                .spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
                .to_lowercase()
        };
        let len = self.doc.lines.len();
        if fwd {
            (from..len)
                .chain(0..from.min(len))
                .find(|&i| text(i).contains(&n))
        } else {
            (0..from.min(len))
                .rev()
                .chain((from.min(len)..len).rev())
                .find(|&i| text(i).contains(&n))
        }
    }
}

impl Viewer for MarkdownViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        Kind::Markdown
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [main, foot] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        let (side, body) = if self.outline && main.width > 50 {
            let [s, b] =
                Layout::horizontal([Constraint::Length(32), Constraint::Min(10)]).areas(main);
            (Some(s), b)
        } else {
            (None, main)
        };
        // Comfortable reading width, centered.
        let target = (body.width as usize).min(110).saturating_sub(2);
        if target != self.width {
            let anchor = self.current_heading();
            self.width = target;
            self.doc = render_markdown_cached(&self.src, target, &mut self.code_cache);
            if let Some(h) = anchor.and_then(|i| self.doc.headings.get(i)) {
                self.top = h.line;
            }
        }
        let pad = (body.width as usize).saturating_sub(self.width) / 2;
        let body = Rect {
            x: body.x + pad as u16,
            width: body.width - pad as u16,
            ..body
        };
        self.height = body.height as usize;
        let len = self.doc.lines.len();
        self.top = self.top.min(len.saturating_sub(self.height.min(len)));
        let lines: Vec<Line> = self.doc.lines[self.top..(self.top + self.height).min(len)]
            .iter()
            .map(|l| {
                if self.needle.is_empty() {
                    l.clone()
                } else {
                    Line::from(window_spans(&l.spans, 0, usize::MAX / 2, &self.needle))
                }
            })
            .collect();
        f.render_widget(Paragraph::new(lines), body);

        if let Some(s) = side {
            let cur = self.current_heading();
            let items: Vec<Line> = self
                .doc
                .headings
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    let t = format!(
                        "{}{}",
                        "  ".repeat(h.level.saturating_sub(1) as usize),
                        h.text
                    );
                    let st = if Some(i) == cur {
                        theme::accent()
                    } else if h.level == 1 {
                        theme::bold()
                    } else {
                        Style::new()
                    };
                    Line::styled(ellipsize(&t, s.width.saturating_sub(3) as usize), st)
                })
                .collect();
            let block = Block::new()
                .borders(Borders::RIGHT)
                .border_style(theme::border())
                .title(Span::styled(" Outline ", theme::header()));
            f.render_widget(Paragraph::new(items).block(block), s);
        }

        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let pct = ((self.top + self.height).min(len) * 100)
                .checked_div(len)
                .unwrap_or(100);
            let section = self
                .current_heading()
                .and_then(|i| self.doc.headings.get(i))
                .map(|h| h.text.clone())
                .unwrap_or_default();
            Line::from(vec![
                Span::styled(format!(" {pct}%"), theme::muted()),
                Span::styled(format!("  {}", ellipsize(&section, 60)), theme::accent()),
            ])
        };
        f.render_widget(Paragraph::new(footer), foot);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            if self.prompt.handle(key) == PromptEvent::Submit {
                self.needle = self.prompt.text.clone();
                match self.find(self.top, true) {
                    Some(i) => self.top = i.saturating_sub(2),
                    None => return Action::Status(format!("not found: {}", self.needle)),
                }
            }
            return Action::None;
        }
        let page = self.height.max(1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Enter => self.top += 1,
            KeyCode::Up | KeyCode::Char('k') => self.top = self.top.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.top += page,
            KeyCode::Char('d') if ctrl => self.top += page / 2,
            KeyCode::PageUp => self.top = self.top.saturating_sub(page),
            KeyCode::Char('u') if ctrl => self.top = self.top.saturating_sub(page / 2),
            KeyCode::Home | KeyCode::Char('g') => self.top = 0,
            KeyCode::End | KeyCode::Char('G') => self.top = self.doc.lines.len(),
            KeyCode::Char(']') | KeyCode::Char('}') => {
                if let Some(h) = self.doc.headings.iter().find(|h| h.line > self.top + 1) {
                    self.top = h.line;
                }
            }
            KeyCode::Char('[') | KeyCode::Char('{') => {
                if let Some(h) = self.doc.headings.iter().rev().find(|h| h.line < self.top) {
                    self.top = h.line;
                }
            }
            KeyCode::Char('o') => self.outline = !self.outline,
            KeyCode::Char('/') => self.prompt.open("search: "),
            KeyCode::Char('n') | KeyCode::Char('N') if !self.needle.is_empty() => {
                let fwd = key.code == KeyCode::Char('n');
                let anchor = self.top + 2;
                if let Some(i) = self.find(if fwd { anchor + 1 } else { anchor }, fwd) {
                    self.top = i.saturating_sub(2);
                }
            }
            KeyCode::Esc if !self.needle.is_empty() => self.needle.clear(),
            _ => return Action::Unhandled,
        }
        Action::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("[ ]", "prev/next heading"),
            ("o", "outline"),
            ("/", "search"),
        ]
    }

    fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn inspect(&self) -> Value {
        let outline: Vec<Value> = self
            .doc
            .headings
            .iter()
            .map(|h| json!({"level": h.level, "text": h.text}))
            .collect();
        merge(
            base_info(&self.name, Kind::Markdown, self.size),
            json!({
                "words": self.src.split_whitespace().count(),
                "outline": outline,
                "links": self.doc.links,
                "images": self.doc.images,
                "code_block_languages": self.doc.code_langs,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(d: &Doc) -> String {
        d.lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn renders_basics() {
        let d = render_markdown(
            "# Title\n\nHello *world*.\n\n- a\n- b\n\n| x | y |\n|---|--:|\n| 1 | 2 |\n\n```rust\nfn main() {}\n```\n",
            60,
        );
        let t = text(&d);
        assert!(t.contains("█ Title"));
        assert!(t.contains("• a"));
        assert!(t.contains("fn main() {}"));
        assert!(t.contains("│ x │"));
        assert_eq!(d.headings.len(), 1);
        assert_eq!(d.code_langs, vec!["rust"]);
    }

    /// Cached code highlighting gives exactly the uncached rendering, at every width.
    #[test]
    fn code_cache_is_transparent() {
        let src = "# T\n\n```rust\nfn main() {\n\tlet x = \"a long string literal\"; // comment\n}\n```\n\n> ```python\n> def f(): return 1\n> ```\n\n```\nplain\n```\n\n```nosuchlang\nx\n```\n\n```rust\nfn main() {\n\tlet x = \"a long string literal\"; // comment\n}\n```\n";
        let mut cache = CodeCache::default();
        for w in [100, 30, 20, 108, 100] {
            assert_eq!(
                render_markdown_cached(src, w, &mut cache).lines,
                render_markdown(src, w).lines,
                "width {w}"
            );
        }
        assert_eq!(cache.0.len(), 4);
    }
}

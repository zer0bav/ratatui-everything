//! ELF / PE / Mach-O explorer: overview (checksec, findings, entropy), sections, symbols,
//! imports, exports, strings and an embedded hex view you can jump into.

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Sparkline, Tabs, Wrap};
use serde_json::{Value, json};

use super::hex::HexViewer;
use super::{Action, Input, Viewer, base_info, merge};
use crate::analysis::binfmt::{self, BinInfo, State};
use crate::analysis::strings::{self, FoundString};
use crate::detect::Kind;
use crate::source::Bytes;
use crate::theme;
use crate::widgets::{DataTable, entropy, human_size};

const TABS: [&str; 7] = [
    "Overview", "Sections", "Symbols", "Imports", "Exports", "Strings", "Hex",
];

pub struct BinaryViewer {
    name: String,
    kind: Kind,
    data: Bytes,
    pub info: BinInfo,
    tab: usize,
    sections: DataTable,
    symbols: DataTable,
    imports: DataTable,
    exports: DataTable,
    strings: DataTable,
    found: Vec<FoundString>,
    hex: HexViewer,
    scroll: u16,
    profile: Vec<u64>,
}

fn state_style(s: State) -> Style {
    match s {
        State::Good => Style::new().fg(theme::GOOD),
        State::Bad => Style::new().fg(theme::BAD).add_modifier(Modifier::BOLD),
        State::Warn => Style::new().fg(theme::WARN),
        State::Info => Style::new().fg(theme::INFO),
    }
}

fn state_icon(s: State) -> &'static str {
    match s {
        State::Good => "✓",
        State::Bad => "✗",
        State::Warn => "!",
        State::Info => "•",
    }
}

fn entropy_style(e: f64) -> Style {
    Style::new().fg(if e > 7.2 {
        theme::BAD
    } else if e > 6.5 {
        theme::WARN
    } else {
        theme::GOOD
    })
}

/// Entropy of `n` equal chunks of the file, scaled ×100 for the sparkline.
pub fn entropy_profile(data: &[u8], n: usize) -> Vec<u64> {
    if data.is_empty() {
        return Vec::new();
    }
    let chunk = data.len().div_ceil(n).max(64);
    data.chunks(chunk)
        .map(|c| (entropy(c) * 100.0) as u64)
        .collect()
}

impl BinaryViewer {
    pub fn new(input: &Input) -> Result<Self> {
        let data = input.bytes.clone();
        let info = binfmt::analyze(&data)?;
        let kind = match info.format.as_str() {
            "PE" => Kind::Pe,
            "Mach-O" => Kind::Macho,
            _ => Kind::Elf,
        };
        let w = if info.bits == 64 { 16 } else { 8 };
        let hx = |v: u64| format!("0x{v:0w$x}");

        let sections = DataTable::new(
            [
                "Name", "Address", "Offset", "Size", "VSize", "Flags", "Entropy",
            ]
            .map(String::from)
            .to_vec(),
            info.sections
                .iter()
                .map(|s| {
                    vec![
                        s.name.clone(),
                        hx(s.addr),
                        format!("0x{:x}", s.offset),
                        s.size.to_string(),
                        s.vsize.to_string(),
                        s.flags.clone(),
                        format!("{:.2}", s.entropy),
                    ]
                })
                .collect(),
        )
        .styled(|_, c, v| match c {
            0 => theme::bold(),
            5 if v.contains('W') && v.contains('X') => {
                Style::new().fg(theme::BAD).add_modifier(Modifier::BOLD)
            }
            5 if v.contains('X') => Style::new().fg(theme::GOOD),
            6 => entropy_style(v.parse().unwrap_or(0.0)),
            1 | 2 => theme::muted(),
            _ => Style::new(),
        });

        let symbols = DataTable::new(
            ["Address", "Size", "Type", "Bind", "Name"]
                .map(String::from)
                .to_vec(),
            info.symbols
                .iter()
                .map(|s| {
                    vec![
                        if s.defined { hx(s.addr) } else { "UND".into() },
                        s.size.to_string(),
                        s.kind.clone(),
                        s.bind.clone(),
                        s.name.clone(),
                    ]
                })
                .collect(),
        )
        .styled(|_, c, v| match c {
            0 if v == "UND" => Style::new().fg(theme::WARN),
            0 => theme::muted(),
            2 if v == "FUNC" => Style::new().fg(theme::ACCENT2),
            4 => theme::bold(),
            _ => Style::new(),
        });

        let imports = DataTable::new(
            ["Library", "Function", "Capability"]
                .map(String::from)
                .to_vec(),
            info.imports
                .iter()
                .map(|i| {
                    vec![
                        i.lib.clone(),
                        i.name.clone(),
                        binfmt::api_category(&i.name)
                            .map(|(c, _)| c.to_string())
                            .unwrap_or_default(),
                    ]
                })
                .collect(),
        )
        .styled(|_, c, v| match c {
            0 => theme::muted(),
            1 => match binfmt::api_category(v) {
                Some((_, s)) => state_style(s),
                None => Style::new(),
            },
            2 => Style::new().fg(theme::WARN),
            _ => Style::new(),
        });

        let exports = DataTable::new(
            ["Address", "Name"].map(String::from).to_vec(),
            info.exports
                .iter()
                .map(|e| vec![hx(e.addr), e.name.clone()])
                .collect(),
        )
        .styled(|_, c, _| {
            if c == 0 {
                theme::muted()
            } else {
                theme::bold()
            }
        });

        let found = strings::extract(&data, 5, 150_000);
        let strings = DataTable::new(
            ["Offset", "Enc", "Tag", "String"]
                .map(String::from)
                .to_vec(),
            found
                .iter()
                .map(|s| {
                    vec![
                        format!("0x{:x}", s.offset),
                        if s.wide { "W".into() } else { "A".into() },
                        s.tag.to_string(),
                        s.text.chars().take(400).collect(),
                    ]
                })
                .collect(),
        )
        .styled(|_, c, v| match (c, v) {
            (0, _) => theme::muted(),
            (2, "url" | "ip" | "secret?" | "email") => {
                Style::new().fg(theme::BAD).add_modifier(Modifier::BOLD)
            }
            (2, "registry" | "path" | "module") => Style::new().fg(theme::WARN),
            (2, _) => theme::muted(),
            _ => Style::new(),
        });

        let profile = entropy_profile(&data, 512);
        Ok(BinaryViewer {
            name: input.name.clone(),
            kind,
            hex: HexViewer::new(&input.name, data.clone()),
            data,
            info,
            tab: 0,
            sections,
            symbols,
            imports,
            exports,
            strings,
            found,
            scroll: 0,
            profile,
        })
    }

    fn table_mut(&mut self) -> Option<&mut DataTable> {
        match self.tab {
            1 => Some(&mut self.sections),
            2 => Some(&mut self.symbols),
            3 => Some(&mut self.imports),
            4 => Some(&mut self.exports),
            5 => Some(&mut self.strings),
            _ => None,
        }
    }

    fn counts(&self) -> [Option<usize>; 7] {
        [
            None,
            Some(self.info.sections.len()),
            Some(self.info.symbols.len()),
            Some(self.info.imports.len()),
            Some(self.info.exports.len()),
            Some(self.found.len()),
            None,
        ]
    }

    fn jump_hex(&mut self, off: Option<u64>) -> Action {
        match off {
            Some(o) if (o as usize) < self.data.len() => {
                self.hex.goto(o as usize);
                self.tab = 6;
                Action::Status(format!("jumped to file offset 0x{o:x}"))
            }
            _ => Action::Status("no file offset for this row".into()),
        }
    }

    fn overview(&mut self, f: &mut Frame, area: Rect) {
        let [top, prof] = Layout::vertical([Constraint::Min(5), Constraint::Length(4)]).areas(area);
        let two = top.width >= 100;
        let kv = |k: &str, v: &str| {
            Line::from(vec![
                Span::styled(format!("{k:<14}"), theme::muted()),
                Span::raw(v.to_string()),
            ])
        };

        let mut left = vec![Line::styled("Header", theme::header())];
        left.push(kv(
            "File",
            &format!("{} ({})", self.name, human_size(self.data.len() as u64)),
        ));
        for (k, v) in &self.info.header {
            left.push(kv(k, v));
        }
        left.push(kv("Entropy", &format!("{:.2} / 8", self.info.entropy)));
        if !self.info.libraries.is_empty() {
            left.push(Line::raw(""));
            left.push(Line::styled(
                format!("Libraries ({})", self.info.libraries.len()),
                theme::header(),
            ));
            for l in self.info.libraries.iter().take(24) {
                left.push(Line::from(vec![
                    Span::styled("  ", theme::muted()),
                    Span::raw(l.clone()),
                ]));
            }
            if self.info.libraries.len() > 24 {
                left.push(Line::styled(
                    format!("  … {} more", self.info.libraries.len() - 24),
                    theme::muted(),
                ));
            }
        }

        let mut right = vec![Line::styled("Hardening", theme::header())];
        for c in &self.info.checks {
            right.push(Line::from(vec![
                Span::styled(format!(" {} ", state_icon(c.state)), state_style(c.state)),
                Span::styled(format!("{:<16}", c.name), theme::bold()),
                Span::styled(c.detail.clone(), theme::muted()),
            ]));
        }
        right.push(Line::raw(""));
        right.push(Line::styled(
            format!("Findings ({})", self.info.findings.len()),
            theme::header(),
        ));
        if self.info.findings.is_empty() {
            right.push(Line::styled("  nothing notable", theme::muted()));
        }
        let mut findings = self.info.findings.clone();
        findings.sort_by_key(|x| match x.severity {
            State::Bad => 0,
            State::Warn => 1,
            State::Info => 2,
            State::Good => 3,
        });
        for x in &findings {
            right.push(Line::from(vec![
                Span::styled(
                    format!(" {} ", state_icon(x.severity)),
                    state_style(x.severity),
                ),
                Span::styled(format!("{}: ", x.category), state_style(x.severity)),
                Span::raw(x.detail.clone()),
            ]));
        }
        right.push(Line::raw(""));
        right.push(Line::styled("Section entropy", theme::header()));
        let bar_w = 24usize;
        for s in self.info.sections.iter().filter(|s| s.size > 0).take(40) {
            let filled = ((s.entropy / 8.0) * bar_w as f64).round() as usize;
            right.push(Line::from(vec![
                Span::styled(format!(" {:<15.15} ", s.name), theme::muted()),
                Span::styled("█".repeat(filled), entropy_style(s.entropy)),
                Span::styled("░".repeat(bar_w - filled.min(bar_w)), theme::border()),
                Span::styled(format!(" {:.2}", s.entropy), entropy_style(s.entropy)),
            ]));
        }

        if two {
            let [l, r] =
                Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                    .areas(top);
            f.render_widget(
                Paragraph::new(left)
                    .wrap(Wrap { trim: false })
                    .scroll((self.scroll, 0)),
                l,
            );
            f.render_widget(
                Paragraph::new(right)
                    .wrap(Wrap { trim: false })
                    .scroll((self.scroll, 0))
                    .block(
                        Block::new()
                            .borders(Borders::LEFT)
                            .border_style(theme::border()),
                    ),
                r,
            );
        } else {
            left.push(Line::raw(""));
            left.extend(right);
            f.render_widget(
                Paragraph::new(left)
                    .wrap(Wrap { trim: false })
                    .scroll((self.scroll, 0)),
                top,
            );
        }

        // File entropy profile resampled to the width.
        let w = prof.width as usize;
        let data: Vec<u64> = if self.profile.is_empty() || w == 0 {
            Vec::new()
        } else {
            (0..w)
                .map(|i| self.profile[i * self.profile.len() / w])
                .collect()
        };
        let block = Block::new()
            .borders(Borders::TOP)
            .border_style(theme::border())
            .title(Span::styled(
                " Entropy profile (file offset →) ",
                theme::header(),
            ));
        f.render_widget(
            Sparkline::default()
                .data(&data)
                .max(800)
                .style(Style::new().fg(Color::Magenta))
                .block(block),
            prof,
        );
    }
}

impl Viewer for BinaryViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        self.kind
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [tabs_area, body] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
        let counts = self.counts();
        let titles: Vec<Line> = TABS
            .iter()
            .enumerate()
            .map(|(i, t)| match counts[i] {
                Some(n) => Line::from(vec![
                    Span::raw(format!("{} {t} ", i + 1)),
                    Span::styled(n.to_string(), theme::muted()),
                ]),
                None => Line::raw(format!("{} {t}", i + 1)),
            })
            .collect();
        let summary = format!(
            " {} {} {}-bit ",
            self.info.format, self.info.arch, self.info.bits
        );
        let [ta, sa] = Layout::horizontal([
            Constraint::Min(10),
            Constraint::Length(summary.len() as u16),
        ])
        .areas(tabs_area);
        f.render_widget(
            Tabs::new(titles)
                .select(self.tab)
                .highlight_style(
                    Style::new()
                        .fg(theme::ACCENT)
                        .add_modifier(Modifier::BOLD | Modifier::REVERSED),
                )
                .divider(Span::styled("│", theme::border())),
            ta,
        );
        f.render_widget(Paragraph::new(Span::styled(summary, theme::muted())), sa);
        match self.tab {
            0 => self.overview(f, body),
            6 => self.hex.draw(f, body),
            _ => {
                if let Some(t) = self.table_mut() {
                    t.render(f, body);
                }
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        let capturing = self.capturing();
        if !capturing {
            match key.code {
                KeyCode::Tab => {
                    self.tab = (self.tab + 1) % TABS.len();
                    return Action::None;
                }
                KeyCode::BackTab => {
                    self.tab = (self.tab + TABS.len() - 1) % TABS.len();
                    return Action::None;
                }
                KeyCode::Char(c @ '1'..='7') => {
                    self.tab = c as usize - '1' as usize;
                    return Action::None;
                }
                _ => {}
            }
        }
        match self.tab {
            0 => match key.code {
                KeyCode::Down | KeyCode::Char('j') => self.scroll = self.scroll.saturating_add(1),
                KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
                KeyCode::PageDown | KeyCode::Char(' ') => {
                    self.scroll = self.scroll.saturating_add(10)
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(10),
                KeyCode::Char('g') | KeyCode::Home => self.scroll = 0,
                _ => return Action::Unhandled,
            },
            6 => return self.hex.key(key),
            _ => {
                let tab = self.tab;
                let Some(t) = self.table_mut() else {
                    return Action::Unhandled;
                };
                if t.handle_key(key) {
                    return Action::None;
                }
                if key.code != KeyCode::Enter {
                    return Action::Unhandled;
                }
                let Some(i) = t.selected() else {
                    return Action::None;
                };
                let off = match tab {
                    1 => self
                        .info
                        .sections
                        .get(i)
                        .filter(|s| s.size > 0)
                        .map(|s| s.offset),
                    2 => self
                        .info
                        .symbols
                        .get(i)
                        .filter(|s| s.defined)
                        .and_then(|s| self.info.addr_to_offset(s.addr)),
                    4 => self
                        .info
                        .exports
                        .get(i)
                        .and_then(|e| self.info.addr_to_offset(e.addr)),
                    5 => self.found.get(i).map(|s| s.offset as u64),
                    _ => return Action::None,
                };
                return self.jump_hex(off);
            }
        }
        Action::None
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        let mut h = vec![("Tab/1-7", "switch tab")];
        match self.tab {
            0 => h.push(("j/k", "scroll")),
            6 => h.extend(HexViewer::key_hints()),
            _ => h.extend([
                ("/", "filter"),
                ("s", "sort"),
                ("h/l", "column"),
                ("⏎", "jump to hex"),
            ]),
        }
        h
    }

    fn capturing(&self) -> bool {
        match self.tab {
            1 => self.sections.capturing(),
            2 => self.symbols.capturing(),
            3 => self.imports.capturing(),
            4 => self.exports.capturing(),
            5 => self.strings.capturing(),
            6 => self.hex.capturing_input(),
            _ => false,
        }
    }

    fn inspect(&self) -> Value {
        let i = &self.info;
        let interesting: Vec<Value> = self
            .found
            .iter()
            .filter(|s| !s.tag.is_empty() && s.tag != "format")
            .take(150)
            .map(|s| json!({"offset": format!("0x{:x}", s.offset), "tag": s.tag, "text": s.text.chars().take(200).collect::<String>()}))
            .collect();
        let header: serde_json::Map<String, Value> = i
            .header
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        merge(
            base_info(&self.name, self.kind, self.data.len()),
            json!({
                "format": i.format,
                "arch": i.arch,
                "bits": i.bits,
                "endian": i.endian,
                "file_type": i.file_type,
                "entry": format!("0x{:x}", i.entry),
                "entropy": i.entropy,
                "header": header,
                "toolchain": i.toolchain,
                "hardening": i.checks,
                "findings": i.findings,
                "sections": i.sections,
                "libraries": i.libraries,
                "imports_total": i.imports.len(),
                "imports": i.imports.iter().take(400).collect::<Vec<_>>(),
                "exports_total": i.exports.len(),
                "exports": i.exports.iter().take(200).collect::<Vec<_>>(),
                "symbols_total": i.symbols.len(),
                "symbols_sample": i.symbols.iter().filter(|s| s.defined && s.kind == "FUNC").take(100).map(|s| &s.name).collect::<Vec<_>>(),
                "strings_total": self.found.len(),
                "interesting_strings": interesting,
            }),
        )
    }
}

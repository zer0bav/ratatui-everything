//! The application shell: viewer stack, header/footer chrome, help overlay, event loop.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph};
use unicode_width::UnicodeWidthStr;

use crate::theme;
use crate::viewer::{Action, Viewer};
use crate::widgets::{ellipsize, popup};

static INTERACTIVE: AtomicBool = AtomicBool::new(false);

/// True when running in a real terminal (not snapshot / MCP / inspect).
pub fn is_interactive() -> bool {
    INTERACTIVE.load(Ordering::Relaxed)
}

pub struct App {
    pub stack: Vec<Box<dyn Viewer>>,
    help: bool,
    status: Option<(String, Instant)>,
    pub quit: bool,
}

impl App {
    pub fn new(root: Box<dyn Viewer>) -> Self {
        App {
            stack: vec![root],
            help: false,
            status: None,
            quit: false,
        }
    }

    pub fn top(&self) -> &dyn Viewer {
        self.stack
            .last()
            .expect("viewer stack is never empty")
            .as_ref()
    }

    fn pop_or_quit(&mut self) {
        if self.stack.len() > 1 {
            self.stack.pop();
        } else {
            self.quit = true;
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.help {
            self.help = false;
            return;
        }
        let top = self.stack.last_mut().expect("viewer stack is never empty");
        match top.handle_key(key) {
            Action::Unhandled => {
                if top.capturing() {
                    return;
                }
                match key.code {
                    KeyCode::Char('q') => self.pop_or_quit(),
                    KeyCode::Char('Q') => self.quit = true,
                    KeyCode::Esc | KeyCode::Backspace if self.stack.len() > 1 => {
                        self.stack.pop();
                    }
                    KeyCode::Char('?') | KeyCode::F(1) => self.help = true,
                    _ => {}
                }
            }
            Action::None => {}
            Action::Push(v) => self.stack.push(v),
            Action::Status(s) => self.status = Some((s, Instant::now())),
        }
    }

    pub fn tick(&mut self) -> bool {
        let mut redraw = false;
        if let Some((_, t)) = &self.status
            && t.elapsed() > Duration::from_secs(4)
        {
            self.status = None;
            redraw = true;
        }
        // Only the visible viewer needs to stay live.
        if let Some(top) = self.stack.last_mut() {
            redraw |= top.tick();
        }
        redraw
    }

    pub fn draw(&mut self, f: &mut Frame) {
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(f.area());
        self.draw_header(f, head);
        if let Some(top) = self.stack.last_mut() {
            top.render(f, body);
        }
        self.draw_footer(f, foot);
        if self.help {
            self.draw_help(f, body);
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let kind = self.top().kind().label();
        let right = format!(" {kind} ");
        let mut spans = vec![Span::styled(" rte ", theme::badge()), Span::raw(" ")];
        let crumbs: Vec<String> = self.stack.iter().map(|v| v.title()).collect();
        let avail = (area.width as usize).saturating_sub(right.width() + 7);
        let joined = crumbs.join(" › ");
        let shown = if joined.width() > avail {
            format!(
                "…{}",
                ellipsize(
                    crumbs.last().map(String::as_str).unwrap_or(""),
                    avail.saturating_sub(1)
                )
            )
        } else {
            joined
        };
        let n = crumbs.len();
        if shown.starts_with('…') || n == 1 {
            spans.push(Span::styled(shown, theme::bold()));
        } else {
            for (i, c) in crumbs.iter().enumerate() {
                let st = if i + 1 == n {
                    theme::bold()
                } else {
                    theme::muted()
                };
                spans.push(Span::styled(c.clone(), st));
                if i + 1 < n {
                    spans.push(Span::styled(" › ", theme::muted()));
                }
            }
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
        let r = Rect {
            x: area.right().saturating_sub(right.width() as u16),
            width: right.width() as u16,
            ..area
        };
        f.render_widget(
            Paragraph::new(Span::styled(
                right,
                Style::new()
                    .fg(theme::ACCENT2)
                    .add_modifier(ratatui::style::Modifier::BOLD),
            )),
            r,
        );
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        if let Some((s, _)) = &self.status {
            f.render_widget(
                Paragraph::new(Span::styled(format!(" {s}"), theme::accent())),
                area,
            );
            return;
        }
        let mut spans = Vec::new();
        let mut hints = self.top().hints();
        hints.push(("?", "help"));
        hints.push(("q", if self.stack.len() > 1 { "back" } else { "quit" }));
        for (k, d) in hints {
            spans.push(Span::styled(format!(" {k}"), theme::key()));
            spans.push(Span::styled(format!(" {d} "), theme::muted()));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_help(&self, f: &mut Frame, area: Rect) {
        let r = popup(area, 60, 80);
        f.render_widget(Clear, r);
        let mut lines = vec![
            Line::styled(
                format!("{} viewer", self.top().kind().label()),
                theme::header(),
            ),
            Line::raw(""),
        ];
        let row = |k: &str, d: &str| {
            Line::from(vec![
                Span::styled(format!("  {k:<14}"), theme::key()),
                Span::raw(d.to_string()),
            ])
        };
        for (k, d) in self.top().hints() {
            lines.push(row(k, d));
        }
        lines.push(Line::raw(""));
        lines.push(Line::styled("Global", theme::header()));
        lines.push(Line::raw(""));
        for (k, d) in [
            ("j/k ↑/↓", "move"),
            ("g/G", "top / bottom"),
            ("PgUp/PgDn", "page"),
            ("Esc / q", "back (close nested view)"),
            ("Q / Ctrl-C", "quit everything"),
            ("?", "toggle this help"),
        ] {
            lines.push(row(k, d));
        }
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(theme::ACCENT))
            .title(Span::styled(" ratatui-everything · help ", theme::accent()));
        f.render_widget(Paragraph::new(lines).block(block), r);
    }
}

/// Run the interactive terminal UI.
pub fn run(build: impl FnOnce() -> Result<Box<dyn Viewer>>) -> Result<()> {
    INTERACTIVE.store(true, Ordering::Relaxed);
    let mut terminal = ratatui::init();
    crate::viewer::image::init_picker_from_terminal();
    let root = match build() {
        Ok(v) => v,
        Err(e) => {
            ratatui::restore();
            return Err(e);
        }
    };
    let mut app = App::new(root);
    let res = (|| -> Result<()> {
        let mut dirty = true;
        loop {
            if dirty {
                terminal.draw(|f| app.draw(f))?;
                dirty = false;
            }
            if app.quit {
                return Ok(());
            }
            if event::poll(Duration::from_millis(80))? {
                match event::read()? {
                    Event::Key(k) => {
                        app.on_key(k);
                        dirty = true;
                    }
                    Event::Resize(..) => dirty = true,
                    _ => {}
                }
            }
            dirty |= app.tick();
        }
    })();
    ratatui::restore();
    res
}

//! File explorer with a live preview pane that reuses every other viewer.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use serde_json::{Value, json};
use unicode_width::UnicodeWidthStr;

use super::{Action, Viewer, open_path};
use crate::detect::{self, Kind};
use crate::theme;
use crate::widgets::{Prompt, PromptEvent, Scroll, ellipsize, human_size};

struct Entry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    is_link: bool,
    exec: bool,
    size: u64,
    mtime: Option<SystemTime>,
}

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    Name,
    Size,
    Modified,
}

pub struct DirViewer {
    path: PathBuf,
    all: Vec<Entry>,
    view: Vec<usize>,
    scroll: Scroll,
    page: usize,
    hidden: bool,
    sort: Sort,
    prompt: Prompt,
    filter: String,
    show_preview: bool,
    preview: Option<(PathBuf, Preview)>,
    /// A large file waiting for the selection to settle before it is previewed.
    pending: Option<(PathBuf, Instant)>,
    /// `None`: build every preview immediately (headless). `Some(d)`: files above
    /// `PREVIEW_INSTANT_LIMIT` are previewed only once selected for `d`, so holding `j` over
    /// big files does not open (read, parse, analyze) each one on the way.
    preview_delay: Option<Duration>,
}

type Preview = Result<Box<dyn Viewer>, String>;

const PREVIEW_LIMIT: u64 = 64 << 20;
/// Files up to this size are previewed as soon as they are selected.
const PREVIEW_INSTANT_LIMIT: u64 = 1 << 20;
/// How long a larger file must stay selected before it is previewed (interactive only).
const PREVIEW_DEBOUNCE: Duration = Duration::from_millis(150);

fn entry_style(e: &Entry) -> Style {
    if e.is_dir {
        return Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD);
    }
    if e.is_link {
        return Style::new().fg(Color::Cyan).add_modifier(Modifier::ITALIC);
    }
    let ext = detect::extension(&e.name);
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "tiff" | "svg" | "qoi" => {
            Style::new().fg(Color::Magenta)
        }
        "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "rar" | "bz2" | "deb" | "rpm" => {
            Style::new().fg(Color::Red)
        }
        "json" | "yaml" | "yml" | "toml" | "csv" | "tsv" | "jsonl" | "xml" => {
            Style::new().fg(Color::Yellow)
        }
        "md" | "markdown" | "txt" | "rst" => Style::new(),
        "log" => theme::muted(),
        "exe" | "dll" | "so" | "o" | "a" | "sys" | "dylib" | "elf" | "bin" => {
            Style::new().fg(Color::LightRed)
        }
        _ if e.exec => Style::new().fg(Color::Green).add_modifier(Modifier::BOLD),
        _ => Style::new(),
    }
}

fn icon(e: &Entry) -> &'static str {
    if e.is_dir {
        "▸ "
    } else if e.is_link {
        "↪ "
    } else if e.exec {
        "* "
    } else {
        "  "
    }
}

/// Detect a file's kind from its first 8 KiB (cheap, for listings).
pub fn quick_kind(path: &Path) -> Option<Kind> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.is_dir() {
        return Some(Kind::Dir);
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 8192];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    let name = path.file_name()?.to_string_lossy().into_owned();
    Some(detect::detect(Some(&name), &buf))
}

fn build_preview(path: &Path, size: u64) -> Preview {
    if size > PREVIEW_LIMIT {
        Err(format!(
            "{} — too large to preview, press ⏎ to open",
            human_size(size)
        ))
    } else {
        open_path(path, None).map_err(|err| format!("{err:#}"))
    }
}

impl DirViewer {
    pub fn new(path: &Path) -> Result<Self> {
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut d = DirViewer {
            path,
            all: Vec::new(),
            view: Vec::new(),
            scroll: Scroll::default(),
            page: 10,
            hidden: false,
            sort: Sort::Name,
            prompt: Prompt::default(),
            filter: String::new(),
            show_preview: true,
            preview: None,
            pending: None,
            preview_delay: crate::app::is_interactive().then_some(PREVIEW_DEBOUNCE),
        };
        d.load()?;
        Ok(d)
    }

    fn load(&mut self) -> Result<()> {
        self.all.clear();
        for e in std::fs::read_dir(&self.path)?.flatten() {
            let path = e.path();
            let lmeta = e.metadata().ok();
            let is_link = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            let meta = if is_link {
                std::fs::metadata(&path).ok().or(lmeta)
            } else {
                lmeta
            };
            let (is_dir, size, exec, mtime) = match &meta {
                Some(m) => (
                    m.is_dir(),
                    m.len(),
                    m.is_file() && m.permissions().mode() & 0o111 != 0,
                    m.modified().ok(),
                ),
                None => (false, 0, false, None),
            };
            self.all.push(Entry {
                name: e.file_name().to_string_lossy().into_owned(),
                path,
                is_dir,
                is_link,
                exec,
                size,
                mtime,
            });
        }
        self.sort_entries();
        self.rebuild();
        Ok(())
    }

    fn sort_entries(&mut self) {
        let sort = self.sort;
        self.all.sort_by(|a, b| {
            b.is_dir.cmp(&a.is_dir).then_with(|| match sort {
                Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                Sort::Size => b.size.cmp(&a.size),
                Sort::Modified => b.mtime.cmp(&a.mtime),
            })
        });
    }

    fn rebuild(&mut self) {
        let f = self.filter.to_lowercase();
        self.view = (0..self.all.len())
            .filter(|&i| {
                let e = &self.all[i];
                (self.hidden || !e.name.starts_with('.'))
                    && (f.is_empty() || e.name.to_lowercase().contains(&f))
            })
            .collect();
        self.scroll.clamp(self.view.len());
    }

    fn selected(&self) -> Option<&Entry> {
        self.view.get(self.scroll.sel).map(|&i| &self.all[i])
    }

    fn cd(&mut self, to: PathBuf, select: Option<String>) -> Action {
        let old = std::mem::replace(&mut self.path, to);
        if let Err(e) = self.load() {
            self.path = old;
            let _ = self.load();
            return Action::Status(format!("cannot open: {e}"));
        }
        self.filter.clear();
        self.rebuild();
        self.scroll = Scroll::default();
        if let Some(name) = select
            && let Some(p) = self.view.iter().position(|&i| self.all[i].name == name)
        {
            self.scroll.sel = p;
        }
        self.preview = None;
        self.pending = None;
        Action::None
    }

    /// Debounce previews of large files (see `preview_delay`); `None` builds them at once.
    /// The interactive UI enables this by default; headless rendering never does.
    pub fn set_preview_delay(&mut self, delay: Option<Duration>) {
        self.preview_delay = delay;
    }

    /// True while a selected large file waits for its (debounced) preview.
    pub fn preview_pending(&self) -> bool {
        self.pending.is_some()
    }

    fn update_preview(&mut self) {
        let Some(e) = self.selected() else {
            self.preview = None;
            self.pending = None;
            return;
        };
        if self.preview.as_ref().is_some_and(|(p, _)| *p == e.path) || e.is_dir {
            if e.is_dir {
                self.preview = None;
                self.pending = None;
            }
            return;
        }
        let (path, size) = (e.path.clone(), e.size);
        if self.preview_delay.is_some() && size > PREVIEW_INSTANT_LIMIT && size <= PREVIEW_LIMIT {
            if self.pending.as_ref().is_none_or(|(p, _)| *p != path) {
                self.pending = Some((path, Instant::now()));
                // The old preview belongs to another file; free it now.
                self.preview = None;
            }
            return;
        }
        self.pending = None;
        self.preview = Some((path.clone(), build_preview(&path, size)));
    }

    /// Build the pending preview once the selection has rested on it long enough.
    fn settle_preview(&mut self) -> bool {
        let (Some(delay), Some((path, since))) = (self.preview_delay, &self.pending) else {
            return false;
        };
        if since.elapsed() < delay || !self.show_preview {
            return false;
        }
        let path = path.clone();
        self.pending = None;
        // A key may have moved the selection since the last frame; render re-arms it then.
        let Some(size) = self.selected().filter(|e| e.path == path).map(|e| e.size) else {
            return true;
        };
        self.preview = Some((path.clone(), build_preview(&path, size)));
        true
    }

    fn render_dir_preview(&self, f: &mut Frame, area: Rect, path: &Path) {
        let mut items: Vec<(bool, String)> = std::fs::read_dir(path)
            .map(|rd| {
                rd.flatten()
                    .map(|e| {
                        (
                            e.file_type().map(|t| t.is_dir()).unwrap_or(false),
                            e.file_name().to_string_lossy().into_owned(),
                        )
                    })
                    .filter(|(_, n)| self.hidden || !n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(a.1.to_lowercase().cmp(&b.1.to_lowercase()))
        });
        let n = items.len();
        let mut lines: Vec<Line> = vec![Line::styled(format!("{n} entries"), theme::muted())];
        lines.extend(items.into_iter().take(area.height as usize).map(|(d, n)| {
            if d {
                Line::styled(
                    format!("▸ {n}/"),
                    Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD),
                )
            } else {
                Line::raw(format!("  {n}"))
            }
        }));
        f.render_widget(Paragraph::new(lines), area);
    }
}

impl Viewer for DirViewer {
    fn title(&self) -> String {
        // Inside the working directory: show it relative to the cwd's name.
        if let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize)
            && let Ok(rel) = self.path.strip_prefix(&cwd)
        {
            let base = cwd
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".into());
            let rel = rel.display().to_string();
            return if rel.is_empty() {
                format!("{base}/")
            } else {
                format!("{base}/{rel}/")
            };
        }
        let home = std::env::var("HOME").unwrap_or_default();
        let p = self.path.display().to_string();
        if !home.is_empty() && p.starts_with(&home) {
            format!("~{}", &p[home.len()..])
        } else {
            p
        }
    }
    fn kind(&self) -> Kind {
        Kind::Dir
    }

    fn tick(&mut self) -> bool {
        if self.settle_preview() {
            return true;
        }
        match self.preview.as_mut() {
            Some((_, Ok(v))) => v.tick(),
            _ => false,
        }
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let [main, foot] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
        let (list_area, prev_area) = if self.show_preview && main.width >= 60 {
            let lw = (main.width * 2 / 5).clamp(28, 60);
            let [a, b] =
                Layout::horizontal([Constraint::Length(lw), Constraint::Min(10)]).areas(main);
            (a, Some(b))
        } else {
            (main, None)
        };
        let h = list_area.height as usize;
        self.page = h;
        self.scroll.fit(h, self.view.len());
        let w = list_area.width.saturating_sub(1) as usize;
        let lines: Vec<Line> = self
            .view
            .iter()
            .enumerate()
            .skip(self.scroll.off)
            .take(h)
            .map(|(vi, &i)| {
                let e = &self.all[i];
                let size = if e.is_dir {
                    String::new()
                } else {
                    human_size(e.size)
                };
                let name = format!("{}{}", e.name, if e.is_dir { "/" } else { "" });
                let name_w = w.saturating_sub(size.width() + 3);
                let name = ellipsize(&name, name_w);
                let pad = w.saturating_sub(2 + name.width() + size.width());
                let mut l = Line::from(vec![
                    Span::styled(icon(e), theme::accent()),
                    Span::styled(name, entry_style(e)),
                    Span::raw(" ".repeat(pad)),
                    Span::styled(size, theme::muted()),
                ]);
                if vi == self.scroll.sel {
                    l = l.style(theme::selected());
                }
                l
            })
            .collect();
        let block = Block::new()
            .borders(Borders::RIGHT)
            .border_style(theme::border());
        if self.view.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(" (empty)", theme::muted())).block(block),
                list_area,
            );
        } else {
            f.render_widget(Paragraph::new(lines).block(block), list_area);
        }

        if let Some(pa) = prev_area {
            let pa = Rect {
                x: pa.x + 1,
                width: pa.width.saturating_sub(1),
                ..pa
            };
            self.update_preview();
            let sel_dir = self.selected().filter(|e| e.is_dir).map(|e| e.path.clone());
            if let Some(d) = sel_dir {
                self.render_dir_preview(f, pa, &d);
            } else if self.pending.is_some() {
                let size = self.selected().map(|e| e.size).unwrap_or(0);
                f.render_widget(
                    Paragraph::new(Span::styled(
                        format!("{} — loading preview…", human_size(size)),
                        theme::muted(),
                    )),
                    pa,
                );
            } else {
                match self.preview.as_mut() {
                    Some((_, Ok(v))) => {
                        let [badge, body] =
                            Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(pa);
                        f.render_widget(
                            Paragraph::new(Line::from(vec![
                                Span::styled(format!(" {} ", v.kind().label()), theme::badge()),
                                Span::styled(" preview · ⏎ to open", theme::muted()),
                            ])),
                            badge,
                        );
                        v.render(f, body);
                    }
                    Some((_, Err(e))) => {
                        f.render_widget(Paragraph::new(Span::styled(e.clone(), theme::muted())), pa)
                    }
                    None => {}
                }
            }
        }

        let footer = if self.prompt.active {
            self.prompt.line()
        } else {
            let total: u64 = self
                .view
                .iter()
                .map(|&i| self.all[i].size)
                .filter(|_| true)
                .sum();
            let sort = match self.sort {
                Sort::Name => "name",
                Sort::Size => "size",
                Sort::Modified => "modified",
            };
            let mut v = vec![Span::styled(
                format!(
                    " {} items · {} · sort: {sort}{}",
                    self.view.len(),
                    human_size(total),
                    if self.hidden { " · hidden shown" } else { "" }
                ),
                theme::muted(),
            )];
            if !self.filter.is_empty() {
                v.push(Span::styled(
                    format!("  filter: {}", self.filter),
                    theme::accent(),
                ));
            }
            Line::from(v)
        };
        f.render_widget(Paragraph::new(footer), foot);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.prompt.active {
            match self.prompt.handle(key) {
                PromptEvent::Cancel => self.filter.clear(),
                _ => self.filter = self.prompt.text.clone(),
            }
            self.rebuild();
            return Action::None;
        }
        if self.scroll.nav(key, self.view.len(), self.page) {
            return Action::None;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                let Some(e) = self.selected() else {
                    return Action::None;
                };
                let (path, is_dir) = (e.path.clone(), e.is_dir);
                if is_dir {
                    return self.cd(path, None);
                }
                if key.code != KeyCode::Enter {
                    return Action::None;
                }
                // Reuse the preview viewer if we have it.
                if let Some((p, Ok(_))) = &self.preview
                    && *p == path
                    && let Some((_, Ok(v))) = self.preview.take()
                {
                    return Action::Push(v);
                }
                match open_path(&path, None) {
                    Ok(v) => Action::Push(v),
                    Err(e) => Action::Status(format!("{e:#}")),
                }
            }
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Backspace => {
                let cur = self
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned());
                match self.path.parent() {
                    Some(p) => self.cd(p.to_path_buf(), cur),
                    None => Action::None,
                }
            }
            KeyCode::Char('.') => {
                self.hidden = !self.hidden;
                self.rebuild();
                Action::None
            }
            KeyCode::Char('p') => {
                self.show_preview = !self.show_preview;
                Action::None
            }
            KeyCode::Char('s') => {
                self.sort = match self.sort {
                    Sort::Name => Sort::Size,
                    Sort::Size => Sort::Modified,
                    Sort::Modified => Sort::Name,
                };
                self.sort_entries();
                self.rebuild();
                Action::None
            }
            KeyCode::Char('/') => {
                self.prompt.open("filter: ");
                Action::None
            }
            KeyCode::Char('~') => match std::env::var("HOME") {
                Ok(h) => self.cd(PathBuf::from(h), None),
                Err(_) => Action::None,
            },
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.rebuild();
                Action::None
            }
            _ => Action::Unhandled,
        }
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("⏎/l", "open"),
            ("h", "parent"),
            ("/", "filter"),
            (".", "hidden"),
            ("s", "sort"),
            ("p", "preview"),
        ]
    }

    fn capturing(&self) -> bool {
        self.prompt.active
    }

    fn inspect(&self) -> Value {
        let mut kinds = std::collections::BTreeMap::<&str, usize>::new();
        let entries: Vec<Value> = self
            .all
            .iter()
            .take(500)
            .map(|e| {
                let k = if e.is_dir {
                    Some(Kind::Dir)
                } else {
                    quick_kind(&e.path)
                };
                let kn = k.map(|k| k.name()).unwrap_or("unknown");
                *kinds.entry(kn).or_default() += 1;
                json!({
                    "name": e.name,
                    "type": if e.is_dir { "dir" } else if e.is_link { "symlink" } else { "file" },
                    "kind": kn,
                    "size": if e.is_dir { Value::Null } else { json!(e.size) },
                    "executable": e.exec,
                })
            })
            .collect();
        json!({
            "name": self.path.display().to_string(),
            "kind": "dir",
            "entries_total": self.all.len(),
            "dirs": self.all.iter().filter(|e| e.is_dir).count(),
            "files": self.all.iter().filter(|e| !e.is_dir).count(),
            "total_file_size": self.all.iter().filter(|e| !e.is_dir).map(|e| e.size).sum::<u64>(),
            "kinds": kinds,
            "entries": entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(t: &mut Terminal<TestBackend>, v: &mut DirViewer) -> String {
        t.draw(|f| v.render(f, f.area())).unwrap();
        crate::snapshot::buffer_to_string(t.backend().buffer(), false)
    }

    fn key(c: char) -> KeyEvent {
        KeyEvent::from(KeyCode::Char(c))
    }

    #[test]
    fn large_previews_wait_for_the_selection_to_settle() {
        let dir = std::env::temp_dir().join(format!("rte-dir-preview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "hello preview\n").unwrap();
        // Sparse, so it costs no disk (or RAM on a tmpfs) but is over the instant limit.
        let big = std::fs::File::create(dir.join("b.bin")).unwrap();
        big.set_len(PREVIEW_INSTANT_LIMIT + 1).unwrap();
        drop(big);

        let mut t = Terminal::new(TestBackend::new(100, 12)).unwrap();
        let mut v = DirViewer::new(&dir).unwrap();
        v.set_preview_delay(Some(Duration::from_millis(40)));
        // Small file: previewed at once.
        assert!(screen(&mut t, &mut v).contains("hello preview"));
        assert!(!v.preview_pending());
        // Large file: a placeholder until it stays selected for the delay.
        v.handle_key(key('j'));
        assert!(screen(&mut t, &mut v).contains("loading preview…"));
        assert!(v.preview_pending());
        assert!(!v.tick());
        // Moving away before it settles: the stale request is dropped, not built.
        v.handle_key(key('k'));
        std::thread::sleep(Duration::from_millis(50));
        assert!(v.tick());
        assert!(v.preview.is_none());
        assert!(screen(&mut t, &mut v).contains("hello preview"));
        // Back on the large file and wait it out: the real preview appears.
        v.handle_key(key('j'));
        screen(&mut t, &mut v);
        std::thread::sleep(Duration::from_millis(50));
        assert!(v.tick());
        assert!(!v.preview_pending());
        let s = screen(&mut t, &mut v);
        assert!(!s.contains("loading preview…"), "{s}");
        assert!(s.contains("preview · ⏎ to open"), "{s}");

        // Headless (no delay): previews are built synchronously, as before.
        let mut h = DirViewer::new(&dir).unwrap();
        h.set_preview_delay(None);
        h.handle_key(key('j'));
        assert!(screen(&mut t, &mut h).contains("preview · ⏎ to open"));
        assert!(!h.preview_pending());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

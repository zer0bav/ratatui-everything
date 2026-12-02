//! Images rendered with the best protocol the terminal supports (kitty, sixel, iTerm2, halfblocks).

use std::io::IsTerminal;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use image::{DynamicImage, GenericImageView};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui_image::StatefulImage;
use ratatui_image::picker::Picker;
use ratatui_image::protocol::StatefulProtocol;
use serde_json::{Value, json};

use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::Kind;
use crate::theme;
use crate::widgets::human_size;

static PICKER: OnceLock<Picker> = OnceLock::new();

/// Does the environment suggest a terminal with a pixel graphics protocol?
/// Querying a terminal that never answers leaves a reader thread that eats keystrokes,
/// so we only ask when it is likely to reply. `RTE_GRAPHICS=1/0` overrides.
fn graphics_terminal_likely() -> bool {
    if let Ok(v) = std::env::var("RTE_GRAPHICS") {
        return !matches!(v.as_str(), "0" | "false" | "no" | "halfblocks");
    }
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let term = env("TERM");
    let prog = env("TERM_PROGRAM");
    !env("KITTY_WINDOW_ID").is_empty()
        || !env("GHOSTTY_RESOURCES_DIR").is_empty()
        || !env("WEZTERM_EXECUTABLE").is_empty()
        || !env("KONSOLE_VERSION").is_empty()
        || !env("WT_SESSION").is_empty()
        || term.contains("kitty")
        || term.contains("ghostty")
        || term.starts_with("foot")
        || term.contains("mlterm")
        || matches!(
            prog.as_str(),
            "iTerm.app" | "WezTerm" | "ghostty" | "rio" | "WarpTerminal"
        )
}

/// Ask the terminal which graphics protocol it speaks. Only valid in an interactive tty.
pub fn init_picker_from_terminal() {
    if std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && graphics_terminal_likely()
    {
        let p = Picker::from_query_stdio().unwrap_or_else(|_| Picker::halfblocks());
        let _ = PICKER.set(p);
    }
}

fn picker() -> &'static Picker {
    PICKER.get_or_init(Picker::halfblocks)
}

pub struct ImageViewer {
    name: String,
    size: usize,
    img: DynamicImage,
    format: String,
    proto: Option<StatefulProtocol>,
    info: bool,
    palette: Vec<(u8, u8, u8, f32)>,
}

/// Most common colors on a downscaled copy, 4 bits per channel buckets.
fn dominant_colors(img: &DynamicImage, n: usize) -> Vec<(u8, u8, u8, f32)> {
    let thumb = img.thumbnail(64, 64).to_rgba8();
    let mut counts = std::collections::HashMap::<(u8, u8, u8), u32>::new();
    let mut total = 0u32;
    for p in thumb.pixels() {
        if p[3] < 32 {
            continue;
        }
        *counts.entry((p[0] >> 4, p[1] >> 4, p[2] >> 4)).or_default() += 1;
        total += 1;
    }
    let mut v: Vec<_> = counts.into_iter().collect();
    // Ties broken by color: HashMap order is random, and snapshots must be deterministic.
    v.sort_by_key(|e| (std::cmp::Reverse(e.1), e.0));
    v.into_iter()
        .take(n)
        .map(|((r, g, b), c)| {
            (
                r << 4 | 8,
                g << 4 | 8,
                b << 4 | 8,
                c as f32 * 100.0 / total.max(1) as f32,
            )
        })
        .collect()
}

impl ImageViewer {
    pub fn new(input: &Input) -> Result<Self> {
        let reader = image::ImageReader::new(std::io::Cursor::new(&input.bytes[..]))
            .with_guessed_format()?;
        let format = reader
            .format()
            .map(|f| format!("{f:?}"))
            .unwrap_or_else(|| "unknown".into());
        let img = reader.decode().context("cannot decode image")?;
        let palette = dominant_colors(&img, 6);
        Ok(ImageViewer {
            name: input.name.clone(),
            size: input.bytes.len(),
            img,
            format,
            proto: None,
            info: true,
            palette,
        })
    }

    fn info_lines(&self) -> Vec<Line<'static>> {
        let (w, h) = self.img.dimensions();
        let kv = |k: &str, v: String| {
            Line::from(vec![
                Span::styled(format!("{k:<10}"), theme::muted()),
                Span::raw(v),
            ])
        };
        let mut l = vec![
            kv("format", self.format.clone()),
            kv("size", format!("{w} × {h}")),
            kv("pixels", format!("{:.2} MP", (w as f64 * h as f64) / 1e6)),
            kv("color", format!("{:?}", self.img.color())),
            kv(
                "alpha",
                if self.img.color().has_alpha() {
                    "yes".into()
                } else {
                    "no".into()
                },
            ),
            kv("file", human_size(self.size as u64)),
            kv("protocol", format!("{:?}", picker().protocol_type())),
            Line::raw(""),
            Line::styled("Dominant colors", theme::header()),
        ];
        for &(r, g, b, pct) in &self.palette {
            l.push(Line::from(vec![
                Span::styled("████ ", Style::new().fg(Color::Rgb(r, g, b))),
                Span::raw(format!("#{r:02x}{g:02x}{b:02x} ")),
                Span::styled(format!("{pct:>4.1}%"), theme::muted()),
            ]));
        }
        l
    }
}

impl Viewer for ImageViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        Kind::Image
    }

    fn render(&mut self, f: &mut Frame, area: Rect) {
        let (img_area, side) = if self.info && area.width > 60 {
            let [a, b] =
                Layout::horizontal([Constraint::Min(20), Constraint::Length(30)]).areas(area);
            (a, Some(b))
        } else {
            (area, None)
        };
        let proto = self
            .proto
            .get_or_insert_with(|| picker().new_resize_protocol(self.img.clone()));
        f.render_stateful_widget(StatefulImage::default(), img_area, proto);
        if let Some(s) = side {
            let block = Block::new()
                .borders(Borders::LEFT)
                .border_style(theme::border())
                .title(Span::styled(" Image ", theme::header()));
            f.render_widget(Paragraph::new(self.info_lines()).block(block), s);
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Char('i') => {
                self.info = !self.info;
                Action::None
            }
            _ => Action::Unhandled,
        }
    }

    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![("i", "toggle info")]
    }

    fn inspect(&self) -> Value {
        let (w, h) = self.img.dimensions();
        let colors: Vec<Value> = self.palette.iter().map(|&(r, g, b, p)| json!({"hex": format!("#{r:02x}{g:02x}{b:02x}"), "percent": (p * 10.0).round() / 10.0})).collect();
        let luma = self.img.thumbnail(64, 64).to_luma8();
        let bright =
            luma.pixels().map(|p| p[0] as f64).sum::<f64>() / luma.pixels().len().max(1) as f64;
        merge(
            base_info(&self.name, Kind::Image, self.size),
            json!({
                "format": self.format,
                "width": w,
                "height": h,
                "color_type": format!("{:?}", self.img.color()),
                "has_alpha": self.img.color().has_alpha(),
                "mean_brightness": (bright / 2.55).round(),
                "dominant_colors": colors,
                "hint": "the render tool shows the image as halfblock text art"
            }),
        )
    }
}

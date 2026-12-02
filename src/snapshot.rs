//! Headless rendering: run the real UI on a `TestBackend`, replay keys, dump the screen as text
//! (optionally with ANSI colors). Used by `rte snapshot`, the MCP server and tests.

use anyhow::Result;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::viewer::Viewer;

/// Parse a key script such as `jjl/foo<enter><c-d>`.
pub fn parse_keys(s: &str) -> Vec<KeyEvent> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if c == '<'
            && let Some(end) = rest.find('>')
        {
            let tok = rest[1..end].to_ascii_lowercase();
            let key = match tok.as_str() {
                "enter" | "cr" | "ret" => Some(KeyEvent::from(KeyCode::Enter)),
                "esc" => Some(KeyEvent::from(KeyCode::Esc)),
                "tab" => Some(KeyEvent::from(KeyCode::Tab)),
                "s-tab" | "backtab" => Some(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT)),
                "up" => Some(KeyEvent::from(KeyCode::Up)),
                "down" => Some(KeyEvent::from(KeyCode::Down)),
                "left" => Some(KeyEvent::from(KeyCode::Left)),
                "right" => Some(KeyEvent::from(KeyCode::Right)),
                "pgup" | "pageup" => Some(KeyEvent::from(KeyCode::PageUp)),
                "pgdn" | "pagedown" => Some(KeyEvent::from(KeyCode::PageDown)),
                "home" => Some(KeyEvent::from(KeyCode::Home)),
                "end" => Some(KeyEvent::from(KeyCode::End)),
                "bs" | "backspace" => Some(KeyEvent::from(KeyCode::Backspace)),
                "space" => Some(KeyEvent::from(KeyCode::Char(' '))),
                "lt" => Some(KeyEvent::from(KeyCode::Char('<'))),
                t if t.starts_with("c-") && t.len() == 3 => Some(KeyEvent::new(
                    KeyCode::Char(t.as_bytes()[2] as char),
                    KeyModifiers::CONTROL,
                )),
                _ => None,
            };
            if let Some(k) = key {
                out.push(k);
                rest = &rest[end + 1..];
                continue;
            }
        }
        out.push(KeyEvent::from(KeyCode::Char(c)));
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Render a viewer headlessly after replaying `keys`.
pub fn render(
    viewer: Box<dyn Viewer>,
    width: u16,
    height: u16,
    keys: &[KeyEvent],
    format: Format,
) -> Result<String> {
    let mut app = App::new(viewer);
    let mut term = Terminal::new(TestBackend::new(width.max(20), height.max(5)))?;
    app.tick();
    term.draw(|f| app.draw(f))?;
    for k in keys {
        app.on_key(*k);
        app.tick();
        if app.quit {
            break;
        }
        term.draw(|f| app.draw(f))?;
    }
    let buf = term.backend().buffer();
    Ok(match format {
        Format::Text => buffer_to_string(buf, false),
        Format::Ansi => buffer_to_string(buf, true),
        Format::Svg => buffer_to_svg(buf),
    })
}

/// Output format for headless renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Text,
    Ansi,
    Svg,
}

// Catppuccin Mocha, used to give named colors a concrete value in SVG output.
const PALETTE: [&str; 16] = [
    "#45475a", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#cba6f7", "#94e2d5", "#bac2de",
    "#6c7086", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#cdd6f4",
];
const DEFAULT_FG: &str = "#cdd6f4";
const DEFAULT_BG: &str = "#1e1e2e";

fn hex_color(c: Color) -> Option<String> {
    let idx = |i: usize| Some(PALETTE[i].to_string());
    match c {
        Color::Reset => None,
        Color::Black => idx(0),
        Color::Red => idx(1),
        Color::Green => idx(2),
        Color::Yellow => idx(3),
        Color::Blue => idx(4),
        Color::Magenta => idx(5),
        Color::Cyan => idx(6),
        Color::Gray => idx(7),
        Color::DarkGray => idx(8),
        Color::LightRed => idx(9),
        Color::LightGreen => idx(10),
        Color::LightYellow => idx(11),
        Color::LightBlue => idx(12),
        Color::LightMagenta => idx(13),
        Color::LightCyan => idx(14),
        Color::White => idx(15),
        Color::Rgb(r, g, b) => Some(format!("#{r:02x}{g:02x}{b:02x}")),
        Color::Indexed(i) if i < 16 => idx(i as usize),
        Color::Indexed(i) if i >= 232 => {
            let v = 8 + (i - 232) * 10;
            Some(format!("#{v:02x}{v:02x}{v:02x}"))
        }
        Color::Indexed(i) => {
            let i = i - 16;
            let lvl = |x: u8| if x == 0 { 0 } else { 55 + x * 40 };
            Some(format!(
                "#{:02x}{:02x}{:02x}",
                lvl(i / 36),
                lvl(i / 6 % 6),
                lvl(i % 6)
            ))
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Geometry of a block-element glyph as fractions of the cell: (x, y, w, h, opacity).
/// Drawing these as rectangles keeps bars and sparklines crisp in any font.
fn block_geometry(sym: &str) -> Option<(f32, f32, f32, f32, f32)> {
    let eighth = |n: f32| Some((0.0, 1.0 - n / 8.0, 1.0, n / 8.0, 1.0));
    let left = |n: f32| Some((0.0, 0.0, n / 8.0, 1.0, 1.0));
    match sym {
        "█" => Some((0.0, 0.0, 1.0, 1.0, 1.0)),
        "▀" => Some((0.0, 0.0, 1.0, 0.5, 1.0)),
        "▄" => eighth(4.0),
        "▐" => Some((0.5, 0.0, 0.5, 1.0, 1.0)),
        "▁" => eighth(1.0),
        "▂" => eighth(2.0),
        "▃" => eighth(3.0),
        "▅" => eighth(5.0),
        "▆" => eighth(6.0),
        "▇" => eighth(7.0),
        "▏" => left(1.0),
        "▎" => left(2.0),
        "▍" => left(3.0),
        "▌" => left(4.0),
        "▋" => left(5.0),
        "▊" => left(6.0),
        "▉" => left(7.0),
        "░" => Some((0.0, 0.0, 1.0, 1.0, 0.25)),
        "▒" => Some((0.0, 0.0, 1.0, 1.0, 0.5)),
        "▓" => Some((0.0, 0.0, 1.0, 1.0, 0.75)),
        "─" => Some((0.0, 0.47, 1.0, 0.06, 1.0)),
        "━" => Some((0.0, 0.44, 1.0, 0.12, 1.0)),
        "│" => Some((0.45, 0.0, 0.1, 1.0, 1.0)),
        _ => None,
    }
}

/// Render the buffer as a standalone SVG "screenshot" with a window frame.
///
/// Every glyph is placed at its own cell coordinate (`x="x1 x2 ..."`), so the layout stays
/// on the grid whatever font the viewer falls back to, and browsers cannot collapse spaces.
pub fn buffer_to_svg(buf: &Buffer) -> String {
    let area = buf.area;
    let (cw, ch, pad, bar) = (8.4f32, 18.0f32, 14.0f32, 30.0f32);
    let w = pad * 2.0 + area.width as f32 * cw;
    let h = bar + pad + area.height as f32 * ch + pad;
    // Three layers: cell backgrounds, block glyphs drawn as shapes, then text.
    let mut rects = String::new();
    let mut blocks = String::new();
    let mut texts = String::new();

    // (y fraction, height fraction, opacity, color, x, width)
    type BlockRun = (f32, f32, f32, String, f32, f32);
    let flush_block = |out: &mut String, run: &mut Option<BlockRun>, ty: f32| {
        if let Some((by, bh, op, color, rx, rw)) = run.take() {
            let opacity = if op < 1.0 {
                format!(r#" fill-opacity="{op}""#)
            } else {
                String::new()
            };
            out.push_str(&format!(
                r#"<rect x="{rx:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="{color}"{opacity}/>"#,
                ty + by * ch,
                rw + 0.3,
                bh * ch + 0.3
            ));
        }
    };

    type TextKey = (String, Modifier);
    let flush_text =
        |texts: &mut String, cur: &mut Option<(TextKey, Vec<f32>, String)>, baseline: f32| {
            if let Some(((fill, m), xs, chars)) = cur.take() {
                let mut attrs = format!(r#" fill="{fill}""#);
                if m.contains(Modifier::BOLD) {
                    attrs.push_str(r#" font-weight="bold""#);
                }
                if m.contains(Modifier::ITALIC) {
                    attrs.push_str(r#" font-style="italic""#);
                }
                if m.contains(Modifier::UNDERLINED) {
                    attrs.push_str(r#" text-decoration="underline""#);
                }
                if m.contains(Modifier::DIM) {
                    attrs.push_str(r#" opacity="0.6""#);
                }
                let xs: Vec<String> = xs.iter().map(|x| format!("{x:.1}")).collect();
                texts.push_str(&format!(
                    r#"<text x="{}" y="{baseline:.1}"{attrs}>{}</text>"#,
                    xs.join(" "),
                    xml_escape(&chars)
                ));
            }
        };

    for y in area.top()..area.bottom() {
        let ty = bar + pad + (y - area.top()) as f32 * ch;
        let baseline = ty + ch * 0.76;
        let mut cur: Option<(TextKey, Vec<f32>, String)> = None;
        let mut bg_run: Option<(String, f32, f32)> = None;
        let mut block_run: Option<BlockRun> = None;
        let mut x = area.left();
        while x < area.right() {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            let cells = sym.width().max(1) as u16;
            let cx = pad + (x - area.left()) as f32 * cw;
            let cell_w = cells as f32 * cw;
            let (mut fg, mut bg) = (hex_color(cell.fg), hex_color(cell.bg));
            if cell.modifier.contains(Modifier::REVERSED) {
                let f = fg.unwrap_or_else(|| DEFAULT_FG.into());
                let b = bg.unwrap_or_else(|| DEFAULT_BG.into());
                fg = Some(b);
                bg = Some(f);
            }
            let fg = fg.unwrap_or_else(|| DEFAULT_FG.into());

            // Background: merge neighbouring cells with the same color.
            match (&mut bg_run, bg) {
                (Some((c, _, rw)), Some(b)) if *c == b => *rw += cell_w,
                (run, b) => {
                    if let Some((c, rx, rw)) = run.take() {
                        rects.push_str(&format!(r#"<rect x="{rx:.1}" y="{ty:.1}" width="{:.1}" height="{ch:.1}" fill="{c}"/>"#, rw + 0.3));
                    }
                    *run = b.map(|b| (b, cx, cell_w));
                }
            }

            let block = block_geometry(sym);
            // Full-width blocks with the same shape and color merge into one rectangle,
            // so translucent shades (░) do not show seams between cells.
            let full = block
                .filter(|b| b.0 == 0.0 && b.2 == 1.0)
                .map(|b| (b.1, b.3, b.4, fg.clone()));
            let same_run = match (&block_run, &full) {
                (Some(r), Some(f)) => (r.0, r.1, r.2, &r.3) == (f.0, f.1, f.2, &f.3),
                _ => false,
            };
            if !same_run {
                flush_block(&mut blocks, &mut block_run, ty);
            }
            if let Some((by, bh, op, color)) = full {
                flush_text(&mut texts, &mut cur, baseline);
                match block_run.as_mut() {
                    Some(r) => r.5 += cell_w,
                    None => block_run = Some((by, bh, op, color, cx, cell_w)),
                }
            } else if let Some((bx, by, bw, bh, op)) = block {
                flush_text(&mut texts, &mut cur, baseline);
                let opacity = if op < 1.0 {
                    format!(r#" fill-opacity="{op}""#)
                } else {
                    String::new()
                };
                blocks.push_str(&format!(
                    r#"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="{fg}"{opacity}/>"#,
                    cx + bx * cw,
                    ty + by * ch,
                    bw * cw + 0.3,
                    bh * ch + 0.3
                ));
            } else if !sym.trim().is_empty() {
                let key = (fg, cell.modifier - Modifier::REVERSED);
                if cur.as_ref().is_some_and(|(k, _, _)| *k != key) {
                    flush_text(&mut texts, &mut cur, baseline);
                }
                let entry = cur.get_or_insert_with(|| (key, Vec::new(), String::new()));
                // One x per character; extra chars of a grapheme share the cell.
                for (i, c) in sym.chars().enumerate() {
                    entry.1.push(if i == 0 { cx } else { cx + 0.01 });
                    entry.2.push(c);
                }
            }
            x += cells;
        }
        flush_text(&mut texts, &mut cur, baseline);
        flush_block(&mut blocks, &mut block_run, ty);
        if let Some((c, rx, rw)) = bg_run {
            rects.push_str(&format!(
                r#"<rect x="{rx:.1}" y="{ty:.1}" width="{:.1}" height="{ch:.1}" fill="{c}"/>"#,
                rw + 0.3
            ));
        }
    }
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0}" height="{h:.0}" viewBox="0 0 {w:.0} {h:.0}">
<rect width="100%" height="100%" rx="10" fill="{DEFAULT_BG}"/>
<circle cx="20" cy="15" r="6" fill="#f38ba8"/><circle cx="40" cy="15" r="6" fill="#f9e2af"/><circle cx="60" cy="15" r="6" fill="#a6e3a1"/>
<g shape-rendering="crispEdges">{rects}{blocks}</g>
<g font-family="JetBrains Mono, Fira Code, SF Mono, Menlo, Consolas, DejaVu Sans Mono, monospace" font-size="14">{texts}</g>
</svg>
"##
    )
}

fn sgr_color(c: Color, fg: bool) -> String {
    let base = if fg { 30 } else { 40 };
    match c {
        Color::Reset => format!("{}", base + 9),
        Color::Black => format!("{base}"),
        Color::Red => format!("{}", base + 1),
        Color::Green => format!("{}", base + 2),
        Color::Yellow => format!("{}", base + 3),
        Color::Blue => format!("{}", base + 4),
        Color::Magenta => format!("{}", base + 5),
        Color::Cyan => format!("{}", base + 6),
        Color::Gray => format!("{}", base + 7),
        Color::DarkGray => format!("{}", base + 60),
        Color::LightRed => format!("{}", base + 61),
        Color::LightGreen => format!("{}", base + 62),
        Color::LightYellow => format!("{}", base + 63),
        Color::LightBlue => format!("{}", base + 64),
        Color::LightMagenta => format!("{}", base + 65),
        Color::LightCyan => format!("{}", base + 66),
        Color::White => format!("{}", base + 67),
        Color::Indexed(i) => format!("{};5;{i}", base + 8),
        Color::Rgb(r, g, b) => format!("{};2;{r};{g};{b}", base + 8),
    }
}

pub fn buffer_to_string(buf: &Buffer, ansi: bool) -> String {
    let area = buf.area;
    let mut out = String::new();
    for y in area.top()..area.bottom() {
        let mut line = String::new();
        let mut skip = 0;
        let mut last: Option<(Color, Color, Modifier)> = None;
        for x in area.left()..area.right() {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            skip = sym.width().saturating_sub(1);
            if ansi {
                let st = (cell.fg, cell.bg, cell.modifier);
                if last != Some(st) {
                    let mut codes = vec![
                        "0".to_string(),
                        sgr_color(cell.fg, true),
                        sgr_color(cell.bg, false),
                    ];
                    for (m, c) in [
                        (Modifier::BOLD, "1"),
                        (Modifier::DIM, "2"),
                        (Modifier::ITALIC, "3"),
                        (Modifier::UNDERLINED, "4"),
                        (Modifier::REVERSED, "7"),
                        (Modifier::CROSSED_OUT, "9"),
                    ] {
                        if cell.modifier.contains(m) {
                            codes.push(c.to_string());
                        }
                    }
                    line.push_str(&format!("\x1b[{}m", codes.join(";")));
                    last = Some(st);
                }
            }
            line.push_str(if sym.is_empty() { " " } else { sym });
        }
        if ansi {
            line.push_str("\x1b[0m");
        } else {
            line.truncate(line.trim_end().len());
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let k = parse_keys("j<enter><c-d>/x<lt>");
        assert_eq!(k.len(), 6);
        assert_eq!(k[1].code, KeyCode::Enter);
        assert_eq!(k[2].modifiers, KeyModifiers::CONTROL);
        assert_eq!(k[5].code, KeyCode::Char('<'));
    }
}

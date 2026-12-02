//! One palette for every viewer. Named ANSI colors so the user's terminal theme applies.

use ratatui::style::{Color, Modifier, Style};

pub const ACCENT: Color = Color::Magenta;
pub const ACCENT2: Color = Color::Cyan;
pub const MUTED: Color = Color::DarkGray;
pub const GOOD: Color = Color::Green;
pub const WARN: Color = Color::Yellow;
pub const BAD: Color = Color::Red;
pub const INFO: Color = Color::Blue;

pub fn accent() -> Style {
    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
}
pub fn muted() -> Style {
    Style::new().fg(MUTED)
}
pub fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}
pub fn header() -> Style {
    Style::new().fg(ACCENT2).add_modifier(Modifier::BOLD)
}
pub fn selected() -> Style {
    Style::new().add_modifier(Modifier::REVERSED)
}
pub fn border() -> Style {
    Style::new().fg(MUTED)
}
pub fn badge() -> Style {
    Style::new()
        .fg(Color::Black)
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}
pub fn key() -> Style {
    Style::new().fg(ACCENT2).add_modifier(Modifier::BOLD)
}
pub fn matched() -> Style {
    Style::new().fg(Color::Black).bg(Color::Yellow)
}

// JSON-ish value colors
pub fn json_key() -> Style {
    Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD)
}
pub fn json_string() -> Style {
    Style::new().fg(Color::Green)
}
pub fn json_number() -> Style {
    Style::new().fg(Color::Yellow)
}
pub fn json_bool() -> Style {
    Style::new().fg(Color::Magenta)
}
pub fn json_null() -> Style {
    Style::new().fg(MUTED).add_modifier(Modifier::ITALIC)
}

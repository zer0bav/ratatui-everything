//! Figure out what something is: magic bytes first, then extension, then content sniffing.

use std::path::Path;

use serde::Serialize;

/// Every kind of thing rte knows how to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Dir,
    Json,
    Jsonl,
    Yaml,
    Toml,
    Csv,
    Tsv,
    Markdown,
    Image,
    Elf,
    Pe,
    Macho,
    Code,
    Text,
    Log,
    Hex,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Dir => "dir",
            Kind::Json => "json",
            Kind::Jsonl => "jsonl",
            Kind::Yaml => "yaml",
            Kind::Toml => "toml",
            Kind::Csv => "csv",
            Kind::Tsv => "tsv",
            Kind::Markdown => "markdown",
            Kind::Image => "image",
            Kind::Elf => "elf",
            Kind::Pe => "pe",
            Kind::Macho => "macho",
            Kind::Code => "code",
            Kind::Text => "text",
            Kind::Log => "log",
            Kind::Hex => "hex",
        }
    }

    /// Short human label for UI badges.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Dir => "DIR",
            Kind::Json => "JSON",
            Kind::Jsonl => "JSONL",
            Kind::Yaml => "YAML",
            Kind::Toml => "TOML",
            Kind::Csv => "CSV",
            Kind::Tsv => "TSV",
            Kind::Markdown => "MD",
            Kind::Image => "IMG",
            Kind::Elf => "ELF",
            Kind::Pe => "PE",
            Kind::Macho => "MACH-O",
            Kind::Code => "CODE",
            Kind::Text => "TEXT",
            Kind::Log => "LOG",
            Kind::Hex => "BIN",
        }
    }
}

pub fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Detect the kind of a blob. `name` is the file name (used for the extension), if any.
pub fn detect(name: Option<&str>, bytes: &[u8]) -> Kind {
    let head = &bytes[..bytes.len().min(8192)];
    if let Some(k) = detect_magic(head) {
        return k;
    }
    let ext = name.map(extension).unwrap_or_default();
    match ext.as_str() {
        "json" | "geojson" | "har" | "ipynb" | "webmanifest" | "jsonc" => return Kind::Json,
        "jsonl" | "ndjson" => return Kind::Jsonl,
        "yaml" | "yml" => return Kind::Yaml,
        "toml" => return Kind::Toml,
        "csv" => return Kind::Csv,
        "tsv" | "tab" => return Kind::Tsv,
        "md" | "markdown" | "mdx" | "mkd" => return Kind::Markdown,
        "log" | "out" | "err" => return Kind::Log,
        _ => {}
    }
    if name.is_some_and(|n| n.ends_with(".lock") || n == "Pipfile") && looks_like_toml(head) {
        return Kind::Toml;
    }
    if is_binary(head) {
        return Kind::Hex;
    }
    sniff_text(name, &ext, bytes, head)
}

fn detect_magic(head: &[u8]) -> Option<Kind> {
    if head.starts_with(b"\x7fELF") {
        return Some(Kind::Elf);
    }
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let lfanew = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
        if head.get(lfanew..lfanew + 4) == Some(b"PE\0\0") {
            return Some(Kind::Pe);
        }
        return Some(Kind::Hex);
    }
    if head.len() >= 8 {
        let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        match be {
            0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe => return Some(Kind::Macho),
            0xcafebabe => {
                // Fat Mach-O and Java class files share this magic. Fat headers
                // hold a small arch count where Java has its (large) class version.
                let n = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                return Some(if n > 0 && n < 30 {
                    Kind::Macho
                } else {
                    Kind::Hex
                });
            }
            _ => {}
        }
    }
    if let Some(t) = infer::get(head)
        && t.matcher_type() == infer::MatcherType::Image
        && image::ImageFormat::from_mime_type(t.mime_type()).is_some_and(|f| f.reading_enabled())
    {
        return Some(Kind::Image);
    }
    None
}

/// Heuristic: NUL bytes or many bytes that are neither text nor valid UTF-8.
pub fn is_binary(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    if head.contains(&0) {
        // UTF-16 text with a BOM is still text, but we show it as hex anyway.
        return true;
    }
    let text = match std::str::from_utf8(head) {
        Ok(s) => s,
        // A multibyte char may be cut at the 8 KiB boundary.
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or("")
        }
        Err(_) => {
            // Not UTF-8: could be Latin-1 text or binary data.
            let ctrl = head
                .iter()
                .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f)
                .count();
            let high = head.iter().filter(|&&b| b >= 0x80).count();
            return ctrl * 100 > head.len() || high * 3 > head.len();
        }
    };
    let ctrl = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\x0c' | '\x1b'))
        .count();
    ctrl * 20 > text.chars().count().max(1)
}

fn looks_like_toml(head: &[u8]) -> bool {
    let s = String::from_utf8_lossy(head);
    s.lines().any(|l| l.trim_start().starts_with('[')) && s.contains(" = ")
}

fn sniff_text(name: Option<&str>, ext: &str, bytes: &[u8], head: &[u8]) -> Kind {
    let text = String::from_utf8_lossy(head);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if bytes.len() < 256 << 20 && serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
        {
            return Kind::Json;
        }
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(20)
            .collect();
        if lines.len() >= 2
            && lines.iter().take(lines.len() - 1).all(|l| {
                let t = l.trim();
                t.starts_with('{') && t.ends_with('}')
            })
        {
            return Kind::Jsonl;
        }
    }
    if ext.is_empty() && looks_like_log(&text) {
        return Kind::Log;
    }
    if ext.is_empty() && (trimmed.starts_with("%YAML") || trimmed.starts_with("---\n")) {
        return Kind::Yaml;
    }
    let file_name = name.map(|n| {
        Path::new(n)
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or(n)
    });
    if crate::viewer::code::find_syntax(file_name, ext, &text).is_some() {
        return Kind::Code;
    }
    if ext.is_empty() && looks_like_csv(&text) {
        return Kind::Csv;
    }
    Kind::Text
}

const LEVELS: [&str; 9] = [
    "ERROR", "WARN", "INFO", "DEBUG", "TRACE", "FATAL", "CRITICAL", "NOTICE", "PANIC",
];

/// Most non-empty lines start with a timestamp or carry a log level.
pub fn looks_like_log(text: &str) -> bool {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(30)
        .collect();
    if lines.len() < 3 {
        return false;
    }
    let hits = lines
        .iter()
        .filter(|l| starts_with_timestamp(l) || LEVELS.iter().any(|lv| l.contains(lv)))
        .count();
    hits * 10 >= lines.len() * 6
}

pub fn starts_with_timestamp(line: &str) -> bool {
    let b = line.trim_start_matches(['[', '<']).as_bytes();
    let d = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_digit());
    // 2024-01-31 / 2024/01/31
    let iso = (0..4).all(d) && matches!(b.get(4), Some(b'-' | b'/')) && d(5) && d(6);
    // 12:34:56
    let clock = d(0) && d(1) && b.get(2) == Some(&b':') && d(3) && d(4);
    // Jan 31 12:34:56 (syslog)
    let syslog = b.len() > 15
        && [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .any(|m| line.starts_with(m))
        && b.get(9) == Some(&b':');
    iso || clock || syslog
}

fn looks_like_csv(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).take(10).collect();
    if lines.len() < 2 {
        return false;
    }
    [',', '\t', ';', '|'].iter().any(|&sep| {
        let n = lines[0].matches(sep).count();
        n >= 1 && lines.iter().all(|l| l.matches(sep).count() == n)
    })
}

/// Pick the most plausible CSV delimiter from the first line.
pub fn sniff_delimiter(text: &str) -> u8 {
    let first = text.lines().next().unwrap_or("");
    b",\t;|"
        .iter()
        .copied()
        .max_by_key(|&c| first.bytes().filter(|&b| b == c).count())
        .unwrap_or(b',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic() {
        assert_eq!(detect(None, b"\x7fELF\x02\x01\x01"), Kind::Elf);
        assert_eq!(
            detect(Some("x.png"), b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            Kind::Image
        );
    }

    #[test]
    fn text_kinds() {
        assert_eq!(detect(Some("a.json"), b"{}"), Kind::Json);
        assert_eq!(detect(None, b"{\"a\": [1, 2]}"), Kind::Json);
        assert_eq!(
            detect(None, b"{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n"),
            Kind::Jsonl
        );
        assert_eq!(detect(Some("x.csv"), b"a,b\n1,2"), Kind::Csv);
        assert_eq!(detect(Some("main.rs"), b"fn main() {}\n"), Kind::Code);
        assert_eq!(detect(Some("README.md"), b"# hi"), Kind::Markdown);
        assert_eq!(detect(None, b"\x00\x01\x02\x03binary"), Kind::Hex);
        let log = "2024-01-01 10:00:00 INFO start\n2024-01-01 10:00:01 WARN slow\n2024-01-01 10:00:02 ERROR boom\n";
        assert_eq!(detect(None, log.as_bytes()), Kind::Log);
        assert_eq!(detect(None, b"name,age\nbob,3\nann,4\n"), Kind::Csv);
    }
}

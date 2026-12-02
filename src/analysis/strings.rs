//! `strings`-style extraction (ASCII + UTF-16LE) with simple IOC tagging.

#[derive(Clone, Debug)]
pub struct FoundString {
    pub offset: usize,
    pub text: String,
    pub wide: bool,
    pub tag: &'static str,
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// Extract ASCII and UTF-16LE strings of at least `min` characters.
pub fn extract(data: &[u8], min: usize, limit: usize) -> Vec<FoundString> {
    let min = min.max(2);
    let mut out = Vec::new();
    // ASCII
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if printable(b) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= min
        {
            push(&mut out, s, &data[s..i], false);
            if out.len() >= limit {
                break;
            }
        }
    }
    if let Some(s) = start
        && data.len() - s >= min
        && out.len() < limit
    {
        push(&mut out, s, &data[s..], false);
    }
    // UTF-16LE: printable byte followed by NUL, repeated.
    let mut i = 0;
    let wide_limit = limit.saturating_sub(out.len()).max(limit / 4);
    let mut wide = Vec::new();
    while i + 1 < data.len() && wide.len() < wide_limit {
        if printable(data[i]) && data[i + 1] == 0 {
            let s = i;
            let mut chars = Vec::new();
            while i + 1 < data.len() && printable(data[i]) && data[i + 1] == 0 {
                chars.push(data[i]);
                i += 2;
            }
            if chars.len() >= min {
                push(&mut wide, s, &chars, true);
            }
        } else {
            i += 1;
        }
    }
    out.extend(wide);
    out.sort_by_key(|s| s.offset);
    out.truncate(limit);
    out
}

fn push(out: &mut Vec<FoundString>, offset: usize, bytes: &[u8], wide: bool) {
    let text = String::from_utf8_lossy(bytes).into_owned();
    let tag = classify(&text);
    out.push(FoundString {
        offset,
        text,
        wide,
        tag,
    });
}

/// Tag interesting strings: URLs, IPs, paths, registry keys, emails, secrets.
pub fn classify(s: &str) -> &'static str {
    let l = s.to_ascii_lowercase();
    if l.contains("http://")
        || l.contains("https://")
        || l.contains("ftp://")
        || l.contains("ws://")
        || l.contains("wss://")
    {
        return "url";
    }
    if l.starts_with("hkey_")
        || l.contains("\\currentversion\\")
        || l.starts_with("software\\")
        || l.starts_with("system\\currentcontrolset")
    {
        return "registry";
    }
    if l.contains("-----begin")
        || l.contains("api_key")
        || l.contains("apikey")
        || l.contains("secret")
        || l.contains("password")
        || l.contains("token")
    {
        return "secret?";
    }
    if s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(is_ipv4)
    {
        return "ip";
    }
    if is_email(s) {
        return "email";
    }
    if (s.starts_with('/') && s.len() > 3 && s[1..].contains('/'))
        || (s.len() > 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'\\')
        || l.contains("\\windows\\")
    {
        return "path";
    }
    if l.ends_with(".dll")
        || l.ends_with(".exe")
        || l.ends_with(".so")
        || l.contains(".so.")
        || l.ends_with(".sys")
    {
        return "module";
    }
    if s.contains("%s") || s.contains("%d") || s.contains("{}") {
        return "format";
    }
    ""
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.trim().split_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
    let tld = domain.rsplit('.').next().unwrap_or("");
    let domain_ok = domain.contains('.')
        && domain
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic());
    local_ok && domain_ok
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().is_ok_and(|v| v <= 255))
        && s != "0.0.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_both() {
        let mut d = b"\x00\x01hello world\x00\x02".to_vec();
        d.extend_from_slice(&[b'w', 0, b'i', 0, b'd', 0, b'e', 0, b'!', 0, 0, 0]);
        let s = extract(&d, 4, 100);
        assert!(s.iter().any(|x| x.text == "hello world" && !x.wide));
        assert!(s.iter().any(|x| x.text == "wide!" && x.wide));
    }

    #[test]
    fn tags() {
        assert_eq!(classify("https://evil.example/x"), "url");
        assert_eq!(classify("connect 10.0.0.1"), "ip");
        assert_eq!(classify("C:\\Windows\\System32\\cmd.exe"), "path");
        assert_eq!(classify("HKEY_LOCAL_MACHINE\\Software"), "registry");
        assert_eq!(classify("kernel32.dll"), "module");
        assert_eq!(classify("@.pdata"), "");
        assert_eq!(classify("ada@example.com"), "email");
    }
}

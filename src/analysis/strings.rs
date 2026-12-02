//! `strings`-style extraction (ASCII + UTF-16LE) with simple IOC tagging.

#[derive(Clone, Debug)]
pub struct FoundString {
    pub offset: usize,
    pub text: String,
    pub wide: bool,
    pub tag: &'static str,
}

/// Byte classes accepted inside a string: printable ASCII and tab.
static PRINTABLE: [bool; 256] = {
    let mut t = [false; 256];
    let mut b = 0x20;
    while b < 0x7f {
        t[b] = true;
        b += 1;
    }
    t[b'\t' as usize] = true;
    t
};

#[inline]
fn printable(b: u8) -> bool {
    PRINTABLE[b as usize]
}

const LO: u64 = 0x0101_0101_0101_0101;
const HI: u64 = 0x8080_8080_8080_8080;

/// SWAR: the high bit of each byte lane is set where that byte is `printable`.
/// No lane can carry into the next one, so the result is exact.
#[inline]
fn printable_mask(w: u64) -> u64 {
    let lo7 = w & !HI;
    let ge_20 = lo7.wrapping_add(0x60 * LO); // lane >= 0x80 iff lo7 >= 0x20
    let is_7f = lo7.wrapping_add(LO); // lane >= 0x80 iff lo7 == 0x7f
    let visible = ge_20 & !is_7f & !w & HI; // and the byte itself is < 0x80
    let t = w ^ (b'\t' as u64 * LO);
    let nonzero = ((t & !HI).wrapping_add(!HI) | t) & HI;
    visible | (!nonzero & HI)
}

/// Bit `k` set iff `chunk[k]` is printable (`chunk` is at most 64 bytes).
#[inline]
fn printable_bits(chunk: &[u8]) -> u64 {
    if let Ok(block) = <&[u8; 64]>::try_from(chunk) {
        let mut bits = 0u64;
        for (k, w) in block.as_chunks::<8>().0.iter().enumerate() {
            let m = printable_mask(u64::from_le_bytes(*w));
            // Gather the eight lane flags (bits 7, 15, ..) into one byte, in order.
            bits |= ((m >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56) << (8 * k);
        }
        bits
    } else {
        chunk
            .iter()
            .enumerate()
            .fold(0, |acc, (k, &b)| acc | (printable(b) as u64) << k)
    }
}

/// Extract ASCII and UTF-16LE strings of at least `min` characters.
///
/// ASCII strings are maximal runs of printable bytes; UTF-16LE strings are runs of
/// (printable byte, NUL) pairs. ASCII strings are collected first (up to `limit`), then wide
/// ones (up to `max(limit - ascii, limit / 4)`), and the result is ordered by offset.
pub fn extract(data: &[u8], min: usize, limit: usize) -> Vec<FoundString> {
    let min = min.max(2);
    let n = data.len();
    let mut out = Vec::new();
    // ASCII: classify 64 bytes at a time into a bitmask; runs start where a printable byte
    // follows a non-printable one and end at the reverse edge. Starts and ends alternate, so
    // the k-th start of a block pairs with the k-th end (after closing a carried-over run).
    let mut run_start = 0;
    let mut carry = 0u64; // 1 if the previous block ended inside a run
    'scan: for (ci, chunk) in data.chunks(64).enumerate() {
        let base = ci * 64;
        let bits = printable_bits(chunk);
        let shifted = (bits << 1) | carry;
        let mut starts = bits & !shifted;
        let mut ends = !bits & shifted;
        if chunk.len() < 64 {
            ends &= (1u64 << chunk.len()) - 1;
        }
        carry = bits >> 63;
        if shifted & 1 != 0 {
            if ends == 0 {
                continue;
            }
            let e = base + ends.trailing_zeros() as usize;
            ends &= ends - 1;
            if e - run_start >= min {
                push(
                    &mut out,
                    run_start,
                    ascii_string(&data[run_start..e]),
                    false,
                );
                if out.len() >= limit {
                    break 'scan;
                }
            }
        }
        while starts != 0 {
            let s = base + starts.trailing_zeros() as usize;
            starts &= starts - 1;
            if ends == 0 {
                run_start = s; // still open at the end of the block
                break;
            }
            let e = base + ends.trailing_zeros() as usize;
            ends &= ends - 1;
            if e - s >= min {
                push(&mut out, s, ascii_string(&data[s..e]), false);
                if out.len() >= limit {
                    break 'scan;
                }
            }
        }
    }
    // A run reaching the end of the data (`out` is only full here after an early break).
    if data.last().is_some_and(|&b| printable(b)) && n - run_start >= min && out.len() < limit {
        push(&mut out, run_start, ascii_string(&data[run_start..]), false);
    }
    // UTF-16LE: printable byte followed by NUL, repeated. A run can only start right before
    // a NUL, so skip to the next NUL with memchr when the next byte is not one.
    let wide_limit = limit.saturating_sub(out.len()).max(limit / 4);
    let mut wide = Vec::new();
    let mut i = 0;
    while i + 1 < n && wide.len() < wide_limit {
        if data[i + 1] != 0 {
            match memchr::memchr(0, &data[i + 2..]) {
                Some(z) => i += 1 + z,
                None => break,
            }
        }
        if !printable(data[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i + 1 < n && printable(data[i]) && data[i + 1] == 0 {
            i += 2;
        }
        if (i - s) / 2 >= min {
            let text: String = data[s..i].iter().step_by(2).map(|&b| b as char).collect();
            push(&mut wide, s, text, true);
        }
    }
    // Both lists are sorted by offset and never share one (an ASCII string's second byte is
    // printable, a wide string's is NUL), so a merge gives the same order as a stable sort.
    let total = (out.len() + wide.len()).min(limit);
    let mut merged = Vec::with_capacity(total);
    let mut a = out.into_iter().peekable();
    let mut w = wide.into_iter().peekable();
    while merged.len() < total {
        let take_a = match (a.peek(), w.peek()) {
            (Some(x), Some(y)) => x.offset <= y.offset,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        merged.extend(if take_a { a.next() } else { w.next() });
    }
    merged
}

/// Printable runs are pure ASCII, hence valid UTF-8.
fn ascii_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn push(out: &mut Vec<FoundString>, offset: usize, text: String, wide: bool) {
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
    // Lowercase into a stack buffer when it fits (ASCII lowercasing keeps UTF-8 valid).
    let mut buf = [0u8; 256];
    let owned;
    let l: &str = if s.len() <= buf.len() {
        let b = &mut buf[..s.len()];
        b.copy_from_slice(s.as_bytes());
        b.make_ascii_lowercase();
        std::str::from_utf8(b).expect("ASCII lowercasing keeps UTF-8 valid")
    } else {
        owned = s.to_ascii_lowercase();
        &owned
    };
    let lb = l.as_bytes();
    let has = |b: u8| memchr::memchr(b, lb).is_some();
    // Each group is only searched when a byte every pattern in it contains is present.
    if l.contains("://")
        && (l.contains("http://")
            || l.contains("https://")
            || l.contains("ftp://")
            || l.contains("ws://")
            || l.contains("wss://"))
    {
        return "url";
    }
    let backslash = has(b'\\');
    if l.starts_with("hkey_")
        || (backslash
            && (l.contains("\\currentversion\\")
                || l.starts_with("software\\")
                || l.starts_with("system\\currentcontrolset")))
    {
        return "registry";
    }
    if (has(b'-') && l.contains("-----begin"))
        || (has(b'k') && (l.contains("api_key") || l.contains("apikey") || l.contains("token")))
        || (has(b's') && (l.contains("secret") || l.contains("password")))
    {
        return "secret?";
    }
    if s.contains('.')
        && s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .any(is_ipv4)
    {
        return "ip";
    }
    if is_email(s) {
        return "email";
    }
    if (s.starts_with('/') && s.len() > 3 && s[1..].contains('/'))
        || (s.len() > 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'\\')
        || (backslash && l.contains("\\windows\\"))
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
    if memchr::memchr2(b'%', b'{', s.as_bytes()).is_some()
        && (s.contains("%s") || s.contains("%d") || s.contains("{}"))
    {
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
    if !(7..=15).contains(&s.len()) || s == "0.0.0.0" {
        return false;
    }
    let mut parts = 0;
    for p in s.split('.') {
        parts += 1;
        if parts > 4 || p.is_empty() || p.len() > 3 || !p.parse::<u16>().is_ok_and(|v| v <= 255) {
            return false;
        }
    }
    parts == 4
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

    /// The original byte-at-a-time implementation, kept as the reference for `extract`.
    fn extract_reference(data: &[u8], min: usize, limit: usize) -> Vec<(usize, String, bool)> {
        let min = min.max(2);
        let mut out = Vec::new();
        let mut start = None;
        for (i, &b) in data.iter().enumerate() {
            if printable(b) {
                start.get_or_insert(i);
            } else if let Some(s) = start.take()
                && i - s >= min
            {
                out.push((s, String::from_utf8_lossy(&data[s..i]).into_owned(), false));
                if out.len() >= limit {
                    break;
                }
            }
        }
        if let Some(s) = start
            && data.len() - s >= min
            && out.len() < limit
        {
            out.push((s, String::from_utf8_lossy(&data[s..]).into_owned(), false));
        }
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
                    wide.push((s, String::from_utf8_lossy(&chars).into_owned(), true));
                }
            } else {
                i += 1;
            }
        }
        out.extend(wide);
        out.sort_by_key(|s| s.0);
        out.truncate(limit);
        out
    }

    fn xorshift(seed: u64, len: usize, alphabet: &[u8]) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if alphabet.is_empty() {
                    x as u8
                } else {
                    alphabet[(x >> 32) as usize % alphabet.len()]
                }
            })
            .collect()
    }

    #[test]
    fn printable_mask_matches_table() {
        for b in 0..=255u8 {
            for lane in 0..8 {
                let mut bytes = [b'\x01'; 8];
                bytes[lane] = b;
                let m = printable_mask(u64::from_le_bytes(bytes));
                let want = if printable(b) {
                    0x80u64 << (lane * 8)
                } else {
                    0
                };
                assert_eq!(m, want, "byte {b:#x} lane {lane}");
            }
        }
    }

    #[test]
    fn matches_reference() {
        // Alphabets biased towards boundaries: NUL, tab, 0x1f/0x20, 0x7e/0x7f, high bytes.
        let edgy: &[u8] = b"\x00\x00\x00\x09\x1f\x20\x7e\x7f\x80\xffaZ.1:/@%";
        let wideish: &[u8] = b"\x00\x00\x00\x00ab\x01.";
        for seed in 1..40u64 {
            for (len, alpha) in [
                (0usize, &[][..]),
                (1, edgy),
                (7, edgy),
                (9, wideish),
                (300, edgy),
                (1000, wideish),
                (4096, &[][..]),
                (5000, edgy),
                (5000, b"abcdefghijklmnopqrstuvwxyz0123456789\x00"),
                (3000, b"ab\t"),
            ] {
                let d = xorshift(seed, len, alpha);
                for (min, limit) in [(2, 1000), (4, 1000), (5, 7), (4, 3), (3, 0), (8, 2)] {
                    let got: Vec<_> = extract(&d, min, limit)
                        .into_iter()
                        .map(|s| (s.offset, s.text, s.wide))
                        .collect();
                    assert_eq!(
                        got,
                        extract_reference(&d, min, limit),
                        "seed {seed} len {len} min {min} limit {limit}"
                    );
                }
            }
        }
    }

    /// The original `classify`, kept as the reference.
    fn classify_reference(s: &str) -> &'static str {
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
        if s.contains('.')
            && s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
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

    #[test]
    fn classify_matches_reference() {
        let mut samples: Vec<String> = [
            "https://evil.example/x",
            "HTTP://X",
            "wss://a",
            "a://b",
            "HKEY_CURRENT_USER",
            "Software\\Microsoft",
            "SYSTEM\\CurrentControlSet\\x",
            "x\\CurrentVersion\\Run",
            "-----BEGIN RSA PRIVATE KEY-----",
            "my_API_KEY=1",
            "apikey",
            "Token",
            "SeCrEt",
            "password:",
            "connect 10.0.0.1",
            "0.0.0.0",
            "ada@example.com",
            "/usr/lib/x",
            "C:\\Windows\\x",
            "c:/x",
            "x\\WINDOWS\\y",
            "libc.so.6",
            "a.DLL",
            "%s %d",
            "{}",
            "{x}",
            "plain words",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        samples.push("K".repeat(300) + "token");
        samples.push("http://".to_string() + &"a".repeat(300));
        // Plus everything extracted from noisy data over a small, pattern-heavy alphabet.
        let d = xorshift(9, 200_000, b"htps:/wkeyaiocrdn.%{}\\-_1029 \x00");
        samples.extend(extract(&d, 3, 1_000_000).into_iter().map(|f| f.text));
        assert!(samples.len() > 1000);
        for s in &samples {
            assert_eq!(classify(s), classify_reference(s), "{s:?}");
        }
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
        assert_eq!(classify("v1.2.3.4"), "ip");
        assert_eq!(classify("1.2.3.4.5"), "");
        assert_eq!(classify("0.0.0.0"), "");
        assert_eq!(classify("256.1.1.1"), "");
        assert_eq!(classify("a 255.255.255.255 b"), "ip");
        assert_eq!(classify("1234.1.1.1"), "");
    }
}

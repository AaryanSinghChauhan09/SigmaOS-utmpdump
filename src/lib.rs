//! SigmaOS-utmpdump — utmp(5) binary dump tool (util-linux utmpdump).
//!
//! Reads utmp-format records (384 bytes each on LP64) and prints them in
//! the bracketed column format used by utmpdump: type, pid, id, user,
//! line, host, address, timestamp. `-r` mode parses that text format
//! back into binary records with the same semantics as the reference.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// Malformed input.
    #[error("{0}")]
    Parse(String),
}

/// Result alias.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// utmp record size on Linux LP64/ILP32 (glibc `struct utmp`).
pub const UTMP_RECORD_SIZE: usize = 384;

/// One parsed utmp record.
#[derive(Debug, Clone)]
pub struct UtmpRecord {
    /// `ut_type` numeric value.
    pub ut_type: i16,
    /// Process id.
    pub pid: i32,
    /// Terminal line (e.g. `tty1`, `pts/0`).
    pub line: String,
    /// Inittab/short id (4 chars).
    pub id: String,
    /// Login name.
    pub user: String,
    /// Host or kernel version depending on record type.
    pub host: String,
    /// Session id.
    pub session: i32,
    /// Exit status fields.
    pub e_termination: i16,
    /// Exit status field.
    pub e_exit: i16,
    /// Seconds since epoch.
    pub tv_sec: i32,
    /// Microseconds.
    pub tv_usec: i32,
    /// IPv6/IPv4 address words (network order).
    pub addr_v6: [i32; 4],
    /// Original 384-byte record, kept for byte-faithful rendering.
    raw: Vec<u8>,
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// `xcleanse`: replace non-printable bytes, `[` and `]` with `?`.
fn cleanse(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| {
            if !(0x20..=0x7e).contains(&b) || b == b'[' || b == b']' {
                b'?'
            } else {
                b
            }
        })
        .collect()
}

fn pad4(id: &str) -> String {
    let mut s = id.chars().take(4).collect::<String>();
    while s.len() < 4 {
        s.push(' ');
    }
    s
}

impl UtmpRecord {
    /// Parse one 384-byte record.
    pub fn parse(buf: &[u8]) -> ComponentResult<Self> {
        if buf.len() < UTMP_RECORD_SIZE {
            return Err(ComponentError::Parse("short utmp record".into()));
        }
        let r = |off: usize| i16::from_le_bytes([buf[off], buf[off + 1]]);
        let i32at =
            |off: usize| i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        Ok(Self {
            ut_type: r(0),
            pid: i32at(4),
            line: cstr(&buf[8..40]),
            id: cstr(&buf[40..44]),
            user: cstr(&buf[44..76]),
            host: cstr(&buf[76..332]),
            e_termination: r(332),
            e_exit: r(334),
            session: i32at(336),
            tv_sec: i32at(340),
            tv_usec: i32at(344),
            addr_v6: [i32at(348), i32at(352), i32at(356), i32at(360)],
            raw: buf[..UTMP_RECORD_SIZE].to_vec(),
        })
    }

    /// inet_ntop(AF_INET6)-style rendering of `ut_addr_v6`.
    ///
    /// When only the first address word is nonzero the reference prints a
    /// dotted-quad of that word's little-endian bytes (the common IPv4
    /// utmp case); otherwise the full 16 bytes are formatted as IPv6 with
    /// RFC 5952 zero compression and the usual `::ffff:`/`::` IPv4 tails.
    pub fn addr_display(&self) -> String {
        if self.addr_v6[1] == 0 && self.addr_v6[2] == 0 && self.addr_v6[3] == 0 {
            let b = self.addr_v6[0].to_le_bytes();
            return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
        }
        in6_ntop(&self.addr_v6)
    }

    /// RFC-3339-ish timestamp `YYYY-MM-DDTHH:MM:SS,ffffff+00:00`.
    pub fn timestamp(&self) -> String {
        let (y, mo, d, h, mi, s) = civil_from_unix(self.tv_sec as i64);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02},{:06}+00:00",
            y, mo, d, h, mi, s, self.tv_usec
        )
    }

    /// One-line utmpdump record format.
    pub fn dump_line(&self) -> String {
        let raw = &self.raw;
        let field = |off: usize, len: usize| -> Vec<u8> {
            let end = raw[off..off + len]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(len);
            cleanse(&raw[off..off + end])
        };
        let id = field(40, 4);
        let user = field(44, 32);
        let line = field(8, 32);
        let host = field(76, 256);
        let trunc = |v: &[u8], n: usize| -> String {
            String::from_utf8_lossy(&v[..v.len().min(n)]).into_owned()
        };
        format!(
            "[{}] [{:05}] [{:<4}] [{:<8}] [{:<12}] [{:<20}] [{:<15}] [{}]",
            self.ut_type,
            self.pid,
            pad4(&trunc(&id, 4)),
            trunc(&user, 32),
            trunc(&line, 32),
            trunc(&host, 256),
            self.addr_display(),
            self.timestamp()
        )
    }
}

/// Days-from-civil algorithm (Howard Hinnant) → (y, m, d, hh, mm, ss).
fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// Format four host-order i32 words (16 memory bytes) like
/// `inet_ntop(AF_INET6, ...)`.
fn in6_ntop(w: &[i32; 4]) -> String {
    let mut b = [0u8; 16];
    for (i, word) in w.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    let dotted = |i: usize| format!("{}.{}.{}.{}", b[i], b[i + 1], b[i + 2], b[i + 3]);
    if b[..10].iter().all(|&x| x == 0) && b[10] == 0xff && b[11] == 0xff {
        return format!("::ffff:{}", dotted(12));
    }
    if b[..12].iter().all(|&x| x == 0) {
        return format!("::{}", dotted(12));
    }
    let g: Vec<u16> = (0..8)
        .map(|i| u16::from_be_bytes([b[2 * i], b[2 * i + 1]]))
        .collect();
    // Longest run of zero groups (>= 2), first one wins on ties.
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < 8 {
        if g[i] == 0 {
            let mut j = i;
            while j < 8 && g[j] == 0 {
                j += 1;
            }
            if j - i >= 2 && best.map_or(true, |(_, l)| j - i > l) {
                best = Some((i, j - i));
            }
            i = j;
        } else {
            i += 1;
        }
    }
    // Emit groups; the compressed run becomes an empty element so the
    // ":" join produces "::". Edge runs need an extra empty element.
    let mut parts: Vec<String> = Vec::new();
    let mut k = 0;
    while k < 8 {
        if let Some((start, len)) = best {
            if k == start {
                parts.push(String::new());
                if start == 0 {
                    parts.push(String::new());
                }
                if start + len == 8 {
                    parts.push(String::new());
                }
                k += len;
                continue;
            }
        }
        parts.push(format!("{:x}", g[k]));
        k += 1;
    }
    if parts.len() == 1 && parts[0].is_empty() {
        return "::".to_string();
    }
    parts.join(":")
}

/// Days-from-civil (Howard Hinnant) → unix day number for `y-m-d`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Result of parsing one `-r` input line, mirroring the reference
/// `undump()` loop: a record, a per-line parse error, or the fatal
/// "extraneous newline" condition.
#[derive(Debug)]
pub enum UndumpLine {
    /// A complete 384-byte utmp record.
    Record(Vec<u8>),
    /// `utmpdump: parse error: <line>` — reported, processing continues.
    ParseError,
    /// `utmpdump: Extraneous newline in file. Exiting.` — fatal.
    Fatal,
}

/// C-locale `isspace`.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `get_number(from, to, n)` from the C library `strptime`: skip leading
/// whitespace, require a digit, then consume up to `n` digits but stop
/// before a digit that could push `val * 10` past `to`. Returns `None`
/// when the value ends up outside `[from, to]` or no digit is present.
/// `pos` is advanced past the consumed digits on success.
fn strp_number(s: &[u8], pos: &mut usize, from: i64, to: i64, n: usize) -> Option<i64> {
    while *pos < s.len() && is_space(s[*pos]) {
        *pos += 1;
    }
    if *pos >= s.len() || !s[*pos].is_ascii_digit() {
        return None;
    }
    let mut val: i64 = 0;
    let mut left = n;
    loop {
        val = val * 10 + (s[*pos] - b'0') as i64;
        *pos += 1;
        left -= 1;
        if !(left > 0 && val * 10 <= to && *pos < s.len() && s[*pos].is_ascii_digit()) {
            break;
        }
    }
    if val < from || val > to {
        return None;
    }
    Some(val)
}

/// `match_string`: case-insensitive prefix match of a full locale name.
/// Returns the position past the match on success.
fn match_name(s: &[u8], pos: usize, name: &[u8]) -> Option<usize> {
    let end = pos + name.len();
    if end > s.len() {
        return None;
    }
    let ok = s[pos..end]
        .iter()
        .zip(name.iter())
        .all(|(&a, &b)| a.eq_ignore_ascii_case(&b));
    ok.then_some(end)
}

const WEEKDAYS: [&[u8]; 7] = [
    b"Sunday",
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
];
const AB_WEEKDAYS: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8]; 12] = [
    b"January",
    b"February",
    b"March",
    b"April",
    b"May",
    b"June",
    b"July",
    b"August",
    b"September",
    b"October",
    b"November",
    b"December",
];
const AB_MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Longest-match weekday/month name lookup (`%a`/`%A`, `%b`/`%B`/`%h`).
fn match_day_or_month(
    s: &[u8],
    pos: usize,
    full: &[&[u8]],
    abbr: &[&[u8]],
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for (i, name) in full.iter().enumerate() {
        for cand in [*name, abbr[i]] {
            if let Some(end) = match_name(s, pos, cand) {
                if best.map_or(true, |(b, _)| end > b) {
                    best = Some((end, i));
                }
            }
        }
    }
    best
}

/// `struct tm` fields that `timegm` consumes (`tm_year` is years since
/// 1900, `tm_mon` is 0-based).
#[derive(Default)]
struct Tm {
    year: i64,
    mon: i64,
    mday: i64,
    hour: i64,
    min: i64,
    sec: i64,
}

/// One `%H:%M:%S` step shared by `%T` and the ISO format.
fn strp_hms(s: &[u8], pos: &mut usize, tm: &mut Tm) -> bool {
    let Some(h) = strp_number(s, pos, 0, 23, 2) else {
        return false;
    };
    tm.hour = h;
    if *pos >= s.len() || s[*pos] != b':' {
        return false;
    }
    *pos += 1;
    let Some(m) = strp_number(s, pos, 0, 59, 2) else {
        return false;
    };
    tm.min = m;
    if *pos >= s.len() || s[*pos] != b':' {
        return false;
    }
    *pos += 1;
    let Some(sec) = strp_number(s, pos, 0, 61, 2) else {
        return false;
    };
    tm.sec = sec;
    true
}

/// `strptime(s, "%Y-%m-%dT%H:%M:%S", &tm)` — assignments accumulate until
/// the first failure, exactly like the C original (return value ignored).
fn strp_iso(s: &[u8], tm: &mut Tm) {
    let mut pos = 0usize;
    macro_rules! conv {
        ($e:expr) => {
            match $e {
                Some(v) => v,
                None => return,
            }
        };
    }
    tm.year = conv!(strp_number(s, &mut pos, 0, 9999, 4)) - 1900;
    if pos >= s.len() || s[pos] != b'-' {
        return;
    }
    pos += 1;
    tm.mon = conv!(strp_number(s, &mut pos, 1, 12, 2)) - 1;
    if pos >= s.len() || s[pos] != b'-' {
        return;
    }
    pos += 1;
    tm.mday = conv!(strp_number(s, &mut pos, 1, 31, 2));
    if pos >= s.len() || s[pos] != b'T' {
        return;
    }
    pos += 1;
    strp_hms(s, &mut pos, tm);
}

/// `strptime(s, "%a %b %d %T %Y", &tm)` for legacy dump timestamps.
fn strp_legacy(s: &[u8], tm: &mut Tm) {
    let mut pos = 0usize;
    let skip_ws = |pos: &mut usize| {
        while *pos < s.len() && is_space(s[*pos]) {
            *pos += 1;
        }
    };
    macro_rules! conv {
        ($e:expr) => {
            match $e {
                Some(v) => v,
                None => return,
            }
        };
    }
    skip_ws(&mut pos);
    let Some((end, _)) = match_day_or_month(s, pos, &WEEKDAYS, &AB_WEEKDAYS) else {
        return;
    };
    pos = end;
    skip_ws(&mut pos);
    let Some((end, mon)) = match_day_or_month(s, pos, &MONTHS, &AB_MONTHS) else {
        return;
    };
    pos = end;
    tm.mon = mon as i64;
    skip_ws(&mut pos);
    tm.mday = conv!(strp_number(s, &mut pos, 1, 31, 2));
    skip_ws(&mut pos);
    if !strp_hms(s, &mut pos, tm) {
        return;
    }
    skip_ws(&mut pos);
    tm.year = conv!(strp_number(s, &mut pos, 0, 9999, 4)) - 1900;
}

/// `timegm(3)` on the parsed `struct tm`: proleptic-Gregorian epoch with
/// full normalization of out-of-range fields.
fn timegm_u(tm: &Tm) -> i64 {
    let y = tm.year + 1900;
    let mon = tm.mon + 1;
    let yy = y + (mon - 1).div_euclid(12);
    let mm = (mon - 1).rem_euclid(12) + 1;
    let days = days_from_civil(yy, mm as u32, 1) + (tm.mday - 1);
    days * 86400 + tm.hour * 3600 + tm.min * 60 + tm.sec
}

/// `strtotime()`: ISO or legacy `strptime` into a zeroed `struct tm`,
/// then `timegm`. The DST flag is irrelevant to `timegm`.
fn strtotime(s: &[u8]) -> i64 {
    if s.is_empty() || s[0] == b' ' {
        return 0;
    }
    let mut tm = Tm::default();
    if s[0].is_ascii_digit() {
        strp_iso(s, &mut tm);
    } else {
        strp_legacy(s, &mut tm);
    }
    timegm_u(&tm)
}

/// `strtousec()`: `strtol` on the digits after the first comma.
fn strtousec(s: &[u8]) -> i64 {
    let Some(comma) = s.iter().position(|&b| b == b',') else {
        return 0;
    };
    let mut pos = comma + 1;
    while pos < s.len() && is_space(s[pos]) {
        pos += 1;
    }
    let mut neg = false;
    if pos < s.len() && (s[pos] == b'+' || s[pos] == b'-') {
        neg = s[pos] == b'-';
        pos += 1;
    }
    let digit_start = pos;
    let mut val: i128 = 0;
    let mut overflow = false;
    while pos < s.len() && s[pos].is_ascii_digit() {
        val = val * 10 + (s[pos] - b'0') as i128;
        if val > i64::MAX as i128 + 1 {
            overflow = true;
        }
        pos += 1;
    }
    if overflow || pos == digit_start {
        return 0;
    }
    if neg {
        val = -val;
    }
    val as i64
}

/// `inet_pton(AF_INET)`: strict dotted-quad, four decimal octets.
fn inet_pton4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut pos = 0usize;
    for (part, octet) in out.iter_mut().enumerate() {
        let start = pos;
        let mut val: u32 = 0;
        while pos < s.len() && s[pos].is_ascii_digit() {
            val = val * 10 + (s[pos] - b'0') as u32;
            pos += 1;
        }
        // inet_pton rejects octets with leading zeros ("0" itself ok)
        // and anything wider than three digits.
        if pos == start || pos - start > 3 || val > 255 || (pos - start > 1 && s[start] == b'0') {
            return None;
        }
        *octet = val as u8;
        if part < 3 {
            if pos >= s.len() || s[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    (pos == s.len()).then_some(out)
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

/// Parse a `:`-separated group list (no `::` inside) into 16-bit words.
/// A trailing IPv4 dotted-quad counts as two words and must be last.
fn v6_groups(s: &[u8]) -> Option<Vec<u16>> {
    let mut words = Vec::new();
    if s.is_empty() {
        return Some(words);
    }
    let mut pos = 0usize;
    loop {
        // one group: 1-4 hex digits, possibly an IPv4 tail
        let gstart = pos;
        let mut val: u32 = 0;
        let mut nd = 0usize;
        while pos < s.len() && nd < 4 {
            match hex_val(s[pos]) {
                Some(d) => {
                    val = val * 16 + d;
                    pos += 1;
                    nd += 1;
                }
                None => break,
            }
        }
        if nd == 0 {
            return None;
        }
        if pos < s.len() && hex_val(s[pos]).is_some() {
            return None; // more than 4 hex digits
        }
        if pos < s.len() && s[pos] == b'.' {
            // IPv4 tail: reparse from group start to end of string
            let v4 = inet_pton4(&s[gstart..])?;
            words.push(u16::from_be_bytes([v4[0], v4[1]]));
            words.push(u16::from_be_bytes([v4[2], v4[3]]));
            return Some(words);
        }
        words.push(val as u16);
        if pos == s.len() {
            return Some(words);
        }
        if s[pos] != b':' {
            return None;
        }
        pos += 1;
        if pos == s.len() {
            return None; // trailing single ':'
        }
    }
}

/// `inet_pton(AF_INET6)`: full RFC 4291 parser with `::` compression.
fn inet_pton6(s: &[u8]) -> Option<[u8; 16]> {
    if s.is_empty() {
        return None;
    }
    // locate the single allowed "::"
    let mut dc: Option<usize> = None;
    let mut i = 0usize;
    while i + 1 < s.len() {
        if s[i] == b':' && s[i + 1] == b':' {
            if dc.is_some() {
                return None;
            }
            dc = Some(i);
            i += 2;
        } else {
            i += 1;
        }
    }
    let assemble = |words: &[u16]| {
        let mut out = [0u8; 16];
        for (k, w) in words.iter().enumerate() {
            out[2 * k..2 * k + 2].copy_from_slice(&w.to_be_bytes());
        }
        out
    };
    match dc {
        None => {
            let words = v6_groups(s)?;
            (words.len() == 8).then(|| assemble(&words))
        }
        Some(p) => {
            let head = v6_groups(&s[..p])?;
            let tail = v6_groups(&s[p + 2..])?;
            if head.len() + tail.len() > 8 {
                return None;
            }
            let zeros = 8 - head.len() - tail.len();
            let mut words = head;
            words.extend(std::iter::repeat(0u16).take(zeros));
            words.extend(tail);
            Some(assemble(&words))
        }
    }
}

/// `gettok()`: find `[...]` at or after `pos` in the persistent 1024-byte
/// line buffer (searching up to the next NUL), truncate the token at the
/// first space when `eatspace`, and return `(content_start, content_end,
/// next_pos)`. `None` is the fatal "extraneous newline" case.
fn gettok(buf: &[u8; 1024], pos: usize, eatspace: bool) -> Option<(usize, usize, usize)> {
    // strchr(buf + pos, '[')
    let mut i = pos;
    loop {
        if i >= buf.len() || buf[i] == 0 {
            return None;
        }
        if buf[i] == b'[' {
            break;
        }
        i += 1;
    }
    let content_start = i + 1;
    // strchr(content, ']')
    let mut j = content_start;
    loop {
        if j >= buf.len() || buf[j] == 0 {
            return None;
        }
        if buf[j] == b']' {
            break;
        }
        j += 1;
    }
    let mut cend = j;
    if eatspace {
        if let Some(k) = buf[content_start..j].iter().position(|&b| b == b' ') {
            cend = content_start + k;
        }
    }
    Some((content_start, cend, j + 1))
}

/// `sscanf(line, "[%hd] [%d] [%4c] ", ...)` prefix match. `line` is the
/// C string at the start of the line buffer. Returns the parsed values.
fn scan_prefix(s: &[u8]) -> Option<(i16, i32, [u8; 4])> {
    let mut pos = 0usize;
    let ws = |pos: &mut usize| {
        while *pos < s.len() && is_space(s[*pos]) {
            *pos += 1;
        }
    };
    // scanf integer: skip ws, optional sign, one or more digits. The
    // value saturates like `strtol` before the narrowing cast.
    let num = |pos: &mut usize| -> Option<i64> {
        ws(pos);
        let mut p = *pos;
        let mut neg = false;
        if p < s.len() && (s[p] == b'+' || s[p] == b'-') {
            neg = s[p] == b'-';
            p += 1;
        }
        let start = p;
        let mut v: i128 = 0;
        while p < s.len() && s[p].is_ascii_digit() {
            v = v * 10 + (s[p] - b'0') as i128;
            if v > i64::MAX as i128 + 1 {
                v = i64::MAX as i128 + 1;
            }
            p += 1;
        }
        if p == start {
            return None;
        }
        *pos = p;
        let v = if neg { -v } else { v };
        Some(v.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
    };
    if pos >= s.len() || s[pos] != b'[' {
        return None;
    }
    pos += 1;
    let hd = num(&mut pos)? as i16;
    ws(&mut pos);
    if pos >= s.len() || s[pos] != b']' {
        return None;
    }
    pos += 1;
    ws(&mut pos);
    if pos >= s.len() || s[pos] != b'[' {
        return None;
    }
    pos += 1;
    let pid = num(&mut pos)? as i32;
    ws(&mut pos);
    if pos >= s.len() || s[pos] != b']' {
        return None;
    }
    pos += 1;
    ws(&mut pos);
    if pos >= s.len() || s[pos] != b'[' {
        return None;
    }
    pos += 1;
    // %4c: exactly four characters, no whitespace skip, no terminator.
    if pos + 4 > s.len() {
        return None;
    }
    let mut id = [0u8; 4];
    id.copy_from_slice(&s[pos..pos + 4]);
    Some((hd, pid, id))
}

/// Parse one `fgets`-sized chunk of undump input held in the persistent
/// 1024-byte line buffer (NUL-terminated by the caller). Mirrors the
/// reference `undump()` loop body.
pub fn undump_chunk(linebuf: &mut [u8; 1024]) -> UndumpLine {
    let end0 = linebuf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(linebuf.len());
    let (ut_type, pid, id) = match scan_prefix(&linebuf[..end0]) {
        Some(v) => v,
        None => return UndumpLine::ParseError,
    };
    let mut rec = [0u8; UTMP_RECORD_SIZE];
    rec[0..2].copy_from_slice(&ut_type.to_le_bytes());
    rec[4..8].copy_from_slice(&pid.to_le_bytes());
    rec[40..44].copy_from_slice(&id);
    let mut pos = 19usize; // the reference blindly skips 19 bytes
    let mut fields: [(usize, usize); 5] = [(0, 0); 5];
    for (k, eat) in [true, true, true, true, false].iter().enumerate() {
        match gettok(linebuf, pos, *eat) {
            Some((cs, ce, np)) => {
                fields[k] = (cs, ce);
                pos = np;
            }
            None => return UndumpLine::Fatal,
        }
    }
    let copy = |rec: &mut [u8], off: usize, len: usize, cs: usize, ce: usize, buf: &[u8; 1024]| {
        let n = (ce - cs).min(len);
        rec[off..off + n].copy_from_slice(&buf[cs..cs + n]);
    };
    // ut_user, ut_line, ut_host, s_addr, s_time
    copy(&mut rec, 44, 32, fields[0].0, fields[0].1, linebuf);
    copy(&mut rec, 8, 32, fields[1].0, fields[1].1, linebuf);
    copy(&mut rec, 76, 256, fields[2].0, fields[2].1, linebuf);
    let mut s_addr = [0u8; 47];
    let an = (fields[3].1 - fields[3].0).min(46);
    s_addr[..an].copy_from_slice(&linebuf[fields[3].0..fields[3].0 + an]);
    let mut s_time = [0u8; 29];
    let tn = (fields[4].1 - fields[4].0).min(28);
    s_time[..tn].copy_from_slice(&linebuf[fields[4].0..fields[4].0 + tn]);
    // inet_pton into ut_addr_v6
    let addr_bytes = &s_addr[..s_addr.iter().position(|&b| b == 0).unwrap_or(s_addr.len())];
    let parsed: Option<[u8; 16]> = if addr_bytes.contains(&b'.') {
        inet_pton4(addr_bytes).map(|v4| {
            let mut o = [0u8; 16];
            o[..4].copy_from_slice(&v4);
            o
        })
    } else {
        inet_pton6(addr_bytes)
    };
    if let Some(a) = parsed {
        rec[348..364].copy_from_slice(&a);
    }
    let tlen = s_time.iter().position(|&b| b == 0).unwrap_or(s_time.len());
    let ts = &s_time[..tlen];
    let sec = strtotime(ts) as i32;
    let usec = strtousec(ts) as i32;
    rec[340..344].copy_from_slice(&sec.to_le_bytes());
    rec[344..348].copy_from_slice(&usec.to_le_bytes());
    UndumpLine::Record(rec.to_vec())
}

/// Read and parse all complete records from a utmp-format file.
pub fn read_utmp(path: &Path) -> ComponentResult<Vec<UtmpRecord>> {
    let mut f = fs::File::open(path)?;
    let mut data = Vec::new();
    // The reference silently yields zero records when the open succeeds
    // but reads fail (e.g. directories); only open failures are fatal.
    let _ = f.read_to_end(&mut data);
    let n = data.len() / UTMP_RECORD_SIZE;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(UtmpRecord::parse(
            &data[i * UTMP_RECORD_SIZE..(i + 1) * UTMP_RECORD_SIZE],
        )?);
    }
    Ok(out)
}

/// Render record lines for a file (header goes to stderr in the CLI).
pub fn dump_file(path: &Path) -> ComponentResult<String> {
    let recs = read_utmp(path)?;
    let mut s = String::new();
    for r in &recs {
        s.push_str(&r.dump_line());
        s.push('\n');
    }
    Ok(s)
}

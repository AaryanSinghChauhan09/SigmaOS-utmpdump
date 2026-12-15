//! SigmaOS-utmpdump — utmp(5) binary dump tool (util-linux utmpdump).
//!
//! Reads utmp-format records (384 bytes each on LP64) and prints them in
//! the bracketed column format used by utmpdump: type, pid, id, user,
//! line, host, address, timestamp.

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
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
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
        let (y, mo, d, h, mi, s) = civil_from_unix(self.tv_sec.max(0) as i64);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02},{:06}+00:00",
            y,
            mo,
            d,
            h,
            mi,
            s,
            self.tv_usec.max(0)
        )
    }

    /// One-line utmpdump record format.
    pub fn dump_line(&self) -> String {
        format!(
            "[{}] [{:05}] [{:<4}] [{:<8}] [{:<12}] [{:<20}] [{:<15}] [{}]",
            self.ut_type,
            self.pid,
            pad4(&self.id),
            self.user,
            self.line,
            self.host,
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

/// Days-from-civil (Howard Hinnant) → unix seconds for a civil date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse `YYYY-MM-DDTHH:MM:SS,ffffff+HH:MM` (the utmpdump timestamp
/// column) into `(tv_sec, tv_usec)`. Returns `None` on malformed input.
fn parse_timestamp(s: &str) -> Option<(i64, i64)> {
    let b = s.as_bytes();
    if b.len() < 25 {
        return None;
    }
    let num = |a: usize, n: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for &c in &b[a..a + n] {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b','
    {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    // microseconds: digits after ',' up to 6
    let mut usec: i64 = 0;
    let mut digits = 0;
    let mut i = 20;
    while i < b.len() && b[i].is_ascii_digit() {
        if digits < 6 {
            usec = usec * 10 + (b[i] - b'0') as i64;
        }
        digits += 1;
        i += 1;
    }
    while digits < 6 {
        usec *= 10;
        digits += 1;
    }
    // timezone: +HH:MM or -HH:MM at position i
    let mut tz: i64 = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        let sign = if b[i] == b'-' { -1 } else { 1 };
        if i + 6 <= b.len() && b[i + 3] == b':' {
            let th = num(i + 1, 2)?;
            let tm = num(i + 4, 2)?;
            tz = sign * (th * 3600 + tm * 60);
        }
    }
    let days = days_from_civil(y, mo as u32, d as u32);
    let unix = days * 86400 + h * 3600 + mi * 60 + sec - tz;
    Some((unix, usec))
}

/// Extract the eight `[...]` fields of a dump line.
fn bracket_fields(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = line.trim_end();
    while let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']')?;
        out.push(stripped[..end].to_string());
        rest = stripped[end + 1..].trim_start();
    }
    if rest.is_empty() && out.len() == 8 {
        Some(out)
    } else {
        None
    }
}

/// Copy `s` into `dst` as a NUL-terminated fixed-width field.
fn write_field(dst: &mut [u8], s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    for b in &mut dst[n..] {
        *b = 0;
    }
}

/// Parse one utmpdump text line back into a 384-byte utmp record
/// (`-r/--reverse`). Only the fields the dump format carries are
/// restored; session/exit-status/address are zeroed, matching the
/// reference. Returns the offending line text on parse failure.
pub fn parse_dump_line(line: &str) -> Result<Vec<u8>, String> {
    let f = bracket_fields(line).ok_or_else(|| line.to_string())?;
    let bad = || line.to_string();
    let ut_type: i16 = f[0].trim().parse().map_err(|_| bad())?;
    let pid: i32 = f[1].trim().parse().map_err(|_| bad())?;
    let mut rec = [0u8; UTMP_RECORD_SIZE];
    rec[0..2].copy_from_slice(&ut_type.to_le_bytes());
    rec[4..8].copy_from_slice(&pid.to_le_bytes());
    // ut_id is exactly 4 bytes; the dump column is space-padded and the
    // reference copies it verbatim (spaces, not NULs).
    let mut idbuf = [b' '; 4];
    let idb = f[2].as_bytes();
    let n = idb.len().min(4);
    idbuf[..n].copy_from_slice(&idb[..n]);
    rec[40..44].copy_from_slice(&idbuf);
    write_field(&mut rec[8..40], f[4].trim_end()); // ut_line
    write_field(&mut rec[44..76], f[3].trim_end()); // ut_user
    write_field(&mut rec[76..332], f[5].trim_end()); // ut_host
                                                     // ut_exit, ut_session and ut_addr_v6 stay zeroed.
    if let Some((sec, usec)) = parse_timestamp(f[7].trim()) {
        rec[340..344].copy_from_slice(&(sec as i32).to_le_bytes());
        rec[344..348].copy_from_slice(&(usec as i32).to_le_bytes());
    }
    Ok(rec.to_vec())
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

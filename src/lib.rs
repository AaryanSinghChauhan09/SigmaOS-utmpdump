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

    /// Dotted-quad IPv4 rendered from `ut_addr_v6[0]` (network order),
    /// matching utmpdump's display of the first address word.
    pub fn addr_display(&self) -> String {
        let b = self.addr_v6[0].to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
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

/// Read and parse all complete records from a utmp-format file.
pub fn read_utmp(path: &Path) -> ComponentResult<Vec<UtmpRecord>> {
    let mut f = fs::File::open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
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

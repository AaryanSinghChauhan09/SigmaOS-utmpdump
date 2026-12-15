//! Integration tests for SigmaOS-utmpdump.

use sigmaos_utmpdump::{dump_file, read_utmp, UTMP_RECORD_SIZE};
use std::io::Write;
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
fn rec(
    ut_type: i16,
    pid: i32,
    line: &str,
    id: &str,
    user: &str,
    host: &str,
    sec: i32,
    usec: i32,
) -> Vec<u8> {
    let mut b = vec![0u8; UTMP_RECORD_SIZE];
    b[0..2].copy_from_slice(&ut_type.to_le_bytes());
    b[4..8].copy_from_slice(&pid.to_le_bytes());
    let put = |b: &mut [u8], off: usize, s: &str, len: usize| {
        let bytes = s.as_bytes();
        b[off..off + bytes.len().min(len)].copy_from_slice(&bytes[..bytes.len().min(len)]);
    };
    put(&mut b, 8, line, 32);
    put(&mut b, 40, id, 4);
    put(&mut b, 44, user, 32);
    put(&mut b, 76, host, 256);
    b[340..344].copy_from_slice(&sec.to_le_bytes());
    b[344..348].copy_from_slice(&usec.to_le_bytes());
    b
}

fn write_utmp(name: &str, records: &[Vec<u8>]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("utmpdump-test-{}-{}", std::process::id(), name));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.utmp"));
    let mut f = std::fs::File::create(&path).unwrap();
    for r in records {
        f.write_all(r).unwrap();
    }
    path
}

#[test]
fn parses_record_fields() {
    // Arrange
    let path = write_utmp(
        "fields",
        &[rec(
            7,
            4242,
            "pts/3",
            "ts/3",
            "carol",
            "host1",
            1_700_000_000,
            42,
        )],
    );

    // Act
    let recs = read_utmp(&path).unwrap();

    // Assert
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    assert_eq!(r.ut_type, 7);
    assert_eq!(r.pid, 4242);
    assert_eq!(r.line, "pts/3");
    assert_eq!(r.user, "carol");
    assert_eq!(r.host, "host1");
    assert_eq!(r.tv_sec, 1_700_000_000);
    assert_eq!(r.tv_usec, 42);
}

#[test]
fn dump_line_matches_utmpdump_format() {
    // Arrange
    let path = write_utmp(
        "fmt",
        &[rec(2, 0, "~", "~~", "reboot", "6.1.0", 1_700_000_000, 0)],
    );

    // Act
    let out = dump_file(&path).unwrap();

    // Assert
    let expected = format!(
        "[2] [00000] [~~  ] [reboot  ] [{:<12}] [{:<20}]",
        "~", "6.1.0"
    );
    assert!(out.contains(&expected), "missing: {expected}\ngot: {out}");
    assert!(out.contains("[2023-11-14T22:13:20,000000+00:00]"));
}

#[test]
fn ignores_trailing_partial_record() {
    // Arrange
    let mut data = rec(1, 1, "~", "~~", "runlevel", "k", 1_700_000_000, 0);
    data.truncate(UTMP_RECORD_SIZE - 10);
    let dir = std::env::temp_dir().join(format!("utmpdump-partial-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.utmp");
    std::fs::write(&path, &data).unwrap();

    // Act
    let recs = read_utmp(&path).unwrap();

    // Assert
    assert!(recs.is_empty());
}

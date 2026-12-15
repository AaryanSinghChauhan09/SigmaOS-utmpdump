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

fn linebuf(line: &str) -> [u8; 1024] {
    let mut b = [0u8; 1024];
    b[..line.len()].copy_from_slice(line.as_bytes());
    b
}

#[test]
fn undump_valid_line_produces_record() {
    // Arrange
    let line = "[7] [01835] [:0  ] [carol   ] [pts/3       ] [host1              ] [1.2.3.4] [2023-11-14T22:13:20]\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert
    let sigmaos_utmpdump::UndumpLine::Record(rec) = out else {
        panic!("expected record");
    };
    assert_eq!(rec.len(), UTMP_RECORD_SIZE);
    assert_eq!(&rec[0..2], &7i16.to_le_bytes());
    assert_eq!(&rec[4..8], &1835i32.to_le_bytes());
    assert_eq!(&rec[8..14], b"pts/3\0");
    assert_eq!(&rec[40..44], b":0  ");
    assert_eq!(&rec[44..49], b"carol");
    assert_eq!(&rec[76..81], b"host1");
    assert_eq!(&rec[340..344], &1_700_000_000i32.to_le_bytes());
    assert_eq!(&rec[344..348], &0i32.to_le_bytes());
    assert_eq!(&rec[348..352], &[1, 2, 3, 4]);
}

#[test]
fn undump_rejects_ipv4_with_leading_zeros() {
    // Arrange — inet_pton refuses octets like "01"
    let line = "[7] [01835] [:0  ] [u       ] [l           ] [h                   ] [01.2.3.4] [2023-11-14T22:13:20]\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert — record parses but address stays zeroed
    let sigmaos_utmpdump::UndumpLine::Record(rec) = out else {
        panic!("expected record");
    };
    assert_eq!(&rec[348..364], &[0u8; 16]);
}

#[test]
fn undump_parses_ipv6_address() {
    // Arrange
    let line = "[7] [01835] [:0  ] [u       ] [l           ] [h                   ] [::1] [2023-11-14T22:13:20]\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert
    let sigmaos_utmpdump::UndumpLine::Record(rec) = out else {
        panic!("expected record");
    };
    let mut want = [0u8; 16];
    want[15] = 1;
    assert_eq!(&rec[348..364], &want);
}

#[test]
fn undump_bad_prefix_is_parse_error() {
    // Arrange
    let line = "garbage line without brackets\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert
    assert!(matches!(out, sigmaos_utmpdump::UndumpLine::ParseError));
}

#[test]
fn undump_missing_field_is_fatal() {
    // Arrange — valid prefix but truncated after the third token
    let line = "[7] [01835] [:0  ] [u       ] [l           ] [h                   ] [1.2.3.4]\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert
    assert!(matches!(out, sigmaos_utmpdump::UndumpLine::Fatal));
}

#[test]
fn undump_timestamp_out_of_range_normalizes() {
    // Arrange — strptime accepts T25:00:00; timegm rolls it into the next day
    let line = "[7] [01835] [:0  ] [u       ] [l           ] [h                   ] [1.2.3.4] [2023-11-14T25:00:00]\n";

    // Act
    let out = sigmaos_utmpdump::undump_chunk(&mut linebuf(line));

    // Assert — hour 25 fails %H; strptime keeps the parsed date and
    // leaves h/m/s zeroed, so timegm yields 2023-11-14T00:00:00Z
    let sigmaos_utmpdump::UndumpLine::Record(rec) = out else {
        panic!("expected record");
    };
    let sec = i32::from_le_bytes(rec[340..344].try_into().unwrap());
    assert_eq!(sec, 1_699_920_000);
}

#![forbid(unsafe_code)]

// SPDX-License-Identifier: GPL-3.0-or-later
//! utmpdump — dump utmp(5) binary login records.

use sigmaos_utmpdump::{undump_chunk, UndumpLine, UtmpRecord, UTMP_RECORD_SIZE};
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "
Usage:
 utmpdump [options] [filename]

Dump UTMP and WTMP files in raw format.

Options:
 -f, --follow         output appended data as the file grows
 -r, --reverse        write back dumped data into utmp file
 -o, --output <file>  write to file instead of standard output
 -h, --help           display this help
 -V, --version        display version

For more details see utmpdump(1).
";

const VERSION: &str = "utmpdump (sigmaos) 0.1.0\n";

const TRY_HELP: &str = "Try 'utmpdump --help' for more information.\n";

struct Cli {
    /// `None` means standard input (displayed as `/dev/stdin`).
    file: Option<PathBuf>,
    follow: bool,
    reverse: bool,
    output: Option<PathBuf>,
}

fn prog() -> &'static str {
    "utmpdump"
}

fn io_err_str(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(2) => "No such file or directory".to_string(),
        Some(13) => "Permission denied".to_string(),
        Some(21) => "Is a directory".to_string(),
        Some(20) => "Not a directory".to_string(),
        _ => e.to_string(),
    }
}

fn cannot_open(path: &Path, e: &std::io::Error) -> ! {
    eprintln!(
        "{}: cannot open {}: {}",
        prog(),
        path.display(),
        io_err_str(e)
    );
    std::process::exit(1);
}

fn err_tryhelp(msg: &str) -> ! {
    eprintln!("{}: {}", prog(), msg);
    eprint!("{TRY_HELP}");
    std::process::exit(1);
}

/// getopt_long long-option table, in declaration order.
const LONGOPTS: [(&str, u8); 5] = [
    ("follow", b'f'),
    ("reverse", b'r'),
    ("output", b'o'),
    ("help", b'h'),
    ("version", b'V'),
];

/// Resolve a `--name` argument (with optional `=value`) against the
/// long-option table, allowing unambiguous abbreviations like getopt.
fn resolve_long(arg: &str) -> Result<(u8, Option<String>), String> {
    let full = format!("--{}", arg);
    let (name, attached) = match arg.split_once('=') {
        Some((n, v)) => (n, Some(v.to_string())),
        None => (arg, None),
    };
    let mut hits: Vec<u8> = Vec::new();
    for (lname, ch) in LONGOPTS.iter() {
        if lname.starts_with(name) {
            hits.push(*ch);
        }
    }
    match hits.len() {
        1 => Ok((hits[0], attached)),
        0 => Err(format!("unrecognized option '{}'", full)),
        _ => Err(format!("option '{}' is ambiguous", full)),
    }
}

fn parse_args() -> Cli {
    let mut cli = Cli {
        file: None,
        follow: false,
        reverse: false,
        output: None,
    };
    let mut operands: Vec<String> = Vec::new();
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    let mut options_done = false;
    while i < args.len() {
        let a = &args[i];
        if !options_done && a == "--" {
            options_done = true;
            i += 1;
            continue;
        }
        if !options_done && a.starts_with("--") && a.len() > 2 {
            match resolve_long(&a[2..]) {
                Ok((ch, attached)) => match ch {
                    b'f' => cli.follow = true,
                    b'r' => cli.reverse = true,
                    b'h' => {
                        print!("{USAGE}");
                        std::process::exit(0);
                    }
                    b'V' => {
                        print!("{VERSION}");
                        std::process::exit(0);
                    }
                    _ => {
                        let v = match attached {
                            Some(v) => v,
                            None => {
                                i += 1;
                                match args.get(i) {
                                    Some(v) => v.clone(),
                                    None => err_tryhelp("option '--output' requires an argument"),
                                }
                            }
                        };
                        create_output(&v);
                        cli.output = Some(PathBuf::from(v));
                    }
                },
                Err(m) => err_tryhelp(&m),
            }
        } else if !options_done && a.starts_with('-') && a.len() > 1 {
            // clustered short options from "fro:hV"
            let bytes = a.as_bytes();
            let mut j = 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'f' => cli.follow = true,
                    b'r' => cli.reverse = true,
                    b'h' => {
                        print!("{USAGE}");
                        std::process::exit(0);
                    }
                    b'V' => {
                        print!("{VERSION}");
                        std::process::exit(0);
                    }
                    b'o' => {
                        // -o takes the rest of this arg or the next one
                        let v = if j + 1 < bytes.len() {
                            String::from_utf8_lossy(&bytes[j + 1..]).into_owned()
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => err_tryhelp("option requires an argument -- 'o'"),
                            }
                        };
                        create_output(&v);
                        cli.output = Some(PathBuf::from(v));
                        break;
                    }
                    c => {
                        err_tryhelp(&format!("invalid option -- '{}'", c as char));
                    }
                }
                j += 1;
            }
        } else {
            operands.push(a.clone());
        }
        i += 1;
    }
    if let Some(first) = operands.into_iter().next() {
        cli.file = Some(PathBuf::from(first));
    }
    cli
}

/// The reference opens each `-o` target with `fopen(..., "w")` while
/// parsing, so every `-o` truncates/creates its file immediately.
fn create_output(path: &str) {
    if let Err(e) = File::create(path) {
        cannot_open(Path::new(path), &e);
    }
}

/// Open the output destination.
fn open_output(cli: &Cli) -> Box<dyn Write> {
    match &cli.output {
        Some(p) => match File::create(p) {
            Ok(f) => Box::new(f),
            Err(e) => cannot_open(p, &e),
        },
        None => Box::new(std::io::stdout()),
    }
}

/// `fgets(buf, 1023, in)` chunking over an in-memory buffer: each chunk
/// ends at a newline (included) or after 1022 bytes, whichever first.
fn fgets_chunks(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let room = 1022usize.min(data.len() - start);
        let mut len = room;
        if let Some(rel) = data[start..start + room].iter().position(|&b| b == b'\n') {
            len = rel + 1;
        }
        out.push(&data[start..start + len]);
        start += len;
    }
    out
}

fn open_input(path: Option<&Path>) -> (Box<dyn Read + 'static>, String) {
    match path {
        Some(p) => match File::open(p) {
            Ok(f) => (Box::new(f), p.display().to_string()),
            Err(e) => cannot_open(p, &e),
        },
        None => {
            // standard input, displayed as /dev/stdin
            let f = File::open("/dev/stdin")
                .or_else(|_| File::open("/proc/self/fd/0"))
                .unwrap_or_else(|_| File::open("/dev/fd/0").expect("stdin"));
            (Box::new(f), "/dev/stdin".to_string())
        }
    }
}

fn run_reverse(cli: &Cli, out: &mut dyn Write) -> u8 {
    let (mut reader, disp) = open_input(cli.file.as_deref());
    eprintln!("Utmp undump of {}", disp);
    let mut bytes = Vec::new();
    let _ = reader.read_to_end(&mut bytes);
    // Persistent 1024-byte line buffer: bytes past the NUL retain stale
    // content, exactly like the reference's reused `linestart` buffer.
    let mut linebuf = [0u8; 1024];
    for chunk in fgets_chunks(&bytes) {
        let n = chunk.len().min(1023);
        linebuf[..n].copy_from_slice(&chunk[..n]);
        linebuf[n] = 0;
        let cend = linebuf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(linebuf.len());
        match undump_chunk(&mut linebuf) {
            UndumpLine::Record(rec) => {
                let _ = out.write_all(&rec);
            }
            UndumpLine::ParseError => {
                // warnx("parse error: %s\n"): %s keeps the trailing
                // newline fgets stored, then warnx adds its own.
                eprint!("{}: parse error: ", prog());
                let _ = std::io::stderr().write_all(&linebuf[..cend]);
                let _ = std::io::stderr().write_all(b"\n");
            }
            UndumpLine::Fatal => {
                eprintln!("{}: Extraneous newline in file. Exiting.", prog());
                return 1;
            }
        }
    }
    0
}

fn emit_records(data: &[u8], out: &mut dyn Write) -> usize {
    let whole = data.len() / UTMP_RECORD_SIZE * UTMP_RECORD_SIZE;
    for chunk in data[..whole].chunks(UTMP_RECORD_SIZE) {
        if let Ok(r) = UtmpRecord::parse(chunk) {
            let _ = out.write_all(r.dump_line().as_bytes());
            let _ = out.write_all(b"\n");
        }
    }
    whole
}

/// `dump()`: read complete records; a trailing partial record is consumed
/// but never printed (fread semantics), matching the reference.
fn dump_records(path: Option<&Path>, disp: &str, out: &mut dyn Write, follow: bool) -> u8 {
    let (mut reader, _) = open_input(path);
    eprintln!("Utmp dump of {}", disp);
    if follow {
        // Only meaningful for seekable files; stdin follow was rejected.
        if let Some(p) = path {
            if let Ok(mut f) = File::open(p) {
                // fseek(in, -10 * sizeof(ut), SEEK_END), failure ignored
                let _ = f.seek(SeekFrom::End(-((10 * UTMP_RECORD_SIZE) as i64)));
                let mut buf = Vec::new();
                let _ = f.read_to_end(&mut buf);
                emit_records(&buf, &mut *out);
                drop(f);
                return follow_poll(p, out);
            }
        }
    }
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    emit_records(&buf, &mut *out);
    0
}

/// Event-driven equivalent of the reference's inotify/`roll_file` loop:
/// poll the file size; on change, dump the complete records in the new
/// region and advance the offset to the new end (partial tails are
/// consumed and dropped, like `fread` does).
fn follow_poll(path: &Path, out: &mut dyn Write) -> u8 {
    let mut off = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let size = meta.len();
        if size == off {
            continue;
        }
        if size > off {
            if let Ok(mut f) = File::open(path) {
                let _ = f.seek(SeekFrom::Start(off));
                let mut buf = Vec::new();
                let _ = f.read_to_end(&mut buf);
                emit_records(&buf, &mut *out);
            }
        }
        // truncation or growth: offset becomes the new size either way
        off = size;
    }
}

fn main() -> ExitCode {
    let cli = parse_args();
    if cli.follow && cli.file.is_none() {
        eprintln!("{}: following standard input is unsupported", prog());
        return ExitCode::from(1);
    }
    let mut out = open_output(&cli);
    let rc = if cli.reverse {
        run_reverse(&cli, &mut *out)
    } else {
        let disp = cli
            .file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "/dev/stdin".to_string());
        dump_records(cli.file.as_deref(), &disp, &mut *out, cli.follow)
    };
    ExitCode::from(rc)
}

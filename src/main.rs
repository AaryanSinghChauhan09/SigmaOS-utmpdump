// SPDX-License-Identifier: GPL-3.0-or-later
//! utmpdump — dump utmp(5) binary login records.

use sigmaos_utmpdump::{parse_dump_line, UtmpRecord, UTMP_RECORD_SIZE};
use std::env;
use std::fs::File;
use std::io::{Read, Write};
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

struct Cli {
    file: PathBuf,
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

fn parse_args() -> Cli {
    let mut cli = Cli {
        file: PathBuf::from("/var/run/utmp"),
        follow: false,
        reverse: false,
        output: None,
    };
    let mut have_file = false;
    let mut options_done = false;
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !options_done && a == "--" {
            options_done = true;
            i += 1;
            continue;
        }
        if !options_done && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "-h" | "--help" => {
                    print!("{USAGE}");
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print!("{VERSION}");
                    std::process::exit(0);
                }
                "-f" | "--follow" => cli.follow = true,
                "-r" | "--reverse" => cli.reverse = true,
                "-o" | "--output" => {
                    i += 1;
                    let v = args.get(i).unwrap_or_else(|| {
                        eprintln!("{}: option requires an argument -- 'o'", prog());
                        std::process::exit(1);
                    });
                    cli.output = Some(PathBuf::from(v));
                }
                s if s.starts_with("--output=") => {
                    cli.output = Some(PathBuf::from(&s[9..]));
                }
                s if s.starts_with("-o") && s.len() > 2 => {
                    cli.output = Some(PathBuf::from(&s[2..]));
                }
                s if s.starts_with("--") => {
                    eprintln!("{}: unrecognized option '{}'", prog(), s);
                    std::process::exit(1);
                }
                s => {
                    // clustered short options: only -f/-r/-h/-V/-o exist;
                    // -o consumes the remainder or the next argument.
                    let mut chars = s[1..].chars().peekable();
                    let mut bad = false;
                    while let Some(c) = chars.next() {
                        match c {
                            'f' => cli.follow = true,
                            'r' => cli.reverse = true,
                            'h' => {
                                print!("{USAGE}");
                                std::process::exit(0);
                            }
                            'V' => {
                                print!("{VERSION}");
                                std::process::exit(0);
                            }
                            'o' => {
                                let rest: String = chars.collect();
                                if !rest.is_empty() {
                                    cli.output = Some(PathBuf::from(rest));
                                } else {
                                    i += 1;
                                    let v = args.get(i).unwrap_or_else(|| {
                                        eprintln!("{}: option requires an argument -- 'o'", prog());
                                        std::process::exit(1);
                                    });
                                    cli.output = Some(PathBuf::from(v));
                                }
                                break;
                            }
                            _ => {
                                eprintln!("{}: invalid option -- '{}'", prog(), c);
                                bad = true;
                                break;
                            }
                        }
                    }
                    if bad {
                        std::process::exit(1);
                    }
                }
            }
        } else {
            if !have_file {
                cli.file = PathBuf::from(a);
                have_file = true;
            }
            // additional operands are ignored, matching the reference
        }
        i += 1;
    }
    cli
}

/// Open the output destination (created/truncated up front, like the
/// reference which opens `-o` before reading the input).
fn open_output(cli: &Cli) -> Box<dyn Write> {
    match &cli.output {
        Some(p) => match File::create(p) {
            Ok(f) => Box::new(f),
            Err(e) => cannot_open(p, &e),
        },
        None => Box::new(std::io::stdout()),
    }
}

fn run_reverse(cli: &Cli, out: &mut dyn Write) -> u8 {
    let mut f = match File::open(&cli.file) {
        Ok(f) => f,
        Err(e) => cannot_open(&cli.file, &e),
    };
    eprintln!("Utmp undump of {}", cli.file.display());
    let mut bytes = Vec::new();
    let _ = f.read_to_end(&mut bytes);
    let mut start = 0usize;
    // The reference prints `parse error: %s\n` where %s is the raw line
    // including its newline when present (C string, NUL-truncated).
    let handle = |raw_in: &[u8], terminated: bool, out: &mut dyn Write| {
        let nul = raw_in.iter().position(|&b| b == 0).unwrap_or(raw_in.len());
        let raw = &raw_in[..nul];
        let text = String::from_utf8_lossy(raw);
        match parse_dump_line(text.trim_end()) {
            Ok(rec) => {
                let _ = out.write_all(&rec);
            }
            Err(_) => {
                eprint!("{}: parse error: ", prog());
                let _ = std::io::stderr().write_all(raw);
                if terminated {
                    let _ = std::io::stderr().write_all(b"\n");
                }
                let _ = std::io::stderr().write_all(b"\n");
            }
        }
    };
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            handle(&bytes[start..i], true, &mut *out);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        handle(&bytes[start..], false, &mut *out);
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

fn dump_records(path: &Path, out: &mut dyn Write, follow: bool) -> u8 {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) => cannot_open(path, &e),
    };
    eprintln!("Utmp dump of {}", path.display());
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let mut buf = Vec::new();
        let _ = f.read_to_end(&mut buf);
        pending.extend_from_slice(&buf);
        let whole = emit_records(&pending, &mut *out);
        pending.drain(..whole);
        if !follow {
            return 0;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn main() -> ExitCode {
    let cli = parse_args();
    let mut out = open_output(&cli);
    let rc = if cli.reverse {
        run_reverse(&cli, &mut *out)
    } else {
        dump_records(&cli.file, &mut *out, cli.follow)
    };
    ExitCode::from(rc)
}

//! utmpdump — dump utmp(5) binary login records.

use sigmaos_utmpdump::dump_file;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "utmpdump [OPTIONS] [FILE]

Dump UTMP-style login records to stdout.

Arguments:
  FILE    utmp file to read (default: /var/run/utmp)

Options:
  -h, --help     display this help and exit
      --version  display version and exit
";

fn main() -> ExitCode {
    let mut file: Option<PathBuf> = None;
    let mut args = env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("utmpdump (sigmaos) 0.1.0");
                return ExitCode::SUCCESS;
            }
            _ if a.starts_with('-') => {
                eprintln!(
                    "utmpdump: invalid option -- '{}'",
                    a.trim_start_matches('-')
                );
                eprintln!("Try 'utmpdump --help' for more information.");
                return ExitCode::from(1);
            }
            _ => {
                if file.is_some() {
                    eprintln!("utmpdump: extra operand '{}'", a);
                    return ExitCode::from(1);
                }
                file = Some(PathBuf::from(a));
            }
        }
    }
    let path = file.unwrap_or_else(|| PathBuf::from("/var/run/utmp"));
    match dump_file(&path) {
        Ok(out) => {
            eprintln!("Utmp dump of {}", path.display());
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("utmpdump: {}: {}", path.display(), e);
            ExitCode::from(1)
        }
    }
}

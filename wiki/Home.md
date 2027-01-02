# SigmaOS-utmpdump

utmp binary dump/replay (util-linux utmpdump)

**Status:** Implemented · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sigmaos-utmpdump`, `utmpdump`
- **Depends on:** none declared
- **Test evidence:** `cargo test (9 AAA integration tests); byte-identical differential vs reference utmpdump across dump/-r/-o/-f option surface, getopt_long emulation, and fuzzed inputs`
- **Next milestone:** Follow-mode soak testing on live utmp growth

## Overview

utmp binary dump/replay (util-linux utmpdump)

Reads UTMP/WTMP login-record files and dumps them in the raw
`utmpdump` text format, or replays that format back into binary
records (`-r`).

- **Category:** system
- **Engine:** utmpdump
- **Tier:** 2
- **Language:** Rust
- **Provides:** `utmpdump`

## Usage

```sh
utmpdump [options] [filename]
```

Options:

- `-f, --follow` — output appended data as the file grows
- `-r, --reverse` — write back dumped data into utmp file
- `-o, --output <file>` — write to file instead of standard output
- `-h, --help` — display this help
- `-V, --version` — display version

With no filename, input is read from standard input. Output is
byte-identical to the reference implementation where applicable,
including `-r` line parsing (bracket tokens, `inet_pton` address
rules, and `strptime`-compatible timestamp handling).

Part of the [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS)
multi-repository component ecosystem.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Contract

This component declares its interface in `COMPONENT.toml`:

- `provides` — capabilities other components may depend on
- `depends_on` — component names this component requires

## License

GPL-3.0-or-later — see [LICENSE](../LICENSE).

## What's next

- Declared next milestone: Follow-mode soak testing on live utmp growth
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-utmpdump)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)

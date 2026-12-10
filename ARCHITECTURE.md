# Architecture

localpq is a small, read-only Rust command-line tool. This document records
the design decisions that shape it.

## Shape

```
main.rs            arguments -> audit -> report -> exit code   (thin)
cli.rs             argument parsing
audit.rs           which directories to scan (default + --ssh-dir, de-duplicated)
ssh/scan.rs        one directory -> findings                    (file access)
ssh/pubkey.rs      public key line and key data parsing         (pure)
ssh/private_key.rs recognise a private key by its first line   (pure)
ssh/classify.rs    key type -> rating, message, explanation     (pure)
base64.rs          minimal decoder                              (pure)
finding.rs         Finding, Severity, exit-code rule            (pure)
report.rs          findings -> text                             (pure)
platform.rs        OS-specific knowledge (default SSH dir)
```

## Decisions

- **Local, read-only, offline.** localpq inspects the user's own machine,
  never changes files and never opens network connections. Remote servers are
  out of scope; existing tools cover them.
- **Pure core, file access at the edges.** Parsing, rating and reporting work
  on strings and bytes and are unit-tested without touching the disk. Only
  `ssh/scan.rs`, `audit.rs` and `platform.rs` read the file system.
- **Checks produce findings.** Every check returns `Finding`s (severity,
  subject, detail, message, explanation). Output and exit code derive from
  them, so new checks plug in without changing the report.
- **Exit code 1 only for ACTION.** Classical keys are WARN; nearly everyone
  has one, and a non-zero exit for them would make the code useless in
  scripts.
- **Classical keys are WARN, not ACTION.** The urgent post-quantum risk is
  key exchange (recorded traffic), not authentication keys.
- **Zero dependencies.** Argument parsing and base64 decoding are written by
  hand (both small and well tested). Fewer dependencies means less code to
  trust in a security tool.
- **Public key data only.** Keys are rated from `.pub` files. Private keys
  are never opened when a `.pub` exists; otherwise only a bounded first-line
  check identifies them.
- **Home directory from `$HOME`.** OpenSSH uses the user database instead;
  reading it would need `libc` or `unsafe`. The two almost always agree, and
  `--ssh-dir` covers the rest. A relative or empty `HOME` is rejected.
- **Platform code in one module.** OS differences live in `platform.rs`. Only
  Linux/Unix is implemented; other platforms get a stub.
- **No recursion, symlinked files followed, symlinked directories not.**
  `~/.ssh` is flat by convention; following directory links risks loops and
  scanning far more than intended.
- **Messages short, explanations separate.** One line per finding by default;
  `--explain` adds plain-language advice with the exact fix command.

## Testing

- Unit tests next to each module; shared helpers in `src/test_support.rs`.
- Integration tests in `tests/cli.rs` run the real binary with `HOME` pointed
  at a temporary directory, so they never touch the developer's own keys.
- All test keys are synthetic: made-up bytes laid out like real key data.

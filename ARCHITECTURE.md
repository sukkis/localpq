# Architecture

localpq is a small, read-only Rust command-line tool with no dependencies.
It inspects the user's own machine, never changes files and never opens
network connections. This document explains how it works and records the
design decisions behind it.

## How it works

```
             ┌─ client check: run ssh -V / -Q / -G ─┐
arguments ──>│                                      ├──> findings ──> report + exit code
             └─ key check: read *.pub in ~/.ssh ────┘
```

**Two checks, one list of findings.** Each check returns `Finding`s
(severity, subject, detail, message, explanation). The report and the exit
code come from that list alone, so a new check plugs in without touching
the output. Severities are OK, INFO, WARN and ACTION; only ACTION gives
exit code 1.

**Client check.** localpq runs the `ssh` found on `PATH`, the one the user
actually types, and asks it three things: its version (`-V`), the methods
it supports (`-Q kex`, `-Q key`), and the settings the user's configuration
gives it (`-G`). Nothing connects anywhere. The rating uses what `ssh`
reports, not its version number, because distributions backport changes.
Key exchange is rated on the method `ssh` offers *first*, because that is
the one a server picks; the supported list decides the advice (change the
configuration, or update OpenSSH).

**Key check.** localpq lists `~/.ssh` (and any `--ssh-dir`) and rates each
public key file by its key type. It never opens a private key that has a
`.pub` next to it; without one, it only looks at the first line to report
"private key without public key".

**Report.** Client first (key exchange is the urgent risk), then keys. One
line per finding; `--explain` adds plain-language advice and the exact fix.

**Platforms.** Linux and macOS. Everything OS-specific lives in
`platform.rs`: where `~/.ssh` is, the name of the `ssh` program, and an
`Os` value (`Linux` or `MacOs`, chosen at build time) that selects
platform-specific advice. Ratings never depend on the platform.

## Code layout

Pure modules work on strings and bytes and are unit-tested without the
disk. Only `audit.rs`, `ssh/scan.rs` and `platform.rs` touch the file
system, and only `ssh/client.rs` runs another program.

```
main.rs            arguments -> checks -> report -> exit code  (thin)
cli.rs             argument parsing
audit.rs           which directories to scan (default + --ssh-dir, de-duplicated)
platform.rs        OS-specific knowledge (Os, SSH dir, ssh program name)
finding.rs         Finding, Severity, exit-code rule            (pure)
report.rs          findings -> text                             (pure)
base64.rs          minimal decoder                              (pure)
ssh/scan.rs        one directory -> findings                    (file access)
ssh/pubkey.rs      public key line and key data parsing         (pure)
ssh/private_key.rs recognise a private key by its first line   (pure)
ssh/classify.rs    key type -> rating, message, explanation     (pure)
ssh/client.rs      run ssh -V / -Q / -G with a timeout          (runs ssh)
ssh/version.rs     parse the ssh -V line                        (pure)
ssh/effective_config.rs  keep two settings from ssh -G output   (pure)
ssh/capability.rs  parse ssh -Q lists, rate the client          (pure)
```

## Testing

- Unit tests sit next to each module; shared helpers are in
  `src/test_support.rs`. Platform texts are tested for every `Os` on every
  machine.
- `tests/cli.rs` runs the real binary with `HOME` and `PATH` pointed at
  temporary directories and a fake `ssh` shell script, so tests never touch
  the developer's keys or real `ssh` (Unix only). Tests that write and start
  scripts take turns, to avoid "Text file busy".
- Opt-in, also run in CI: a smoke test against the real `ssh` that only
  checks its output is recognised (`just smoke`, OpenSSH 8.8+), and two
  slow timeout tests (`just timeout`).
- CI runs everything on Linux and macOS.
- All test keys are synthetic.

## Design decisions

### Scope and safety
- **Local, read-only, offline.** Remote servers are out of scope; other
  tools cover them.
- **Client only.** The SSH server (`sshd`) needs its own check, usually
  with root rights.
- **Public key data only.** Private keys are never opened when a `.pub`
  exists; otherwise only a bounded first-line check identifies them.
- **Zero dependencies.** Argument parsing and base64 decoding are written
  by hand: less code to trust in a security tool.

### Ratings
- **Exit code 1 only for ACTION.** Nearly everyone has a classical key; a
  non-zero exit for WARN would make the code useless in scripts.
- **Classical keys are WARN, not ACTION.** The urgent risk is key exchange
  (recorded traffic), not login keys.
- **Rate the first method offered.** A classical method first is ACTION,
  like no post-quantum method at all. One finding, not "supported" and
  "used" side by side.
- **Every ML-KEM hybrid is OK** (X25519 or NIST curves). Authorities differ
  on curves and sizes; explanations mention it, ratings don't.
- **sntrup761 first is WARN.** Post-quantum, but not the ML-KEM standard.
- **`WarnWeakCrypto no` is WARN, always.** It hides servers without
  post-quantum key exchange.

### Client check
- **The `ssh` on `PATH`.** It is the client the user runs. On macOS,
  explanations note that Apple's tools may use `/usr/bin/ssh` instead;
  localpq does not resolve `PATH` itself.
- **Ask the client, don't trust the version.** Only exact algorithm names
  count; the version is shown for information.
- **`ssh -G` for one reserved host, without DNS.** `localpq.invalid`
  (RFC 2606) shows what applies to any host; per-host blocks are not
  evaluated, as that would need host names from the config.
  `CanonicalizeHostname=no` and `CanonicalizePermittedCNAMEs=none` prevent
  lookups; clients before 8.8 reject the latter and fall back to the `-Q`
  rating. Only `kexalgorithms` and `warnweakcrypto` are kept.
- **Bounded runs.** Empty stdin and a 10-second timeout per run, built from
  the standard library. After a kill, commands `ssh` started (`Match exec`)
  are not waited for.
- **Client problems are INFO, not errors.** No `ssh`, unrecognised output,
  failed or timed-out runs. Unrecognised output is never printed.

### Keys
- **Exact key type names only.** Anything else is "unknown type" and never
  printed: it may be a host name or other private text.
- **No recursion; symlinked files followed, directories not.** `~/.ssh` is
  flat by convention; directory links risk loops. A broken `*.pub` link is
  reported, so a key that went missing is noticed.
- **Home from `$HOME`.** OpenSSH uses the user database, which would need
  `libc` or `unsafe`; the two almost always agree, and `--ssh-dir` covers
  the rest. A relative or empty `HOME` is rejected.

### Platforms
- **One `Os` value, chosen once.** Only `CURRENT_OS` depends on the build
  target; everything else takes an `Os`, so every platform's texts are
  tested on every machine. Other Unix systems use the Linux texts. Windows
  is not implemented.
- **macOS advice names Apple's default.** Apple's `/etc/ssh/crypto.conf`
  puts classical ECDH P-256 first; the explanation says so, and the fix is a
  line in `~/.ssh/config` (no sudo, survives updates), not editing system
  files.

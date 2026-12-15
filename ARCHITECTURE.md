# Architecture

localpq is a small, read-only Rust command-line tool. This document records
the design decisions that shape it.

## Shape

```
main.rs            arguments -> checks -> report -> exit code  (thin)
cli.rs             argument parsing
audit.rs           which directories to scan (default + --ssh-dir, de-duplicated)
ssh/scan.rs        one directory -> findings                    (file access)
ssh/pubkey.rs      public key line and key data parsing         (pure)
ssh/private_key.rs recognise a private key by its first line   (pure)
ssh/classify.rs    key type -> rating, message, explanation     (pure)
ssh/client.rs      run ssh -V / -Q / -G with a timeout          (runs ssh)
ssh/version.rs     parse the ssh -V line                        (pure)
ssh/effective_config.rs  keep two settings from ssh -G output   (pure)
ssh/capability.rs  parse ssh -Q lists, rate the client          (pure)
base64.rs          minimal decoder                              (pure)
finding.rs         Finding, Severity, exit-code rule            (pure)
report.rs          findings -> text                             (pure)
platform.rs        OS-specific knowledge (SSH dir, ssh program name)
```

## Decisions

- **Local, read-only, offline.** localpq inspects the user's own machine,
  never changes files and never opens network connections. Remote servers are
  out of scope; existing tools cover them.
- **Pure core, file access at the edges.** Parsing, rating and reporting work
  on strings and bytes and are unit-tested without touching the disk. Only
  `ssh/scan.rs`, `audit.rs` and `platform.rs` read the file system, and only
  `ssh/client.rs` runs another program.
- **Checks produce findings.** Every check returns `Finding`s (severity,
  subject, detail, message, explanation). Output and exit code derive from
  them, so new checks plug in without changing the report.
- **Exit code 1 only for ACTION.** Classical keys are WARN; nearly everyone
  has one, and a non-zero exit for them would make the code useless in
  scripts.
- **Ask the client, don't trust the version.** The OpenSSH rating comes from
  what `ssh` reports (`-Q kex`, `-Q key`, `-G`), because distributions
  backport changes; the `ssh -V` version is shown for information only. Only
  exact algorithm names count.
- **Rate what is used: the first method offered.** A server picks the first
  method in the client's list that it also supports, so key exchange is
  rated on the first method in `ssh -G`'s `kexalgorithms`. A classical
  method first is ACTION, like no post-quantum method at all. `ssh -Q`
  decides the advice (change `KexAlgorithms` or update OpenSSH). One finding,
  not "supported" and "used" side by side. If `-G` fails, the `-Q` list is
  rated and an INFO says the configuration was not checked.
- **`ssh -G` for one reserved host, without DNS.** It runs for
  `localpq.invalid` (RFC 2606), so it shows what applies to any host; per-host
  blocks are not evaluated, since that would need host names from the config.
  `-o CanonicalizeHostname=no -o CanonicalizePermittedCNAMEs=none` stop
  canonicalisation lookups; clients before 8.8 reject the second option and
  fall back to the `-Q` rating. Only `kexalgorithms` and `warnweakcrypto` are
  kept from the output.
- **`WarnWeakCrypto no` is WARN, always.** It hides servers without
  post-quantum key exchange, which make sessions classical whatever the
  client offers.
- **Exact key type names only.** Key files are rated and shown by exact
  OpenSSH type names; anything else is "unknown type" and never printed, as
  it may be a host name or other private text.
- **Every ML-KEM hybrid is OK.** With X25519 or with the NIST curves
  (FIPS-mode systems). Authorities differ on curves and sizes; localpq rates
  what OpenSSH offers and mentions such preferences in explanations, not in
  the rating.
- **sntrup761 first is WARN.** It protects sessions that use it, but it is
  not the ML-KEM standard recommended by NIST and EU guidance.
- **The `ssh` on `PATH`.** localpq checks the client the user actually runs.
  It runs it with empty stdin and a 10-second timeout per run, built from the
  standard library (`try_wait` polling, output read in threads). After a
  kill it does not wait for commands `ssh` started (`Match exec`).
- **Client problems are INFO, not errors.** No `ssh`, unrecognised `-V`
  output, failing or timed-out `-Q` / `-G` runs give an INFO finding, like a
  missing `~/.ssh`. Unrecognised output is never printed.
- **Client only.** The SSH server (`sshd`) needs its own check, usually with
  root rights; it is not part of the client check.
- **Report order: client first, then keys.** Key exchange is the more urgent
  risk. One column layout and one summary across both sections.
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
  scanning far more than intended. A broken `*.pub` link is reported, so a
  key that silently went missing is noticed; other broken links are ignored.
- **Messages short, explanations separate.** One line per finding by default;
  `--explain` adds plain-language advice with the exact fix command.

## Testing

- Unit tests next to each module; shared helpers in `src/test_support.rs`.
- Integration tests in `tests/cli.rs` run the real binary with `HOME` and
  `PATH` pointed at temporary directories, so they never touch the
  developer's own keys or run the real `ssh`. A fake `ssh` is a small shell
  script; these tests are Unix only.
- Tests that write a script and start processes take turns (a lock), because
  running a just-written file while another thread starts a process can fail
  with "Text file busy".
- One opt-in smoke test (`just smoke`, also run in CI) runs the real `ssh` and
  only checks that its output, including `ssh -G`, is recognised (needs
  OpenSSH 8.8 or newer).
- Two slow tests that wait for the timeout are ignored by default
  (`just timeout`, also run in CI).
- All test keys are synthetic: made-up bytes laid out like real key data.

# Security

The current security posture of localpq: what is in place, which risks are
accepted and why, and what is still to do.

## Security features

- **Read-only.** localpq never writes, moves or changes files.
- **No network access.** Everything happens on the local machine. The only
  program localpq runs is `ssh`, with `-V`, `-Q kex`, `-Q key` and
  `-G localpq.invalid`: no connection, no keys involved. The only host
  named is the reserved `localpq.invalid` (RFC 2606).
- **`ssh -G` makes no DNS lookups.** A configuration with hostname
  canonicalisation (`CanonicalizeHostname`, `CanonicalDomains`,
  `CanonicalizePermittedCNAMEs`) would make `-G` look up names such as
  `localpq.invalid.<domain>`: traffic leaving the machine, and possibly a
  wildcard answer that changes which settings apply. localpq always passes
  `-o CanonicalizeHostname=no -o CanonicalizePermittedCNAMEs=none`, which
  override the configuration files (tested: exact arguments).
- **`ssh` cannot wait for input.** Its stdin is empty (`/dev/null`) (tested).
- **`ssh` cannot hang localpq.** Each run is killed after 10 seconds and
  counts as "not checked". Output is read while it runs, so a full pipe
  cannot block it; after a kill, localpq does not wait for commands `ssh`
  may have started (they keep running until they finish on their own)
  (tested; the slow tests run with `just timeout`).
- **`ssh` output is not echoed blindly.** Unrecognised `-V` output is never
  printed; the distribution suffix of the version is shown only if it
  consists of plain characters (tested). `-Q` names are only compared, never
  printed. From `-G`, `--explain` may name the classical method offered
  first, but only if it consists of plain algorithm-name characters and is
  at most 64 characters long; otherwise it says "a classical method"
  (tested). Every other method name in the texts comes from localpq itself.
- **Query results are trusted only on success.** A `-Q` or `-G` command that
  exits with an error counts as "not checked", whatever it printed (tested).
- **Only two settings are kept from `ssh -G`.** Its output also holds user
  names, host names, identity file paths and proxy commands. localpq keeps
  only `kexalgorithms` and `warnweakcrypto`; the rest is dropped while
  parsing and never reaches the report, including `--explain` (tested end
  to end).
- **Private keys are not read.** A private key with a matching `.pub` file is
  never opened (tested: a readable private key next to its `.pub` produces
  no finding of its own, which opening it would). For a file without a
  `.pub`, at most 64 bytes are read to look for a private key marker; only a
  yes/no answer is kept (tested: a marker line longer than 64 bytes is not
  recognised).
- **Key comments are dropped** when parsing and never appear in output,
  including `--explain` (tested).
- **Only recognised key types are shown.** The key type is printed only if
  it is an exact OpenSSH name localpq knows; anything else shows as
  "unknown type", so a `known_hosts` or `authorized_keys` line saved as a
  `.pub` file does not reveal its host name or options (tested).
- **`.pub` files are read only up to 64 KiB.** A larger file gives an INFO
  finding "too large" and is not read further, so a huge file in a scanned
  directory cannot make localpq use much memory (tested at and over the
  limit).
- **Special files are skipped.** Sockets and named pipes in a scanned
  directory are not opened (opening a pipe could hang). Tested with a socket;
  pipes take the same path but cannot be created without extra code.
- **No recursion; symlinked directories are not followed.** Prevents loops
  and accidental scans of large trees.
- **Broken `*.pub` links are reported, not hidden.** A link that points
  nowhere (or loops) gives an INFO finding "broken link"; where it points is
  not shown, as the path may be private. A private key next to a broken
  `.pub` link is still treated as half of a pair and not opened (tested).
- **Defensive parsing.** Key data lengths are checked against the available
  bytes, so malformed or hostile files produce a "not assessed" finding, not
  a crash.
- **Zero dependencies.** No third-party code in the build.
- **Locked-down CI.** The GitHub Actions workflow has a read-only token, does
  not keep git credentials after checkout, pins the one third-party action
  (`actions/checkout`) to a commit hash, and builds with `--locked`.

## Accepted risks

- **Lenient base64 decoding.** Unused trailing bits before `=` padding are
  ignored (`Zh==` decodes like `Zg==`). Harmless: decoded data is only used to
  read key metadata (RSA key size), never for cryptographic operations.
- **Race between listing and opening.** A file replaced by a named pipe right
  after the directory listing could make localpq hang. Requires write access
  to the scanned directory; very unlikely.
- **`ssh` is taken from `PATH`.** A different program named `ssh` earlier on
  `PATH` would be run and rated instead. Whoever can change the user's `PATH`
  already controls what runs when the user types `ssh`, so localpq adds no
  new exposure; checking the user's actual client is the point. On macOS,
  other programs may use Apple's `/usr/bin/ssh` instead; explanations say
  so, and the README shows how to check it.
- **`$HOME` is trusted** to locate `~/.ssh`. A manipulated `HOME` only changes
  which directory is read; nothing is written.
- **`ssh -G` runs `Match exec` commands.** Evaluating the configuration runs
  any `Match exec` commands in it, as every `ssh` call does; such a command
  could, for example, test a network connection. localpq itself connects
  nowhere. They are the user's own (or the system's) configured commands;
  skipping `-G` when a configuration contains `exec` would mean reading
  ssh configurations, `Include`s and all, ourselves, which is complex and
  unreliable. A `Match exec` command still running when its `ssh` is killed
  by the timeout keeps running until it finishes.
- **Settings for specific hosts are not checked.** `-G` runs only for
  `localpq.invalid`, so a `Host` or `Match` block for a particular server
  (for example `Host oldbox` with a classical-only `KexAlgorithms`) is not
  seen. Checking them would need host names from the configuration, which
  would then appear in, or have to be hidden from, the report. Not planned.
- **No configuration check before OpenSSH 8.8.** Those clients do not know
  `CanonicalizePermittedCNAMEs=none`, so `-G` fails and localpq rates only
  what the client supports, with an INFO "configuration not checked". Running
  `-G` without that option could make DNS lookups; an opt-in flag for it was
  rejected (small gain: none of these clients has ML-KEM).

## To do

- The SSH server (`sshd`) is not checked: its post-quantum support and its
  `WarnWeakCrypto` setting.
- Keep the pinned `actions/checkout` commit up to date (manually or with an
  update bot).
- Parse `#` comment lines and `authorized_keys` options before checking
  `authorized_keys`.

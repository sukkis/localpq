# Security

The current security posture of localpq: what is in place, which risks are
accepted and why, and what is still to do.

## Security features

- **Read-only.** localpq never writes, moves or changes files.
- **No network access.** Everything happens on the local machine. The only
  program localpq runs is `ssh`, with `-V`, `-Q kex` and `-Q key`: no host,
  no connection, no keys involved.
- **`ssh` cannot wait for input.** Its stdin is empty (`/dev/null`) (tested).
- **`ssh` cannot hang localpq.** Each run is killed after 10 seconds and
  counts as "not checked". Output is read while it runs, so a full pipe
  cannot block it; after a kill, localpq does not wait for commands `ssh`
  may have started (they keep running until they finish on their own)
  (tested; the slow tests run with `just timeout`).
- **`ssh` output is not echoed blindly.** Unrecognised `-V` output is never
  printed; the distribution suffix of the version is shown only if it
  consists of plain characters (tested). `-Q` names are only compared, never
  printed.
- **Query results are trusted only on success.** A `-Q` command that exits
  with an error counts as "not checked", whatever it printed (tested).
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
- **`.pub` files are read whole**, with no size limit. Only the user's own or
  explicitly named directories are scanned, so an attacker would already
  need write access there.
- **Race between listing and opening.** A file replaced by a named pipe right
  after the directory listing could make localpq hang. Requires write access
  to the scanned directory; very unlikely.
- **`ssh` is taken from `PATH`.** A different program named `ssh` earlier on
  `PATH` would be run and rated instead. Whoever can change the user's `PATH`
  already controls what runs when the user types `ssh`, so localpq adds no
  new exposure; checking the user's actual client is the point.
- **`$HOME` is trusted** to locate `~/.ssh`. A manipulated `HOME` only changes
  which directory is read; nothing is written.

## To do

- The SSH server (`sshd`) is not checked: its post-quantum support and its
  `WarnWeakCrypto` setting.
- Check what the client configuration actually uses (`ssh -G`), not only
  what the client supports.
- Keep the pinned `actions/checkout` commit up to date (manually or with an
  update bot).
- Parse `#` comment lines and `authorized_keys` options before checking
  `authorized_keys`.

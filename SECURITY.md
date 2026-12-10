# Security

The current security posture of localpq: what is in place, which risks are
accepted and why, and what is still to do.

## Security features

- **Read-only.** localpq never writes, moves or changes files.
- **No network access.** Everything happens on the local machine.
- **Private keys are not read.** A private key with a matching `.pub` file is
  never opened (tested: a readable private key next to its `.pub` produces
  no finding of its own, which opening it would). For a file without a
  `.pub`, at most 64 bytes are read to look for a private key marker; only a
  yes/no answer is kept (tested: a marker line longer than 64 bytes is not
  recognised).
- **Key comments are dropped** when parsing and never appear in output,
  including `--explain` (tested).
- **Special files are skipped.** Sockets and named pipes in a scanned
  directory are not opened (opening a pipe could hang). Tested with a socket;
  pipes take the same path but cannot be created without extra code.
- **No recursion; symlinked directories are not followed.** Prevents loops
  and accidental scans of large trees.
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
- **`$HOME` is trusted** to locate `~/.ssh`. A manipulated `HOME` only changes
  which directory is read; nothing is written.

## To do

- Cap the size of `.pub` files read (e.g. 64 KiB).
- Report broken symlinks named `*.pub` instead of skipping them silently.
- Show only recognised key types in the output. Today the key type field is
  printed as written, so a `known_hosts` line pasted into a `.pub` file would
  show its hostname.
- Keep the pinned `actions/checkout` commit up to date (manually or with an
  update bot).
- Parse `#` comment lines and `authorized_keys` options before checking
  `authorized_keys`.

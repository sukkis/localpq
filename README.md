# localpq

**Is my SSH safe against quantum computers, and do I need to do anything?**
localpq checks your computer and answers both in plain language: what is
already safe, what is safe today but not against a future quantum computer,
and what to change, in order of urgency.

It checks your **OpenSSH client** (`ssh`) and your **SSH keys**, on
**Linux** and **macOS**. It only reads and reports: it changes nothing,
connects nowhere and never reads your private keys.

## What to do

1. [Install](#install) localpq, then run it:
   ```
   localpq
   ```
2. Look at the rating at the start of each line:
   - **ACTION**: fix this now. Run `localpq --explain`: it says what the
     problem is and gives the exact command or line to fix it.
   - **WARN**: fine today, but not against a future quantum computer. Plan
     the change; there is no rush.
   - **INFO** and **OK**: nothing to do.
3. After a fix, run `localpq` again to check it worked.

## What you see

```
$ localpq
localpq - post-quantum readiness check

OpenSSH client
    WARN    key exchange    OpenSSH 9.6p1     post-quantum, but not the ML-KEM standard
    INFO    keys            OpenSSH 9.6p1     no post-quantum keys (needs OpenSSH 10.6+)

SSH keys
  /home/user/.ssh
    WARN    id_ed25519.pub  ssh-ed25519       classical key, not quantum-safe
    ACTION  old_rsa.pub     ssh-rsa 2048 bit  weak RSA key, replace

Summary: ACTION 1, WARN 2, INFO 1, OK 0
Run with --explain for what each finding means and how to fix it.
```

Each line shows the rating, what was checked (part of your `ssh` program,
or a key file), the version or kind of key, and a short message. Here the
old RSA key should be replaced now; the rest can wait for an update.

### Typical results

| Your setup | What localpq says | What to do |
|---|---|---|
| macOS as Apple ships it | ACTION for key exchange: post-quantum available, but a classical method is used first | Add the one line `localpq --explain` shows to `~/.ssh/config` |
| Ubuntu 24.04, or another system with OpenSSH 9.x | WARN for key exchange: post-quantum, but an older method | Nothing urgent; a newer release of your system usually brings ML-KEM |
| Linux with OpenSSH 10 or newer, default settings | OK for key exchange | Nothing |
| An Ed25519, ECDSA or large RSA key | WARN: safe today, not quantum-safe | Keep using it; switch once your OpenSSH and your servers support post-quantum keys |
| An RSA key under 3072 bits, or a DSA key | ACTION: weak or obsolete | Make a new key (`--explain` shows how) |

## Why this matters

A large enough *quantum computer* could break most of today's public-key
cryptography. None exists yet, but attackers can record encrypted traffic
now and decrypt it later ("harvest now, decrypt later"). New
*post-quantum* algorithms resist quantum computers, and your software is
starting to support them. Nobody knows when such a computer will exist;
experts mostly expect one between about 2035 and 2040, possibly earlier.
The estimated size of the machine needed keeps shrinking, and a
breakthrough might not be made public. Recorded data is already at risk,
so the safe choice is to start now.

## What it checks

**Your `ssh` program.** Are the connections you make protected against
being recorded now and decrypted later? This is the urgent part. localpq
asks your `ssh` which methods it supports and which one your settings make
it try first, because that is the one servers use. It does this without
connecting anywhere (`ssh -V`, `ssh -Q kex`, `ssh -Q key`, `ssh -G`).

In detail, it rates:

- **Key exchange**, which protects your sessions. What counts is the method
  your `ssh` offers **first**: a server uses the first method in your list
  that it also supports.
  OK: ML-KEM first. WARN: the older post-quantum method sntrup761 first
  (protects your sessions, but is not the recommended standard).
  ACTION: a classical method first, even if post-quantum methods come later
  or are supported but switched off by your configuration (`--explain`
  shows the line to add), or no post-quantum key exchange at all.
- **Keys**: whether your `ssh` can create post-quantum keys (OK), or not
  yet (INFO, needs OpenSSH 10.6 or newer).
- **The post-quantum warning**: from OpenSSH 10.1, `ssh` warns when a
  connection does not use post-quantum key exchange, for example because the
  server does not support it. WARN if your configuration switches this
  warning off (`WarnWeakCrypto no`).

The rating uses what `ssh` reports, not just its version number, because
Linux distributions often add changes to older versions. If localpq cannot
read your configuration (always the case before OpenSSH 8.8), it rates what
your `ssh` supports and says the configuration was not checked (INFO).

localpq checks only your own `ssh`, not the servers you connect to.

**Your SSH keys** in `~/.ssh` (and any other directory you name), the keys
that prove who you are when you log in. Each key is rated:

| Rating | Meaning | Example |
|---|---|---|
| **OK** | Already post-quantum ready. | an `ssh-mldsa44-ed25519` key |
| **INFO** | Worth knowing; nothing to fix. | a file localpq could not assess |
| **WARN** | Safe today, but not against a future quantum computer. Less urgent than key exchange, but plan the change now. | an Ed25519 key |
| **ACTION** | You should replace this now. | an old DSA key, a weak RSA key |

localpq only **reads** files and only **reports**. It never changes anything,
never connects to the network, and never reads your private keys (see
[Privacy](#privacy)).

### What authorities advise

Security authorities advise starting the move to post-quantum cryptography
now:

- **European Union:** the EU's list of agreed cryptographic mechanisms
  (ECCG, version 3.0, December 2026) recommends post-quantum algorithms,
  always combined with a classical one ("hybrid"), and warns explicitly
  about harvest now, decrypt later. It builds on guidance from, among
  others, Germany's BSI and France's ANSSI.
- **Finland:** the National Cyber Security Centre Finland (NCSC-FI,
  Traficom) calls harvest now, decrypt later an acute threat and follows
  the EU's roadmap and the international standards (ML-KEM, ML-DSA).
- **United States:** in December 2026 the NSA advised an immediate
  transition to post-quantum cryptography; major technology companies
  publicly backed that advice.
- **Your own country:** check your national cybersecurity agency's advice
  as well.

[SOURCES.md](SOURCES.md) lists the guidance behind localpq's ratings, with
links, and explains what localpq does where authorities disagree.

## Install

You need Rust (`cargo`), for example from <https://rustup.rs>. On macOS,
Rust also needs Apple's Command Line Tools; if they are not installed yet,
run `xcode-select --install`. Then, from the project directory:

```
cargo install --path .
```

## Use

```
localpq                              # check ~/.ssh
localpq --ssh-dir /path/to/keys      # also check another directory
localpq --explain                    # explain each finding and how to fix it
localpq --help
```

`--ssh-dir` can be given several times. `~/.ssh` is always checked as well.

### Updating OpenSSH

**Linux.** Distributions usually keep one OpenSSH version for a whole
release and only add security fixes. Installing updates may therefore not
bring a newer OpenSSH; a newer release of your operating system usually
does. For example, Ubuntu 24.04 ships OpenSSH 9.6, which has sntrup761 but
not ML-KEM.

**macOS.** Apple's `ssh` is updated with macOS, so install macOS updates.
Homebrew's `openssh` is an alternative: often newer, but another source to
trust, and only programs that use it benefit, not macOS's own tools.

On macOS you may not need an update at all. Apple's `ssh` supports ML-KEM,
but Apple's own configuration (`/etc/ssh/crypto.conf`) puts the classical
`ecdh-sha2-nistp256` first, so your sessions are classical and localpq
reports ACTION. `localpq --explain` shows the line to add to your own
`~/.ssh/config`; it takes precedence over Apple's file, needs no
administrator rights, and is not undone by macOS updates.

If you installed OpenSSH with Homebrew, localpq checks the `ssh` found
first on your `PATH`, usually Homebrew's. macOS's own tools and some apps
use Apple's `/usr/bin/ssh`. To check that one too, run
`PATH=/usr/bin ~/.cargo/bin/localpq`.

### Exit codes

For use in scripts:

| Code | Meaning |
|---|---|
| 0 | Nothing you must do (only OK, INFO or WARN). |
| 1 | At least one ACTION. |
| 2 | Error, e.g. a directory given with `--ssh-dir` cannot be read. |

## Privacy

- **Private keys are never read.** When a key has its `.pub` file next to it,
  localpq reads only the `.pub` file. For a file without a `.pub`, it reads
  at most the first 64 bytes, only to see whether it is a private key, and
  keeps nothing but that yes/no answer.
- **Key comments are never shown.** Public keys often end with a comment like
  `user@host`; localpq drops it.
- **Only known key types are shown.** Anything else in a `.pub` file (for
  example a host name from a copied `known_hosts` line) shows as
  "unknown type".
- **Nothing leaves your computer.** No network access at all. localpq runs
  `ssh` only to ask for its version, supported methods and configuration. It
  makes no connection, and the only host it names is `localpq.invalid`, a
  reserved name, with DNS lookups switched off. From your configuration it
  keeps only the key exchange order and the `WarnWeakCrypto` setting;
  user names, host names, paths and commands are never shown.
- **Your ssh configuration is evaluated as `ssh` would.** Reading it with
  `ssh -G` runs any `Match exec` commands in it, as every `ssh` call does.

## Limitations

- Linux and macOS only (Windows is planned).
- Your configuration is checked for what applies to any host. Settings in
  `Host` or `Match` blocks for specific servers are not checked.
- With OpenSSH older than 8.8, your configuration is not checked (localpq
  needs an option those versions do not have to prevent DNS lookups); only
  what your `ssh` supports is rated.
- The SSH server (`sshd`) is not checked.
- Only the `ssh` found on your `PATH` is checked. SSH used through other
  programs is not. On macOS, those may use Apple's `/usr/bin/ssh` (see
  [Updating OpenSSH](#updating-openssh)).
- Only the first key in a `.pub` file is checked. `authorized_keys` is not
  checked yet.
- `~/.ssh` is found through the `HOME` environment variable. If yours is
  unusual, name the directory with `--ssh-dir`.

## Glossary

### Algorithms you may see in your report

What each one is used for, whether it is safe today and against a future
quantum computer, and how localpq rates it.

| Name in the report | Used for | Status today | localpq |
|---|---|---|---|
| `mlkem768x25519-sha256` | key exchange | **Quantum-safe.** Hybrid of ML-KEM and X25519. ML-KEM is the recommended standard in the US (NIST) and the EU (ECCG). | OK |
| `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | key exchange | **Quantum-safe.** Hybrids of ML-KEM with the NIST curves P-256 or P-384, used for example on systems in FIPS mode such as Red Hat Enterprise Linux. | OK |
| `sntrup761x25519-sha512` | key exchange | **Quantum-safe, but not a recommended standard.** Hybrid of sntrup761 and X25519. Protects sessions that use it (offered first from OpenSSH 9.0; 8.9 offers classical methods first); not on the NIST or EU lists. Move to ML-KEM when you can. | WARN if offered first |
| `curve25519-sha256`, `ecdh-sha2-…` | key exchange | **Safe today, not quantum-safe.** Recorded sessions could be decrypted once a large quantum computer exists. | ACTION if offered first |
| `ssh-mldsa44-ed25519` | login key | **Quantum-safe.** Hybrid of ML-DSA and Ed25519. ML-DSA is recommended by NIST and the EU; some European agencies prefer larger ML-DSA sizes than the "44" OpenSSH uses. The best option OpenSSH offers today. | OK |
| `ssh-ed25519` | login key | **Safe today, not quantum-safe.** Less urgent than key exchange (an attacker would need a quantum computer at the moment you log in), but plan the change now: your servers need upgrading too, and a breakthrough may not be announced. | WARN |
| `ecdsa-sha2-…` | login key | **Safe today, not quantum-safe.** As Ed25519. | WARN |
| `ssh-rsa`, 3072 bits or more | login key | **Safe today, not quantum-safe.** As Ed25519. | WARN |
| `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-…` | login key on a hardware security key | **Safe today, not quantum-safe.** Needs support in the device to change. | WARN |
| `ssh-rsa`, under 3072 bits | login key | **Weak even today.** Replace it. | ACTION |
| `ssh-dss` (DSA) | login key | **Obsolete.** Removed from OpenSSH 10.0; no longer works. | ACTION |
| `ssh-mldsa44-ed25519@openssh.com` | login key | **Experimental format** of OpenSSH 10.4 and 10.5; works only there, not from 10.6 on. Create a new key once your OpenSSH is 10.6 or newer. | WARN |

In short: **"quantum-safe"** means protected even against a future quantum
computer; **"safe today, not quantum-safe"** means fine against today's
computers, but not against a large quantum computer; **"weak"** or
**"obsolete"** means replace it now.

### Terms

**Asymmetric (public-key) cryptography** — Cryptography with a key pair: a
*private key* you keep secret and a *public key* you can share. SSH uses it
to agree on a secret for each connection (key exchange) and to prove who you
are (login keys). This is the kind of cryptography a quantum computer could
break.

**Classical cryptography** — The algorithms in use before post-quantum ones:
RSA, DSA, ECDSA, Ed25519, X25519. They are secure against today's computers
(if large enough keys are used), but a large enough quantum computer could
break them. A "classical key" is a key made with one of them. Elliptic-curve
keys (Ed25519, ECDSA) are no safer than RSA against a quantum computer;
current estimates make them easier to break.

**Quantum computer** — A new kind of computer that, once large enough, could
break classical public-key cryptography. None of that size exists yet, and
nobody knows for certain when one will.

**Harvest now, decrypt later** — Recording encrypted traffic today in order
to decrypt it once a quantum computer exists. It threatens anything that must
stay secret for years, which is why key exchange is the urgent part.

**Post-quantum cryptography (PQC)** — Algorithms designed to stay secure even
against quantum computers. The first standards were published by the US
National Institute of Standards and Technology (NIST) in 2024 (ML-KEM,
ML-DSA, SLH-DSA). The EU list (ECCG) recommends them too, and also
FrodoKEM. They are newer and less studied than classical algorithms, which
is why they are combined with one ("hybrid").

**Hybrid** — Combining a classical and a post-quantum algorithm, so the result
stays secure as long as *either* one holds. The EU list requires this for key
exchange. All of OpenSSH's post-quantum options are hybrids.

**Key exchange** — How the two ends of a connection agree on a secret that
encrypts it. Protects what you send and receive. This is what harvest now,
decrypt later attacks target, which makes it the most urgent part to make
quantum-safe. You do not create anything for it; your `ssh` program and the
server choose the method: the first one in your `ssh`'s list that the server
also supports. The list comes from your OpenSSH version, and can be changed
with `KexAlgorithms` in your ssh configuration.

**Login key (SSH key)** — Your SSH key pair, used to prove who you are when
you log in. The private key usually lives in `~/.ssh/id_<type>`, the public
key next to it in `~/.ssh/id_<type>.pub`. A quantum computer would only help
an attacker who has it at the moment you log in, so replacing classical
login keys is less urgent than key exchange.

**`.pub` file** — The public half of an SSH key. Safe to share; this is what
localpq reads.

**ML-KEM** — Post-quantum key exchange, standardised by NIST (FIPS 203) and
recommended by the EU list. In OpenSSH: `mlkem768x25519-sha256`, available
from version 9.9 and the default since 10.0. Systems in FIPS mode may offer
`mlkem768nistp256-sha256` or `mlkem1024nistp384-sha384` instead, which
combine ML-KEM with NIST curves. *Status: quantum-safe.*

**sntrup761** — An earlier post-quantum key exchange method (Streamlined NTRU
Prime), combined in OpenSSH with X25519 and its default from version 9.0 to
9.9. *Status: quantum-safe as far as known, but not a recommended standard
in the US or the EU.*

**X25519** — A classical key exchange method, the usual default before
post-quantum methods. Inside OpenSSH's hybrids it adds classical protection.
*Status alone: safe today, not quantum-safe.*

**ML-DSA** — Post-quantum signatures (for login keys), standardised by NIST
(FIPS 204) and recommended by the EU list. Some European agencies, and the
EU list, prefer the larger sizes ML-DSA-65 and ML-DSA-87. *Status:
quantum-safe.*

**`ssh-mldsa44-ed25519`** — OpenSSH's post-quantum login key type, combining
ML-DSA-44 with Ed25519. Available from OpenSSH 10.6; the servers you log in
to need 10.6 or newer too. Many do not yet, including GitHub and most
current distributions, so keep a classical key for those. Create one with
`ssh-keygen -t mldsa44-ed25519`.
*Status: quantum-safe.*

**Ed25519** — A modern classical signature algorithm; the usual default for
new SSH login keys. *Status: safe today, not quantum-safe. Keep using it
until your OpenSSH and your servers support `ssh-mldsa44-ed25519`.*

**ECDSA** — A classical signature algorithm based on elliptic curves (key
types starting with `ecdsa-sha2-`). *Status: safe today, not quantum-safe.*

**RSA** — An older classical algorithm. Its strength depends on key size.
*Status: 3072 bits or more is safe today, not quantum-safe; under 3072 bits
is weak even today.*

**DSA** — An obsolete classical algorithm. *Status: obsolete; removed from
OpenSSH 10.0, keys of this type no longer work.*

**Hardware (FIDO) key** — A login key stored on a physical security key (key
types starting with `sk-`). *Status: safe today, not quantum-safe;* a
post-quantum version needs support in the device.

**Certificate** — An SSH key signed by a certificate authority, used in some
organisations instead of plain keys. Files end in `-cert.pub`. Its status is
that of the key inside it.

**ssh configuration** — The files that set how your `ssh` behaves:
`~/.ssh/config` for you, `/etc/ssh/ssh_config` for everyone, and files they
include. `ssh -G` prints the settings they add up to.

**`WarnWeakCrypto`** — An `ssh` setting (OpenSSH 10.1 and newer) that makes
`ssh` warn when a connection does not use post-quantum key exchange. On by
default; localpq warns if it is switched off.

**Homebrew** — A popular package manager for macOS. Its `openssh` package
installs a newer OpenSSH alongside Apple's.

**SSH** — "Secure Shell", the standard way to log in to other computers and
servers securely, also used by tools like git.

**OpenSSH** — The SSH software used on almost all Linux and macOS systems.
Its version looks like `9.6p1`; distributions add their own patch level, as
in `9.6p1 Ubuntu-3ubuntu13.20`.

**NIST** — The US National Institute of Standards and Technology. Published
the first post-quantum standards in 2024.

**ECCG** — The European Cybersecurity Certification Group, which advises the
EU on security certification and publishes the EU's list of agreed
cryptographic mechanisms. Supported by ENISA, the EU Agency for
Cybersecurity.

**BSI, ANSSI** — The national cybersecurity agencies of Germany and France.
Their cryptography guidance is among the sources of the EU list.

**NCSC-FI (Kyberturvallisuuskeskus)** — The National Cyber Security Centre
Finland, part of the Finnish Transport and Communications Agency Traficom.
Publishes Finnish guidance on the move to quantum-safe cryptography.

**`PATH`** — The list of directories your system searches when you type a
command such as `ssh`. localpq checks the same `ssh` you would run.

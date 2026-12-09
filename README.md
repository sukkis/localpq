# localpq

**Is my computer ready for post-quantum cryptography?** localpq looks at the
cryptography on your own computer and tells you, in plain language, whether
you need to do anything.

The first version checks your **SSH keys** on **Linux**.

## Why this matters

Most of today's encryption relies on math problems that a large enough
*quantum computer* could solve. No such computer exists yet, but attackers
can already record encrypted traffic now and decrypt it later ("harvest now,
decrypt later"). New, *post-quantum* algorithms are designed to resist
quantum computers, and the software you use is starting to support them.

In December 2026 the US National Security Agency advised an immediate move to
post-quantum cryptography, and major technology companies (among them Amazon,
Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle)
publicly backed that advice. There is no reason to panic, but there is good
reason to start. localpq helps you see where you stand.

## What it does

localpq looks at the SSH keys in `~/.ssh` (and any other directory you name)
and rates each one:

| Rating | Meaning | Example |
|---|---|---|
| **OK** | Already post-quantum ready. | an `ssh-mldsa44-ed25519` key |
| **INFO** | Worth knowing; nothing to fix. | a file localpq could not assess |
| **WARN** | Safe today, but not against a future quantum computer. Not urgent. | an Ed25519 key |
| **ACTION** | You should replace this now. | an old DSA key, a weak RSA key |

localpq only **reads** files and only **reports**. It never changes anything,
never connects to the network, and never reads your private keys (see
[Privacy](#privacy)).

## Install

You need Rust (`cargo`). From the project directory:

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

### Example

```
$ localpq
localpq - post-quantum readiness check

SSH keys
  /home/user/.ssh
    WARN    id_ed25519.pub  ssh-ed25519       classical key, not quantum-safe
    ACTION  old_rsa.pub     ssh-rsa 2048 bit  weak RSA key, replace

Summary: ACTION 1, WARN 1, INFO 0, OK 0
Run with --explain for what each finding means and how to fix it.
```

Each line shows the rating, the file, the kind of key and a short message.
Run `localpq --explain` to get, below each line, what it means and the exact
command to fix it.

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
- **Nothing leaves your computer.** No network access at all.

## Limitations

- Linux only for now (macOS and Windows are planned).
- Only SSH keys are checked so far. Planned next: your OpenSSH version and
  your SSH configuration (key exchange settings).
- Only the first key in a `.pub` file is checked. `authorized_keys` is not
  checked yet.
- `~/.ssh` is found through the `HOME` environment variable. If yours is
  unusual, name the directory with `--ssh-dir`.

## Glossary

**Asymmetric (public-key) cryptography** — Cryptography with a key pair: a
*private key* you keep secret and a *public key* you can share. SSH uses it
to prove who you are without sending a password.

**SSH** — "Secure Shell", the standard way to log in to other computers and
servers securely, also used by tools like git.

**SSH key** — Your SSH key pair. The private key usually lives in
`~/.ssh/id_<type>`, the public key next to it in `~/.ssh/id_<type>.pub`.

**`.pub` file** — The public half of an SSH key. Safe to share; this is what
localpq reads.

**Quantum computer** — A new kind of computer that, once large enough, could
break the math behind today's public-key cryptography (RSA, DSA, ECDSA,
Ed25519). None of that size exists yet.

**Post-quantum cryptography (PQC)** — New algorithms designed to stay secure
even against quantum computers. Standardised by NIST in 2024.

**Classical key** — A key using pre-quantum algorithms (RSA, ECDSA, Ed25519).
Secure today, but not against a future quantum computer.

**Hybrid** — Combining a classical and a post-quantum algorithm, so the result
is secure as long as *either* holds. OpenSSH's post-quantum options are
hybrids.

**Ed25519** — A modern, fast classical signature algorithm; the usual default
for new SSH keys today.

**RSA** — An older classical algorithm. Its strength depends on key size;
under 3072 bits is considered weak even today.

**DSA** — An obsolete algorithm. Removed from OpenSSH in version 10.0; keys of
this type no longer work.

**ECDSA** — A classical algorithm based on elliptic curves (key types starting
with `ecdsa-sha2-`).

**ML-DSA** — The NIST standard post-quantum *signature* algorithm (FIPS 204).

**`ssh-mldsa44-ed25519`** — OpenSSH's hybrid post-quantum key type, combining
ML-DSA-44 with Ed25519. Available from OpenSSH 10.6. Create one with
`ssh-keygen -t mldsa44-ed25519`.

**ML-KEM** — The NIST standard post-quantum *key exchange* algorithm
(FIPS 203). OpenSSH uses it by default since version 10.0 to protect the
connection itself.

**Key exchange** — How the two ends of a connection agree on a secret to
encrypt it. This is what "harvest now, decrypt later" attacks target, which
makes it the most urgent part to make post-quantum.

**Hardware (FIDO) key** — A key stored on a physical security key (key types
starting with `sk-`). Still classical; a post-quantum version needs support
in the device.

**Certificate** — An SSH key signed by a certificate authority, used in some
organisations instead of plain keys. Files end in `-cert.pub`.

**OpenSSH** — The SSH software used on almost all Linux and macOS systems.

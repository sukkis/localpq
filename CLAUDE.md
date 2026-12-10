# CLAUDE.md — localpq

Project-specific instructions for AI assistants. General coding standards
(TDD, git workflow, dependency discipline, security rules) come from the
user-level instructions and are not repeated here.

## What this project is
`localpq` is a Rust command-line tool that audits the **local machine** for
post-quantum readiness, starting with OpenSSH on Linux. It reports findings and
suggests actions; it never changes the system.

## Hard rules
- **Local only.** The tool makes no network connections and never probes
  remote hosts.
- **No private key material.** The tool reads only public key data (`*.pub`,
  `authorized_keys`, `known_hosts`). It never opens or parses private key files;
  a private key without a matching `.pub` is reported as skipped.
- **Read-only.** The tool never modifies keys, configs or any other files.
- **Privacy of output.** Hostnames and key comments from `known_hosts` /
  `authorized_keys` are not printed by default.

## Code and tests
- Examples, fixtures and test data are generic and synthetic: paths like
  `/home/user`, hosts like `example.com`, keys generated for tests. Never use
  data from the developer's own environment, including their real keys.
- Keep parsing logic pure (string in, result out) and free of OS specifics.
  OS-dependent behaviour (default paths, how to run `ssh`) lives in a separate
  platform module. Only Linux is implemented; keep macOS/Windows in mind.
- Checks return structured findings; output formatting is a separate layer.
- A step is done only when `cargo test`, `cargo clippy` and `cargo fmt --check`
  pass.

## Docs
Public docs live in the repo root:
- `README.md` — for users, written so a layperson understands why to use
  localpq, what it does, how to install and run it, and how to interpret its
  output. Ends with a glossary explaining the terminology used (key types,
  key exchange, post-quantum, etc.) in plain language.
- `ARCHITECTURE.md` — for a human architect: high-level decisions and design
  choices with short rationale. Keep it concise and current; describe where
  the design is, not how we got there. No exhaustive detail.
- `SECURITY.md` — current security posture, kept up to date continuously, in
  three brief sections: security features in place, accepted risks (with
  reasoning), and items to deal with later.
- `SOURCES.md` — the guidance behind the ratings: per authority the
  document, date, link and position; where authorities disagree and what
  localpq does about it. Update it when a rating or its basis changes, and
  at each review of the advice (note the review date at the top).

When a feature is finished, review all four and update them as needed before
the feature is considered done.

`docs/` (including `docs/research/` for source notes) is private and
gitignored. Never reference it from code, the public docs, commit messages or
PR descriptions.

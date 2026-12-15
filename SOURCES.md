# Sources

The guidance behind localpq's ratings and advice: which authorities say
what, where they disagree, and what localpq does about it.

Last reviewed: **December 2026**. The ratings are reviewed when major
guidance or OpenSSH changes. The links point to the publishers; documents
are sometimes moved or updated, so the dates below say which version was
read.

## In short

- **Every authority below recommends ML-KEM** (key exchange) and **ML-DSA**
  (signatures), the NIST standards from 2024.
- **Key exchange comes first.** Recorded traffic can be decrypted later
  ("harvest now, decrypt later"); login signatures can't be attacked
  retroactively.
- **Deadlines converge:** the most important systems by about 2030, the rest
  by 2035.
- **Nobody gives a firm date for a capable quantum computer.** Surveys and
  agencies mostly expect one between about 2035 and 2040, with a real chance
  earlier.
- **They differ on details:** whether to combine with a classical algorithm
  ("hybrid"), which sizes, which classical curves, and how urgent the tone
  is. See [Where authorities disagree](#where-authorities-disagree).

## How localpq rates, and why

| Situation | localpq | Basis |
|---|---|---|
| `ssh` offers an ML-KEM hybrid first (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) | OK | ML-KEM is recommended by all authorities below; the names are standardised in RFC 10042 |
| `ssh` offers `sntrup761x25519-sha512` first | WARN | Post-quantum, with no known weakness, and specified in RFC 9941. But no authority below recommends it; NIST did not standardise it |
| `ssh` offers a classical method first, or supports no post-quantum key exchange | ACTION | Unanimous: harvest now, decrypt later is a risk today. "First" because SSH uses the first method in the client's list that the server also supports (RFC 4253), so a post-quantum method later in the list is in practice not used |
| `WarnWeakCrypto` switched off | WARN | OpenSSH added this warning (10.1) because of harvest now, decrypt later; switching it off hides servers without post-quantum key exchange |
| `ssh-mldsa44-ed25519` key | OK, with a note | ML-DSA is standardised (FIPS 204); see the note on sizes below |
| Classical login keys (Ed25519, ECDSA, RSA ≥ 3072) | WARN | Not quantum-safe, but no retroactive risk; deadlines are 2030–2035; post-quantum keys are not yet accepted by many servers |
| RSA under 3072 bits, DSA | ACTION | 3072 bits is the minimum in BSI, ANSSI and NSA guidance; DSA is removed from OpenSSH |

## Where authorities disagree

**Hybrid or pure post-quantum.**
- Required by ECCG (EU), BSI (Germany) and ANSSI (France).
- Recommended by the EU roadmap, the Netherlands and Finland.
- An interim step for the UK NCSC and NIST.
- Not required by the NSA, which warns that hybrids add complexity.
- *localpq:* nothing to decide today. Every post-quantum option in OpenSSH
  is a hybrid.

**Sizes.**
- NIST accepts all ML-KEM and ML-DSA sizes; the UK recommends ML-KEM-768
  and ML-DSA-65.
- BSI and ECCG list ML-DSA-65 and -87 only. BSI excludes ML-KEM-512.
- The NSA requires ML-KEM-1024 and ML-DSA-87.
- *localpq:* rates what OpenSSH offers. OpenSSH's post-quantum key uses
  ML-DSA-44, the smallest standard size, and there is no larger option yet.
  So `ssh-mldsa44-ed25519` is OK, and the explanation says that some European
  agencies prefer larger sizes.

**Classical curves.**
- BSI's SSH guidance lists NIST curves only, not X25519/Ed25519. It does
  not call X25519 insecure.
- The NSA's suite uses P-384.
- The UK and ECCG recommend the X25519 hybrid for TLS.
- *localpq:* `mlkem768x25519-sha256` (OpenSSH's default) is OK, and so are
  the NIST-curve variants.

**Algorithms beyond the NIST standards.** BSI, ANSSI, ECCG and the
Netherlands also recommend FrodoKEM, and BSI and the Netherlands Classic
McEliece, for diversity. Neither is in OpenSSH, so localpq doesn't rate them.

**Tone after December 2026.**
- The NSA advises an "immediate" transition for US national security
  systems.
- The UK NCSC and ANSSI say their advice and timelines are unchanged.
- *localpq:* follows the shared deadlines and says the date of a quantum
  computer is unknown.

## Authorities

**European Union**
- NIS Cooperation Group, *A Coordinated Implementation Roadmap for the
  Transition to Post-Quantum Cryptography*, v1.1 (June 2025), and FAQ (April
  2026). High-risk systems by end of 2030, medium-risk by end of 2035; hybrid
  "wherever feasible and suitable".
  <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>
- ECCG, *Agreed Cryptographic Mechanisms*, v3.0 (December 2026). ML-KEM and
  FrodoKEM; ML-DSA, SLH-DSA, XMSS, LMS. Hybrid required for key
  establishment.
  <https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf>
- ENISA, *Post-Quantum Cryptography: Integration study* (October 2022).
  Background.
  <https://www.enisa.europa.eu/sites/default/files/publications/Post%20Quantum%20Cryptography-%20Integration%20Publication.pdf>

**Finland:** NCSC-FI (Traficom).
- Web guidance "Kvanttiturvallinen salaus ja PQC-siirtymä" (October 2026)
  and an executive summary (September 2026).
- Calls harvest now, decrypt later an acute threat and follows the EU
  roadmap and the international standards.
- <https://www.kyberturvallisuuskeskus.fi/fi/ohjeet-ja-oppaat/ohjeet-ja-oppaat-tietoturva-ammattilaisille-uusi/kvanttiturvallinen-salaus-ja-pqc-siirtyma>

**Germany:** BSI, TR-02102-1 *Cryptographic Mechanisms* and TR-02102-4
*SSH*, version 2026-01.
- Hybrid required. ML-KEM-768/1024, FrodoKEM, Classic McEliece; ML-DSA-65/87.
- Classical-only key exchange until end of 2031.
- <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf>
- <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.pdf>

**France:** ANSSI.
- *Transition post-quantique de SSHv2* (February 2026) describes OpenSSH's
  hybrids.
- ANSSI-PG-083 v3.00 (March 2026) sets the rules: hybrid required, ML-KEM
  and FrodoKEM.
- Position papers 2022 and 2023, and a notice of 4 December 2026 (no
  practical impact of that month's lattice research).
- <https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_ssh_v2.pdf>
- <https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf>

**Netherlands:** AIVD, CWI and TNO, *The PQC Migration Handbook*, 2nd
edition (December 2024); NCSC-NL news (December 2026).
- Hybrid for SSH, and algorithm diversity.
- <https://english.aivd.nl/documents/2024/12/3/the-pqc-migration-handbook>
- <https://www.ncsc.nl/nieuws/ga-aan-de-slag-met-de-migratie-naar-post-quantumcryptografie>

**United Kingdom:** NCSC.
- *Next steps in preparing for post-quantum cryptography* (v2.0, 2024).
- *PQC migration timelines* (March 2025): 2028, 2031, 2035.
- *Using TLS to protect data* (v1.2, October 2026).
- Statement on recent research (December 2026).
- ML-KEM-768 and ML-DSA-65 recommended; hybrid as an interim step.
- <https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography>
- <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>
- <https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data>
- <https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research>

**United States**
- NIST: FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA), August 2024; SP 800-227
  (key encapsulation guidance), September 2025; IR 8547 *Transition to
  Post-Quantum Cryptography Standards* (final, October 2026). Classical
  public-key algorithms deprecated after 2030 and disallowed after 2035.
  - <https://doi.org/10.6028/NIST.FIPS.203>
  - <https://doi.org/10.6028/NIST.FIPS.204>
  - <https://doi.org/10.6028/NIST.SP.800-227>
  - <https://csrc.nist.gov/pubs/ir/8547/final>
- NSA: *CNSA 2.0 and Quantum Computing FAQ* v2.2 (October 2026), and press
  release of 2 December 2026 advising an immediate transition for national
  security systems. ML-KEM-1024 and ML-DSA-87; hybrid not required.
  - <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>

## SSH protocol and OpenSSH

- **RFC 10042** (August 2026): ML-KEM hybrid key exchange for SSH
  (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`,
  `mlkem1024nistp384-sha384`). <https://www.rfc-editor.org/rfc/rfc10042>
- **RFC 9941** (April 2026): `sntrup761x25519-sha512`.
  <https://www.rfc-editor.org/rfc/rfc9941>
- **RFC 4253** (January 2006), section 7.1: the key exchange method is the
  first one in the client's list that the server also supports.
  <https://www.rfc-editor.org/rfc/rfc4253#section-7.1>
- **draft-ietf-sshm-composite-sigs** (work in progress): post-quantum
  signatures for SSH, including `ssh-mldsa44-ed25519`.
  <https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/>
- **Apple's ssh configuration on macOS** (read on macOS 27.2.1, December
  2026): `/etc/ssh/crypto.conf`, included for all hosts through
  `/etc/ssh/ssh_config.d/100-macos.conf`, sets
  `KexAlgorithms ^ecdh-sha2-nistp256` ("favoring higher-performance FIPS
  algorithms"). Apple's `ssh` itself has upstream's order, ML-KEM first.
  localpq's macOS explanation names this file; check it again with each
  major macOS release.
- **OpenSSH release notes:** ML-KEM from 9.9 and default from 10.0;
  warning on connections without post-quantum key exchange
  (`WarnWeakCrypto`) from 10.1; experimental ML-DSA keys in 10.4 and 10.5,
  the final format from 10.6.
  <https://www.openssh.com/releasenotes.html>, and the post-quantum overview
  <https://www.openssh.com/pq.html>

## Timing of the quantum threat

- Global Risk Institute and evolutionQ, *Quantum Threat Timeline Report
  2025*: expert estimates of 28–49% for breaking RSA-2048 within about 10
  years.
  <https://8928696.fs1.hubspotusercontent-na1.net/hubfs/8928696/evolutionQ_GRI-Quantum_Threat_Timeline_report-2025.pdf>
- BSI, *Status of quantum computer development*: likely within about 15
  years from 2025, possibly sooner.
  <https://www.bsi.bund.de/dok/study_status_quantum_computer>
- Cryptography Independent Review Group (CIRG), Statement 1 (November 2026):
  December 2026 lattice research has no practical impact on ML-KEM or ML-DSA;
  "choose the highest security level each application can support".
  <https://cirg.org/statements/1/>

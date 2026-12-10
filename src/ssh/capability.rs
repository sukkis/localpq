//! What the local OpenSSH client supports, as reported by `ssh -Q`, and how
//! that is rated.
//!
//! `ssh -Q kex` lists the supported key exchange methods and `ssh -Q key`
//! the supported key types, one name per line. These lists, not the version
//! number, decide the rating, because distributions backport changes.
//!
//! Key exchange:
//! - Ok: ML-KEM hybrid (`mlkem768x25519-sha256`, or the NIST-curve variants
//!   `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` from RFC 10042,
//!   which e.g. FIPS-mode systems offer).
//! - Warn: only the sntrup761 hybrid. Post-quantum, but not the ML-KEM
//!   standard that NIST and EU guidance recommend.
//! - Action: no post-quantum key exchange.
//!
//! Keys: Ok if `ssh-mldsa44-ed25519` is supported, otherwise Info (keys only
//! protect the login itself, so this is less urgent than key exchange).
//!
//! An empty list means the client could not be asked; that is Info, "not
//! checked". Only exact names count. This module is pure: it works on
//! strings only.

use crate::finding::{Finding, Severity};
use crate::ssh::version::OpenSshVersion;

/// ML-KEM hybrid key exchanges with the classical algorithm each combines
/// ML-KEM with. When several are supported, the first in this order is
/// named; the order implies no ranking.
const MLKEM_KEX_METHODS: [(&str, &str); 3] = [
    ("mlkem768x25519-sha256", "X25519"),
    ("mlkem768nistp256-sha256", "NIST curve P-256"),
    ("mlkem1024nistp384-sha384", "NIST curve P-384"),
];
/// sntrup761 has had an IANA name since OpenSSH 9.9; older clients only
/// know the `@openssh.com` one.
const SNTRUP_KEX_NAMES: [&str; 2] = [
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];
const MLDSA_KEY: &str = "ssh-mldsa44-ed25519";

const KEX_SUBJECT: &str = "key exchange";
const KEYS_SUBJECT: &str = "keys";
const CLIENT_SUBJECT: &str = "ssh client";

// --- Explanations (shown with --explain; written for non-experts) ----------

/// The part of the ML-KEM explanation after the method's name and its
/// classical partner.
const MLKEM_EXPLANATION: &str = "\
It protects your sessions against being recorded now and decrypted
later by a quantum computer. Nothing to do here.";

const SNTRUP_EXPLANATION: &str = "\
Your ssh client supports sntrup761x25519: a post-quantum method
combined with the classical X25519. Sessions that use it are protected
against being recorded now and decrypted later. OpenSSH 9.0 and newer
use it by default; OpenSSH 8.9 prefers classical methods unless
configured otherwise. sntrup761 is also not the standard that NIST
and EU guidance recommend: that is ML-KEM, available from OpenSSH 9.9
and the default since 10.0. Update OpenSSH when you can.";

const NO_POST_QUANTUM_KEX_EXPLANATION: &str = "\
Your ssh client supports no post-quantum key exchange. Someone who
records your SSH sessions today could decrypt them once a large
enough quantum computer exists. Update OpenSSH: version 9.9 or
newer supports ML-KEM, and since 10.0 it is the default.";

const UPGRADE_ADVICE: &str = "\
Distributions usually keep one OpenSSH version for a whole release
and only add security fixes, so installing updates may not be
enough: a newer release of your operating system usually brings a
newer OpenSSH. Third-party packages or building from source are
possible, but mean trusting another source for a security tool.";

const KEX_NOT_LISTED_EXPLANATION: &str = "\
'ssh -Q kex' gave no list of key exchange methods, so localpq could
not check them. Very old OpenSSH versions cannot answer this.";

const MLDSA_EXPLANATION: &str = "\
Your ssh client can create and use post-quantum keys
(ssh-mldsa44-ed25519). To create one:
  ssh-keygen -t mldsa44-ed25519
Servers you log in to need OpenSSH 10.6 or newer to accept it.
Many do not yet, including GitHub and the servers of most current
distributions, so keep a classical key for those.
It uses ML-DSA-44, the smallest standard size; some European
agencies prefer the larger ML-DSA-65 or ML-DSA-87, which OpenSSH
does not offer yet.";

const NO_MLDSA_EXPLANATION: &str = "\
Your ssh client cannot create post-quantum keys
(ssh-mldsa44-ed25519); that needs OpenSSH 10.6 or newer. Less
urgent than key exchange (keys protect the login, and an attacker
would need a quantum computer at the moment you log in), but plan
the change now: every server you log in to also needs OpenSSH 10.6
or newer, and a breakthrough may not be announced.";

const KEYS_NOT_LISTED_EXPLANATION: &str = "\
'ssh -Q key' gave no list of key types, so localpq could not check
whether post-quantum keys are supported.";

const NOT_FOUND_EXPLANATION: &str = "\
No ssh program was found on your PATH, so there is no OpenSSH
client to check. SSH used through other programs is not checked.";

const UNRECOGNISED_EXPLANATION: &str = "\
The ssh found on your PATH did not report an OpenSSH version that
localpq recognises, so it was not checked. It may be a different
SSH implementation or a wrapper script.";

/// The names in `ssh -Q` output, in order. Blank lines and surrounding
/// whitespace are ignored. The names are only compared, never printed.
pub fn parse_algorithm_list(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect()
}

/// Rate the client from its version (`ssh -V`), key exchange methods
/// (`ssh -Q kex`) and key types (`ssh -Q key`). Returns the key exchange
/// finding, then the keys finding.
pub fn rate_client(
    version: &OpenSshVersion,
    kex_methods: &[String],
    key_types: &[String],
) -> Vec<Finding> {
    vec![
        rate_key_exchange(version, kex_methods),
        rate_keys(version, key_types),
    ]
}

/// No `ssh` on `PATH`.
pub fn client_not_found() -> Finding {
    client_finding(
        "OpenSSH client not found, nothing to check",
        NOT_FOUND_EXPLANATION,
    )
}

/// `ssh -V` printed something that is not a recognised OpenSSH version.
/// The output itself is deliberately not passed in, so it is never shown.
pub fn unrecognised_version() -> Finding {
    client_finding(
        "unrecognised ssh version, not checked",
        UNRECOGNISED_EXPLANATION,
    )
}

fn rate_key_exchange(version: &OpenSshVersion, kex_methods: &[String]) -> Finding {
    let (severity, message, explanation) = if kex_methods.is_empty() {
        (
            Severity::Info,
            "could not list key exchanges, not checked",
            KEX_NOT_LISTED_EXPLANATION.to_string(),
        )
    } else if let Some((method, classical)) = MLKEM_KEX_METHODS
        .iter()
        .find(|(method, _)| contains(kex_methods, method))
    {
        (
            Severity::Ok,
            "post-quantum key exchange (ML-KEM)",
            format!(
                "Your ssh client supports {method}: the post-quantum\n\
                 standard ML-KEM combined with the classical {classical}.\n\
                 {MLKEM_EXPLANATION}"
            ),
        )
    } else if SNTRUP_KEX_NAMES
        .iter()
        .any(|name| contains(kex_methods, name))
    {
        (
            Severity::Warn,
            "post-quantum, but not the ML-KEM standard",
            format!("{SNTRUP_EXPLANATION}\n{UPGRADE_ADVICE}"),
        )
    } else {
        (
            Severity::Action,
            "no post-quantum key exchange",
            format!("{NO_POST_QUANTUM_KEX_EXPLANATION}\n{UPGRADE_ADVICE}"),
        )
    };
    rated_finding(version, severity, KEX_SUBJECT, message, &explanation)
}

fn rate_keys(version: &OpenSshVersion, key_types: &[String]) -> Finding {
    let (severity, message, explanation) = if key_types.is_empty() {
        (
            Severity::Info,
            "could not list key types, not checked",
            KEYS_NOT_LISTED_EXPLANATION,
        )
    } else if contains(key_types, MLDSA_KEY) {
        (
            Severity::Ok,
            "can create post-quantum keys",
            MLDSA_EXPLANATION,
        )
    } else {
        (
            Severity::Info,
            "no post-quantum keys (needs OpenSSH 10.6+)",
            NO_MLDSA_EXPLANATION,
        )
    };
    rated_finding(version, severity, KEYS_SUBJECT, message, explanation)
}

fn contains(names: &[String], wanted: &str) -> bool {
    names.iter().any(|name| name == wanted)
}

/// A finding about the client, starting its explanation with which client
/// was checked.
fn rated_finding(
    version: &OpenSshVersion,
    severity: Severity,
    subject: &str,
    message: &str,
    explanation: &str,
) -> Finding {
    Finding {
        severity,
        subject: subject.to_string(),
        detail: version.short(),
        message: message.to_string(),
        explanation: format!(
            "Checked: {} (the ssh found on your PATH).\n{explanation}",
            version.full()
        ),
    }
}

/// An Info finding for a client that could not be checked.
fn client_finding(message: &str, explanation: &str) -> Finding {
    Finding {
        severity: Severity::Info,
        subject: CLIENT_SUBJECT.to_string(),
        detail: String::new(),
        message: message.to_string(),
        explanation: explanation.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{client_not_found, parse_algorithm_list, rate_client, unrecognised_version};
    use crate::finding::{Finding, Severity};
    use crate::ssh::version::OpenSshVersion;

    // --- Algorithm lists --------------------------------------------------

    #[test]
    fn reads_one_name_per_line() {
        let output =
            "curve25519-sha256\nsntrup761x25519-sha512@openssh.com\nmlkem768x25519-sha256\n";
        assert_eq!(
            parse_algorithm_list(output),
            vec![
                "curve25519-sha256",
                "sntrup761x25519-sha512@openssh.com",
                "mlkem768x25519-sha256",
            ]
        );
    }

    #[test]
    fn last_line_without_newline_is_kept() {
        assert_eq!(
            parse_algorithm_list("ssh-ed25519\nssh-rsa"),
            vec!["ssh-ed25519", "ssh-rsa"]
        );
    }

    #[test]
    fn ignores_blank_lines_whitespace_and_crlf() {
        let output = "\n  ssh-ed25519  \r\n\r\n\tssh-rsa\r\n   \n";
        assert_eq!(parse_algorithm_list(output), vec!["ssh-ed25519", "ssh-rsa"]);
    }

    #[test]
    fn empty_output_gives_empty_list() {
        assert!(parse_algorithm_list("").is_empty());
    }

    #[test]
    fn whitespace_only_output_gives_empty_list() {
        assert!(parse_algorithm_list(" \n\r\n\t\n").is_empty());
    }

    // --- Rating ---------------------------------------------------------

    const MLKEM: &str = "mlkem768x25519-sha256";
    /// ML-KEM hybrids with NIST curves (RFC 10042), e.g. in FIPS mode.
    const MLKEM_NISTP256: &str = "mlkem768nistp256-sha256";
    const MLKEM_NISTP384: &str = "mlkem1024nistp384-sha384";
    const SNTRUP_OPENSSH_NAME: &str = "sntrup761x25519-sha512@openssh.com";
    const SNTRUP_IANA_NAME: &str = "sntrup761x25519-sha512";
    const CLASSICAL_KEX: [&str; 3] = [
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group14-sha256",
    ];
    const MLDSA_KEY: &str = "ssh-mldsa44-ed25519";
    const EXPERIMENTAL_MLDSA_KEY: &str = "ssh-mldsa44-ed25519@openssh.com";
    const CLASSICAL_KEYS: [&str; 3] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"];

    /// Same limit as for key findings, so report lines stay short.
    const MAX_MESSAGE_LENGTH: usize = 50;

    fn ubuntu_version() -> OpenSshVersion {
        OpenSshVersion {
            major: 9,
            minor: 6,
            portable: Some(1),
            distro: Some(String::from("Ubuntu-3ubuntu13.20")),
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    fn with(base: &[&str], extra: &[&str]) -> Vec<String> {
        let mut list = names(base);
        list.extend(names(extra));
        list
    }

    fn kex_finding(kex: &[String]) -> Finding {
        rate_client(&ubuntu_version(), kex, &names(&CLASSICAL_KEYS))[0].clone()
    }

    fn keys_finding(key_types: &[String]) -> Finding {
        rate_client(&ubuntu_version(), &names(&CLASSICAL_KEX), key_types)[1].clone()
    }

    /// One finding for every case this module can produce.
    fn all_findings() -> Vec<Finding> {
        let kex_cases = [
            with(&CLASSICAL_KEX, &[MLKEM]),
            with(&CLASSICAL_KEX, &[MLKEM_NISTP256]),
            with(&CLASSICAL_KEX, &[MLKEM_NISTP384]),
            with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]),
            names(&CLASSICAL_KEX),
            Vec::new(),
        ];
        let key_cases = [
            with(&CLASSICAL_KEYS, &[MLDSA_KEY]),
            names(&CLASSICAL_KEYS),
            Vec::new(),
        ];
        let mut findings: Vec<Finding> = kex_cases.iter().map(|kex| kex_finding(kex)).collect();
        findings.extend(key_cases.iter().map(|keys| keys_finding(keys)));
        findings.push(client_not_found());
        findings.push(unrecognised_version());
        findings
    }

    // --- Shape ----------------------------------------------------------

    #[test]
    fn rates_key_exchange_first_then_keys() {
        let findings = rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].subject, "key exchange");
        assert_eq!(findings[1].subject, "keys");
    }

    #[test]
    fn detail_shows_short_version() {
        for finding in rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
        ) {
            assert_eq!(finding.detail, "OpenSSH 9.6p1");
        }
    }

    // --- Key exchange ---------------------------------------------------

    #[test]
    fn mlkem_key_exchange_is_ok() {
        let finding = kex_finding(&with(&CLASSICAL_KEX, &[MLKEM]));
        assert_eq!(finding.severity, Severity::Ok);
        assert!(finding.message.contains("ML-KEM"), "{}", finding.message);
    }

    #[test]
    fn mlkem_with_nist_curves_is_ok() {
        for name in [MLKEM_NISTP256, MLKEM_NISTP384] {
            let finding = kex_finding(&with(&CLASSICAL_KEX, &[name]));
            assert_eq!(finding.severity, Severity::Ok, "{name}");
            assert!(finding.message.contains("ML-KEM"), "{}", finding.message);
        }
    }

    #[test]
    fn mlkem_explanation_names_the_method_found() {
        for name in [MLKEM, MLKEM_NISTP256, MLKEM_NISTP384] {
            let finding = kex_finding(&with(&CLASSICAL_KEX, &[name]));
            assert!(
                finding.explanation.contains(name),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn mlkem_nist_curve_explanation_does_not_mention_x25519() {
        for name in [MLKEM_NISTP256, MLKEM_NISTP384] {
            let finding = kex_finding(&with(&CLASSICAL_KEX, &[name]));
            assert!(
                !finding.explanation.contains("X25519"),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn several_mlkem_methods_name_them_in_a_fixed_order() {
        // x25519 first, then nistp256, then nistp384, whatever ssh's order.
        let finding = kex_finding(&with(
            &CLASSICAL_KEX,
            &[MLKEM_NISTP384, MLKEM_NISTP256, MLKEM],
        ));
        assert!(
            finding.explanation.contains(MLKEM),
            "{}",
            finding.explanation
        );
        assert!(
            !finding.explanation.contains(MLKEM_NISTP384),
            "{}",
            finding.explanation
        );

        let finding = kex_finding(&with(&CLASSICAL_KEX, &[MLKEM_NISTP384, MLKEM_NISTP256]));
        assert!(
            finding.explanation.contains(MLKEM_NISTP256),
            "{}",
            finding.explanation
        );
        assert!(
            !finding.explanation.contains(MLKEM_NISTP384),
            "{}",
            finding.explanation
        );
    }

    #[test]
    fn mlkem_with_sntrup_is_ok() {
        let finding = kex_finding(&with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME, MLKEM]));
        assert_eq!(finding.severity, Severity::Ok);
    }

    #[test]
    fn sntrup_only_is_warn() {
        let finding = kex_finding(&with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]));
        assert_eq!(finding.severity, Severity::Warn);
        assert!(finding.message.contains("ML-KEM"), "{}", finding.message);
    }

    #[test]
    fn sntrup_under_its_iana_name_is_warn() {
        let finding = kex_finding(&with(&CLASSICAL_KEX, &[SNTRUP_IANA_NAME]));
        assert_eq!(finding.severity, Severity::Warn);
    }

    #[test]
    fn sntrup_explanation_says_when_sessions_are_protected() {
        // OpenSSH 8.9 has sntrup761 but prefers classical methods by default,
        // so "already protected" would be wrong there.
        let finding = kex_finding(&with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]));
        let text = finding
            .explanation
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            text.contains("Sessions that use it are protected"),
            "{text}"
        );
        assert!(text.contains("9.0"), "{text}");
        assert!(text.contains("8.9"), "{text}");
        assert!(!text.contains("already protected"), "{text}");
    }

    #[test]
    fn no_post_quantum_key_exchange_needs_action() {
        let finding = kex_finding(&names(&CLASSICAL_KEX));
        assert_eq!(finding.severity, Severity::Action);
    }

    #[test]
    fn similar_but_unknown_name_is_not_post_quantum() {
        let finding = kex_finding(&with(&CLASSICAL_KEX, &["mlkem768x25519-sha256-draft"]));
        assert_eq!(finding.severity, Severity::Action);
    }

    #[test]
    fn upgrade_advice_is_generic() {
        for kex in [
            with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]),
            names(&CLASSICAL_KEX),
        ] {
            let explanation = kex_finding(&kex).explanation;
            assert!(explanation.contains("operating system"), "{explanation}");
        }
    }

    #[test]
    fn empty_key_exchange_list_is_info_not_checked() {
        let finding = kex_finding(&[]);
        assert_eq!(finding.severity, Severity::Info);
        assert!(
            finding.message.contains("not checked"),
            "{}",
            finding.message
        );
    }

    // --- Keys -----------------------------------------------------------

    #[test]
    fn mldsa_key_support_is_ok() {
        let finding = keys_finding(&with(&CLASSICAL_KEYS, &[MLDSA_KEY]));
        assert_eq!(finding.severity, Severity::Ok);
    }

    #[test]
    fn mldsa_explanation_says_many_servers_do_not_accept_it_yet() {
        let finding = keys_finding(&with(&CLASSICAL_KEYS, &[MLDSA_KEY]));
        for wanted in ["GitHub", "keep a classical key"] {
            assert!(
                finding.explanation.contains(wanted),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn mldsa_explanation_notes_the_smallest_size() {
        // Some European agencies list only ML-DSA-65 and -87.
        let finding = keys_finding(&with(&CLASSICAL_KEYS, &[MLDSA_KEY]));
        for wanted in ["smallest", "ML-DSA-65", "ML-DSA-87"] {
            assert!(
                finding.explanation.contains(wanted),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn no_mldsa_key_support_is_info() {
        let finding = keys_finding(&names(&CLASSICAL_KEYS));
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.message.contains("10.6"), "{}", finding.message);
    }

    #[test]
    fn experimental_mldsa_format_alone_is_not_support() {
        let finding = keys_finding(&with(&CLASSICAL_KEYS, &[EXPERIMENTAL_MLDSA_KEY]));
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.message.contains("10.6"), "{}", finding.message);
    }

    #[test]
    fn no_mldsa_explanation_says_plan_now_not_urgent() {
        let finding = keys_finding(&names(&CLASSICAL_KEYS));
        let text = finding
            .explanation
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text.contains("plan the change now"), "{text}");
        assert!(text.contains("may not be announced"), "{text}");
        assert!(!text.to_lowercase().contains("not urgent"), "{text}");
    }

    #[test]
    fn empty_key_list_is_info_not_checked() {
        let finding = keys_finding(&[]);
        assert_eq!(finding.severity, Severity::Info);
        assert!(
            finding.message.contains("not checked"),
            "{}",
            finding.message
        );
    }

    // --- Client could not be checked ------------------------------------

    #[test]
    fn missing_client_is_info() {
        let finding = client_not_found();
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.message.contains("not found"), "{}", finding.message);
    }

    #[test]
    fn unrecognised_version_is_info_not_checked() {
        let finding = unrecognised_version();
        assert_eq!(finding.severity, Severity::Info);
        assert!(
            finding.message.contains("not checked"),
            "{}",
            finding.message
        );
    }

    // --- Messages and explanations --------------------------------------

    #[test]
    fn every_message_is_short() {
        for finding in all_findings() {
            assert!(
                finding.message.chars().count() <= MAX_MESSAGE_LENGTH,
                "{}",
                finding.message
            );
        }
    }

    #[test]
    fn every_finding_has_an_explanation() {
        for finding in all_findings() {
            assert!(!finding.explanation.is_empty(), "{}", finding.message);
        }
    }

    #[test]
    fn every_explanation_says_which_ssh_was_checked() {
        for finding in all_findings() {
            assert!(
                finding.explanation.contains("PATH"),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn rated_explanations_show_full_version() {
        for finding in rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
        ) {
            assert!(
                finding
                    .explanation
                    .contains("OpenSSH 9.6p1 Ubuntu-3ubuntu13.20"),
                "{}",
                finding.explanation
            );
        }
    }
}

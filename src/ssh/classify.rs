//! Rating of SSH key types for post-quantum readiness.
//!
//! Given a key type (and, for RSA, the key size) this decides how serious it
//! is and what to tell the user:
//!
//! - Ok: post-quantum hybrid key (`ssh-mldsa44-ed25519`).
//! - Action: must be replaced now: DSA keys and RSA keys under 3072 bits.
//! - Warn: classical keys (Ed25519, ECDSA, RSA 3072+, hardware/FIDO keys).
//!   Safe today, but not against a future quantum computer.
//! - Warn: the experimental ML-DSA format of OpenSSH 10.4/10.5
//!   (`ssh-mldsa44-ed25519@openssh.com`), which 10.6 no longer accepts. Key
//!   files are rated without knowing the client version, so one rating and
//!   text cover both.
//! - Info: key types we do not recognise. Only exact OpenSSH names are
//!   recognised, so that the scan can show recognised names and hide
//!   anything else (such as a host name from a pasted `known_hosts` line).
//!
//! Certificates (`<type>-cert-v01@openssh.com`, and the names in
//! `IRREGULAR_CERTIFICATES`) are rated like the key type they contain. This
//! module is pure and knows nothing about files; the directory scan turns an
//! `Assessment` into a `Finding`.

use crate::finding::Severity;

/// RSA keys smaller than this are weak even against classical computers.
const RSA_MINIMUM_BITS: u32 = 3072;

/// Key types ending in this are certificates wrapping another key type.
const CERTIFICATE_SUFFIX: &str = "-cert-v01@openssh.com";

/// Certificate names that do not follow the rule above, with the key type
/// inside. OpenSSH 10.6 names the final ML-DSA type's certificate with only
/// `-cert`. Types ending in `@openssh.com` drop it before the usual suffix, so
/// stripping the suffix alone would give the wrong type (for the experimental
/// ML-DSA type, the final one).
const IRREGULAR_CERTIFICATES: [(&str, &str); 4] = [
    ("ssh-mldsa44-ed25519-cert", "ssh-mldsa44-ed25519"),
    (
        "ssh-mldsa44-ed25519-cert-v01@openssh.com",
        "ssh-mldsa44-ed25519@openssh.com",
    ),
    (
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
    ),
    (
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ),
];

// --- Explanations (shown with --explain; written for non-experts) ----------

const POST_QUANTUM_EXPLANATION: &str = "\
This key combines ML-DSA-44, a post-quantum signature standardised
by NIST, with the classical Ed25519. It stays secure as long as
either part holds. Nothing to do.
ML-DSA-44 is the smallest standard size; some European agencies
prefer the larger ML-DSA-65 or ML-DSA-87, which OpenSSH does not
offer yet.";

const EXPERIMENTAL_FORMAT_EXPLANATION: &str = "\
This key uses the experimental ML-DSA format of OpenSSH 10.4 and
10.5. It works only there: OpenSSH 10.6 replaced it with the final
format and cannot use this key. If your OpenSSH is 10.6 or newer
(see the ssh client line in this report), create a new key:
  ssh-keygen -t mldsa44-ed25519
and replace the old public key on every server that uses it. On
10.4 or 10.5, plan to do that when you upgrade.";

const DSA_EXPLANATION: &str = "\
DSA is an old algorithm that OpenSSH removed in version 10.0, so
current OpenSSH cannot use this key at all. Create a new key:
  ssh-keygen -t ed25519
(or ssh-keygen -t mldsa44-ed25519 with OpenSSH 10.6 or newer)
and replace the old public key on your servers.";

const WEAK_RSA_EXPLANATION: &str = "\
RSA keys under 3072 bits are considered weak even against today's
computers. Create a new key:
  ssh-keygen -t ed25519
(or ssh-keygen -t mldsa44-ed25519 with OpenSSH 10.6 or newer)
and replace the old public key on your servers.";

const CLASSICAL_EXPLANATION: &str = "\
Safe against today's computers, but a large enough quantum computer
could break it. Less urgent than key exchange (an attacker would need
such a computer at the moment you log in), but plan the change now:
every server you log in to also needs OpenSSH 10.6 or newer, and a
breakthrough may not be announced. When OpenSSH here and on your
servers is version 10.6 or newer, switch to a post-quantum key
(ssh-mldsa44-ed25519):
  ssh-keygen -t mldsa44-ed25519";

const HARDWARE_EXPLANATION: &str = "\
This key lives on a hardware security key (FIDO). Like other
classical keys it is safe today but not against a future quantum
computer (see ssh-mldsa44-ed25519). A post-quantum version needs
support in the device itself; keep using it until yours offers one.";

const UNKNOWN_TYPE_EXPLANATION: &str = "\
localpq does not recognise this key type, so it cannot say whether
it is post-quantum safe.";

const RSA_UNREADABLE_EXPLANATION: &str = "\
The key data in this file could not be read, so the key size is
unknown. The file may be damaged; ssh probably cannot use it either.";

const CERTIFICATE_EXPLANATION: &str = "\
This is a certificate: a key signed by a certificate authority.
The advice below is about the key inside it; a replacement
certificate has to be issued by your certificate authority.";

/// The rating of one key: how serious it is, a short message for the report
/// line and a longer explanation for `--explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub severity: Severity,
    pub message: String,
    pub explanation: String,
}

/// Rate a key by its type and, for RSA, its size in bits (`None` if the size
/// could not be read).
pub fn classify_key(key_type: &str, rsa_bits: Option<u32>) -> Assessment {
    match certified_key_type(key_type) {
        Some(certified_key_type) => {
            let key_assessment = classify_plain_key(certified_key_type, rsa_bits);
            Assessment {
                severity: key_assessment.severity,
                message: format!("certificate: {}", key_assessment.message),
                explanation: format!("{CERTIFICATE_EXPLANATION}\n{}", key_assessment.explanation),
            }
        }
        None => classify_plain_key(key_type, rsa_bits),
    }
}

/// The key type inside a certificate, or `None` if `key_type` is not a
/// certificate.
fn certified_key_type(key_type: &str) -> Option<&str> {
    IRREGULAR_CERTIFICATES
        .iter()
        .find(|(certificate, _)| *certificate == key_type)
        .map(|(_, certified)| *certified)
        .or_else(|| key_type.strip_suffix(CERTIFICATE_SUFFIX))
}

/// Whether `key_type` is an OpenSSH key or certificate type that localpq
/// knows by its exact name. Only such names are safe to show in the report.
pub fn is_recognised_key_type(key_type: &str) -> bool {
    let plain_key_type = certified_key_type(key_type).unwrap_or(key_type);
    classify_known_plain_key(plain_key_type, None).is_some()
}

/// Rate a key type that is not a certificate.
fn classify_plain_key(key_type: &str, rsa_bits: Option<u32>) -> Assessment {
    classify_known_plain_key(key_type, rsa_bits).unwrap_or_else(|| {
        assessment(
            Severity::Info,
            "unknown key type, not assessed",
            UNKNOWN_TYPE_EXPLANATION,
        )
    })
}

/// Rate a key type that is not a certificate, or `None` if it is not one of
/// the exact names localpq knows.
fn classify_known_plain_key(key_type: &str, rsa_bits: Option<u32>) -> Option<Assessment> {
    let rated = match key_type {
        "ssh-mldsa44-ed25519" => {
            assessment(Severity::Ok, "post-quantum key", POST_QUANTUM_EXPLANATION)
        }
        "ssh-mldsa44-ed25519@openssh.com" => assessment(
            Severity::Warn,
            "experimental, only OpenSSH 10.4/10.5",
            EXPERIMENTAL_FORMAT_EXPLANATION,
        ),
        "ssh-dss" => assessment(
            Severity::Action,
            "DSA key, no longer supported",
            DSA_EXPLANATION,
        ),
        "ssh-rsa" => classify_rsa(rsa_bits),
        "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            classical_key()
        }
        "sk-ssh-ed25519@openssh.com" | "sk-ecdsa-sha2-nistp256@openssh.com" => assessment(
            Severity::Warn,
            "hardware key, not quantum-safe",
            HARDWARE_EXPLANATION,
        ),
        _ => return None,
    };
    Some(rated)
}

/// Rate an RSA key by its size.
fn classify_rsa(rsa_bits: Option<u32>) -> Assessment {
    match rsa_bits {
        None => assessment(
            Severity::Info,
            "RSA key data unreadable, not assessed",
            RSA_UNREADABLE_EXPLANATION,
        ),
        Some(bits) if bits < RSA_MINIMUM_BITS => assessment(
            Severity::Action,
            "weak RSA key, replace",
            WEAK_RSA_EXPLANATION,
        ),
        Some(_) => classical_key(),
    }
}

fn classical_key() -> Assessment {
    assessment(
        Severity::Warn,
        "classical key, not quantum-safe",
        CLASSICAL_EXPLANATION,
    )
}

fn assessment(severity: Severity, message: &str, explanation: &str) -> Assessment {
    Assessment {
        severity,
        message: message.to_string(),
        explanation: explanation.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Assessment, classify_key, is_recognised_key_type};
    use crate::finding::Severity;

    fn severity(key_type: &str, rsa_bits: Option<u32>) -> Severity {
        classify_key(key_type, rsa_bits).severity
    }

    fn message(key_type: &str, rsa_bits: Option<u32>) -> String {
        let Assessment { message, .. } = classify_key(key_type, rsa_bits);
        message
    }

    fn explanation(key_type: &str, rsa_bits: Option<u32>) -> String {
        let Assessment { explanation, .. } = classify_key(key_type, rsa_bits);
        explanation
    }

    /// One plain key case for every rating rule.
    const PLAIN_CASES: [(&str, Option<u32>); 11] = [
        ("ssh-mldsa44-ed25519", None),
        ("ssh-mldsa44-ed25519@openssh.com", None),
        ("ssh-dss", None),
        ("ssh-rsa", Some(2048)),
        ("ssh-rsa", Some(4096)),
        ("ssh-rsa", None),
        ("ssh-ed25519", None),
        ("ecdsa-sha2-nistp256", None),
        ("sk-ssh-ed25519@openssh.com", None),
        ("sk-ecdsa-sha2-nistp256@openssh.com", None),
        ("ssh-made-up-type", None),
    ];

    /// Every plain case, plus each one as a certificate.
    fn all_cases() -> Vec<(String, Option<u32>)> {
        let mut cases = Vec::new();
        for (key_type, rsa_bits) in PLAIN_CASES {
            cases.push((key_type.to_string(), rsa_bits));
            cases.push((certificate_name(key_type), rsa_bits));
        }
        cases
    }

    /// The certificate type name for a key type, as OpenSSH names it.
    /// Usually a trailing `@openssh.com` is dropped and `-cert-v01@openssh.com`
    /// added (`sk-ssh-ed25519@openssh.com` -> `sk-ssh-ed25519-cert-v01@openssh.com`).
    /// The final ML-DSA type (OpenSSH 10.6) only adds `-cert`.
    fn certificate_name(key_type: &str) -> String {
        if key_type == FINAL_MLDSA_KEY {
            return FINAL_MLDSA_CERTIFICATE.to_string();
        }
        let base = key_type.strip_suffix("@openssh.com").unwrap_or(key_type);
        format!("{base}-cert-v01@openssh.com")
    }

    const FINAL_MLDSA_KEY: &str = "ssh-mldsa44-ed25519";
    /// OpenSSH 10.6 certificate for the final ML-DSA type: no `-v01@openssh.com`.
    const FINAL_MLDSA_CERTIFICATE: &str = "ssh-mldsa44-ed25519-cert";
    const EXPERIMENTAL_MLDSA_KEY: &str = "ssh-mldsa44-ed25519@openssh.com";
    /// OpenSSH 10.4/10.5 certificate for the experimental ML-DSA type.
    const EXPERIMENTAL_MLDSA_CERTIFICATE: &str = "ssh-mldsa44-ed25519-cert-v01@openssh.com";

    /// Messages share a report line with label, file name and key type.
    const MAX_MESSAGE_LENGTH: usize = 50;

    // --- Messages and explanations ------------------------------------------

    #[test]
    fn every_message_is_short() {
        for (key_type, rsa_bits) in all_cases() {
            let message = message(&key_type, rsa_bits);
            assert!(
                message.chars().count() <= MAX_MESSAGE_LENGTH,
                "{key_type}: {message}"
            );
        }
    }

    #[test]
    fn every_rating_has_an_explanation() {
        for (key_type, rsa_bits) in all_cases() {
            assert!(!explanation(&key_type, rsa_bits).is_empty(), "{key_type}");
        }
    }

    #[test]
    fn replace_advice_names_the_command() {
        for (key_type, rsa_bits) in [
            ("ssh-mldsa44-ed25519@openssh.com", None),
            ("ssh-dss", None),
            ("ssh-rsa", Some(2048)),
            ("ssh-ed25519", None),
        ] {
            let explanation = explanation(key_type, rsa_bits);
            assert!(
                explanation.contains("ssh-keygen -t"),
                "{key_type}: {explanation}"
            );
        }
    }

    /// Explanation text on one line, so checks do not depend on wrapping.
    fn one_line(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn classical_key_explanation_says_plan_now_not_urgent() {
        for (key_type, rsa_bits) in [
            ("ssh-ed25519", None),
            ("ecdsa-sha2-nistp256", None),
            ("ssh-rsa", Some(3072)),
        ] {
            let text = one_line(&explanation(key_type, rsa_bits));
            assert!(text.contains("plan the change now"), "{key_type}: {text}");
            assert!(text.contains("may not be announced"), "{key_type}: {text}");
            assert!(
                !text.to_lowercase().contains("not urgent"),
                "{key_type}: {text}"
            );
        }
    }

    #[test]
    fn certificate_explanation_mentions_certificate_authority() {
        let explanation = explanation("ssh-ed25519-cert-v01@openssh.com", None);
        assert!(
            explanation.contains("certificate authority"),
            "{explanation}"
        );
        // The advice for the key inside follows.
        assert!(explanation.contains("ssh-mldsa44-ed25519"), "{explanation}");
    }

    // --- Ok -------------------------------------------------------------

    #[test]
    fn post_quantum_hybrid_key_is_ok() {
        assert_eq!(severity("ssh-mldsa44-ed25519", None), Severity::Ok);
    }

    #[test]
    fn post_quantum_key_explanation_notes_the_smallest_size() {
        // Some European agencies list only ML-DSA-65 and -87.
        for key_type in [FINAL_MLDSA_KEY, FINAL_MLDSA_CERTIFICATE] {
            let explanation = explanation(key_type, None);
            assert!(explanation.contains("smallest"), "{explanation}");
            assert!(explanation.contains("ML-DSA-65"), "{explanation}");
            assert!(explanation.contains("ML-DSA-87"), "{explanation}");
        }
    }

    // --- Action ---------------------------------------------------------

    #[test]
    fn experimental_mldsa_format_is_warn() {
        // Works with OpenSSH 10.4/10.5, stops working from 10.6: localpq
        // rates key files without knowing the client version, so one
        // rating and text fit both.
        assert_eq!(severity(EXPERIMENTAL_MLDSA_KEY, None), Severity::Warn);
        assert!(message(EXPERIMENTAL_MLDSA_KEY, None).contains("experimental"));
    }

    #[test]
    fn experimental_mldsa_explanation_fits_every_client_version() {
        let text = one_line(&explanation(EXPERIMENTAL_MLDSA_KEY, None));
        // Where it works and where it stops working.
        for wanted in ["10.4", "10.5", "10.6"] {
            assert!(text.contains(wanted), "{text}");
        }
        // Points to the client version shown in the same report.
        assert!(text.contains("ssh client"), "{text}");
        // How to replace it.
        assert!(text.contains("ssh-keygen -t mldsa44-ed25519"), "{text}");
        // Not the old claim that it no longer works, which is wrong on 10.4/10.5.
        assert!(
            !text.contains("keys in the old format no longer work"),
            "{text}"
        );
    }

    #[test]
    fn dsa_key_needs_action() {
        assert_eq!(severity("ssh-dss", None), Severity::Action);
    }

    #[test]
    fn rsa_under_3072_bits_needs_action() {
        assert_eq!(severity("ssh-rsa", Some(1024)), Severity::Action);
        assert_eq!(severity("ssh-rsa", Some(2048)), Severity::Action);
        assert_eq!(severity("ssh-rsa", Some(3071)), Severity::Action);
    }

    // --- Warn -----------------------------------------------------------

    #[test]
    fn rsa_3072_bits_or_more_is_warn() {
        assert_eq!(severity("ssh-rsa", Some(3072)), Severity::Warn);
        assert_eq!(severity("ssh-rsa", Some(4096)), Severity::Warn);
    }

    #[test]
    fn ed25519_key_is_warn() {
        assert_eq!(severity("ssh-ed25519", None), Severity::Warn);
    }

    #[test]
    fn ecdsa_keys_are_warn() {
        assert_eq!(severity("ecdsa-sha2-nistp256", None), Severity::Warn);
        assert_eq!(severity("ecdsa-sha2-nistp384", None), Severity::Warn);
        assert_eq!(severity("ecdsa-sha2-nistp521", None), Severity::Warn);
    }

    #[test]
    fn classical_key_explanation_suggests_post_quantum_replacement() {
        assert!(explanation("ssh-ed25519", None).contains("ssh-keygen -t mldsa44-ed25519"));
    }

    #[test]
    fn hardware_keys_are_warn_and_mention_hardware() {
        for key_type in [
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ] {
            assert_eq!(severity(key_type, None), Severity::Warn);
            assert!(message(key_type, None).contains("hardware"));
        }
    }

    // --- Recognised key types ---------------------------------------------

    /// Not key types: look-alikes of known prefixes, and what a pasted
    /// `known_hosts` or `authorized_keys` line has first (host name, hashed
    /// host name, options).
    const NOT_KEY_TYPES: [&str; 6] = [
        "ecdsa-sha2-host.example.com",
        "sk-host.example.com",
        "host.example.com",
        "host.example.com-cert-v01@openssh.com",
        "|1|c2FsdA==|aGFzaA==",
        "no-pty",
    ];

    #[test]
    fn every_rated_key_type_is_recognised() {
        for (key_type, rsa_bits) in all_cases() {
            let rated = severity(&key_type, rsa_bits) != Severity::Info
                || !message(&key_type, rsa_bits).contains("unknown");
            assert_eq!(is_recognised_key_type(&key_type), rated, "{key_type}");
        }
    }

    #[test]
    fn all_ecdsa_curves_are_recognised() {
        for key_type in [
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        ] {
            assert!(is_recognised_key_type(key_type), "{key_type}");
        }
    }

    #[test]
    fn only_exact_key_type_names_are_recognised() {
        for not_a_key_type in NOT_KEY_TYPES {
            assert!(!is_recognised_key_type(not_a_key_type), "{not_a_key_type}");
            assert!(
                message(not_a_key_type, None).contains("unknown key type"),
                "{not_a_key_type}"
            );
        }
    }

    // --- Certificates -----------------------------------------------------

    #[test]
    fn certificates_are_rated_like_their_key_type() {
        let cases = [
            ("ssh-ed25519-cert-v01@openssh.com", None, Severity::Warn),
            (
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                None,
                Severity::Warn,
            ),
            ("sk-ssh-ed25519-cert-v01@openssh.com", None, Severity::Warn),
            ("ssh-dss-cert-v01@openssh.com", None, Severity::Action),
            ("ssh-rsa-cert-v01@openssh.com", Some(2048), Severity::Action),
            ("ssh-rsa-cert-v01@openssh.com", Some(4096), Severity::Warn),
            (FINAL_MLDSA_CERTIFICATE, None, Severity::Ok),
        ];
        for (key_type, rsa_bits, expected) in cases {
            assert_eq!(severity(key_type, rsa_bits), expected, "{key_type}");
        }
    }

    #[test]
    fn final_mldsa_certificate_is_recognised() {
        // OpenSSH 10.6 names it without the usual -cert-v01@openssh.com.
        let assessment = classify_key(FINAL_MLDSA_CERTIFICATE, None);
        assert_eq!(assessment.severity, Severity::Ok);
        assert!(
            assessment.message.contains("certificate"),
            "{}",
            assessment.message
        );
        assert!(
            assessment.explanation.contains("certificate authority"),
            "{}",
            assessment.explanation
        );
    }

    #[test]
    fn experimental_mldsa_certificate_is_rated_like_the_experimental_key() {
        // OpenSSH 10.4/10.5 named it ssh-mldsa44-ed25519-cert-v01@openssh.com;
        // it is not the final type.
        let key = classify_key(EXPERIMENTAL_MLDSA_KEY, None);
        let certificate = classify_key(EXPERIMENTAL_MLDSA_CERTIFICATE, None);
        assert_eq!(certificate.severity, key.severity);
        assert_ne!(certificate.severity, Severity::Ok);
        assert!(
            certificate.message.contains("certificate"),
            "{}",
            certificate.message
        );
        assert!(
            certificate.message.contains("experimental"),
            "{}",
            certificate.message
        );
    }

    #[test]
    fn certificate_message_says_certificate() {
        assert!(message("ssh-ed25519-cert-v01@openssh.com", None).contains("certificate"));
    }

    // --- Info -----------------------------------------------------------

    #[test]
    fn unknown_key_type_is_info() {
        assert_eq!(severity("ssh-made-up-type", None), Severity::Info);
        assert!(message("ssh-made-up-type", None).contains("not assessed"));
    }

    #[test]
    fn rsa_without_known_size_is_info() {
        assert_eq!(severity("ssh-rsa", None), Severity::Info);
        assert!(message("ssh-rsa", None).contains("not assessed"));
    }
}

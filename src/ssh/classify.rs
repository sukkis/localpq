//! Rating of SSH key types for post-quantum readiness.
//!
//! Given a key type (and, for RSA, the key size) this decides how serious it
//! is and what to tell the user:
//!
//! - Ok: post-quantum hybrid key (`ssh-mldsa44-ed25519`).
//! - Action: must be replaced now: the experimental ML-DSA format from
//!   OpenSSH 10.4, DSA keys, and RSA keys under 3072 bits.
//! - Warn: classical keys (Ed25519, ECDSA, RSA 3072+, hardware/FIDO keys).
//!   Safe today, but not against a future quantum computer.
//! - Info: key types we do not recognise.
//!
//! Certificates (`<type>-cert-v01@openssh.com`) are rated like the key type
//! they contain. This module is pure and knows nothing about files; the
//! directory scan turns an `Assessment` into a `Finding`.

use crate::finding::Severity;

/// RSA keys smaller than this are weak even against classical computers.
const RSA_MINIMUM_BITS: u32 = 3072;

/// Key types ending in this are certificates wrapping another key type.
const CERTIFICATE_SUFFIX: &str = "-cert-v01@openssh.com";

const CLASSICAL_KEY_MESSAGE: &str = "classical key, not quantum-safe; consider ssh-mldsa44-ed25519 \
     (needs OpenSSH 10.6+ here and on your servers)";

const HARDWARE_KEY_MESSAGE: &str = "hardware (FIDO) key, classical and not quantum-safe; \
     a post-quantum version needs new hardware support";

/// The rating of one key: how serious it is and a short message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub severity: Severity,
    pub message: String,
}

/// Rate a key by its type and, for RSA, its size in bits (`None` if the size
/// could not be read).
pub fn classify_key(key_type: &str, rsa_bits: Option<u32>) -> Assessment {
    match key_type.strip_suffix(CERTIFICATE_SUFFIX) {
        Some(certified_key_type) => {
            let key_assessment = classify_plain_key(certified_key_type, rsa_bits);
            Assessment {
                severity: key_assessment.severity,
                message: format!("certificate: {}", key_assessment.message),
            }
        }
        None => classify_plain_key(key_type, rsa_bits),
    }
}

/// Rate a key type that is not a certificate.
fn classify_plain_key(key_type: &str, rsa_bits: Option<u32>) -> Assessment {
    match key_type {
        "ssh-mldsa44-ed25519" => assessment(
            Severity::Ok,
            "post-quantum hybrid key (ML-DSA-44 + Ed25519)",
        ),
        "ssh-mldsa44-ed25519@openssh.com" => assessment(
            Severity::Action,
            "experimental ML-DSA key format from OpenSSH 10.4, no longer supported; \
             regenerate with ssh-keygen -t mldsa44-ed25519",
        ),
        "ssh-dss" => assessment(
            Severity::Action,
            "DSA key, not supported since OpenSSH 10.0; replace it",
        ),
        "ssh-rsa" => classify_rsa(rsa_bits),
        "ssh-ed25519" => assessment(Severity::Warn, CLASSICAL_KEY_MESSAGE),
        _ if key_type.starts_with("ecdsa-sha2-") => {
            assessment(Severity::Warn, CLASSICAL_KEY_MESSAGE)
        }
        _ if key_type.starts_with("sk-") => assessment(Severity::Warn, HARDWARE_KEY_MESSAGE),
        _ => assessment(Severity::Info, "unknown key type, not assessed"),
    }
}

/// Rate an RSA key by its size.
fn classify_rsa(rsa_bits: Option<u32>) -> Assessment {
    match rsa_bits {
        None => assessment(
            Severity::Info,
            "RSA key size could not be read, not assessed",
        ),
        Some(bits) if bits < RSA_MINIMUM_BITS => assessment(
            Severity::Action,
            &format!("RSA key of {bits} bits is weak even today; replace it"),
        ),
        Some(_) => assessment(Severity::Warn, CLASSICAL_KEY_MESSAGE),
    }
}

fn assessment(severity: Severity, message: &str) -> Assessment {
    Assessment {
        severity,
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Assessment, classify_key};
    use crate::finding::Severity;

    fn severity(key_type: &str, rsa_bits: Option<u32>) -> Severity {
        classify_key(key_type, rsa_bits).severity
    }

    fn message(key_type: &str, rsa_bits: Option<u32>) -> String {
        let Assessment { message, .. } = classify_key(key_type, rsa_bits);
        message
    }

    // --- Ok -------------------------------------------------------------

    #[test]
    fn post_quantum_hybrid_key_is_ok() {
        assert_eq!(severity("ssh-mldsa44-ed25519", None), Severity::Ok);
    }

    // --- Action ---------------------------------------------------------

    #[test]
    fn experimental_mldsa_format_needs_action() {
        assert_eq!(
            severity("ssh-mldsa44-ed25519@openssh.com", None),
            Severity::Action
        );
        assert!(message("ssh-mldsa44-ed25519@openssh.com", None).contains("regenerate"));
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
    fn classical_key_message_suggests_post_quantum_replacement() {
        assert!(message("ssh-ed25519", None).contains("ssh-mldsa44-ed25519"));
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
            (
                "ssh-mldsa44-ed25519-cert-v01@openssh.com",
                None,
                Severity::Ok,
            ),
        ];
        for (key_type, rsa_bits, expected) in cases {
            assert_eq!(severity(key_type, rsa_bits), expected, "{key_type}");
        }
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

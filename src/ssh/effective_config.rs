//! Parsing of `ssh -G` output: the client's effective configuration.
//!
//! `ssh -G <host>` prints the settings that apply to `<host>` after reading
//! all config files, one `keyword value` line each. localpq keeps only the
//! two settings it rates: the key exchange methods in the order offered, and
//! whether the warning about connections without post-quantum key exchange
//! (`WarnWeakCrypto`, OpenSSH 10.1+) is on. Everything else (user and host
//! names, paths, commands) is dropped here and never stored.
//!
//! This module is pure: it works on the text and never runs anything.

/// The settings localpq uses from `ssh -G` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveConfig {
    /// Key exchange methods in the order the client offers them. Empty if
    /// the output has no `kexalgorithms` line.
    pub kex_algorithms: Vec<String>,
    /// `Some(false)` if the post-quantum warning is switched off, `Some(true)`
    /// if on, `None` if the line is missing (OpenSSH before 10.1) or its
    /// value is not one localpq knows.
    pub warn_weak_crypto: Option<bool>,
}

const KEX_ALGORITHMS_KEYWORD: &str = "kexalgorithms";
const WARN_WEAK_CRYPTO_KEYWORD: &str = "warnweakcrypto";

/// Read the two settings from `ssh -G` output. Keywords are matched
/// regardless of case, values exactly. If a keyword appears more than once,
/// the first one counts, as in ssh itself.
pub fn parse_effective_config(output: &str) -> EffectiveConfig {
    let kex_algorithms = first_value(output, KEX_ALGORITHMS_KEYWORD)
        .map(parse_name_list)
        .unwrap_or_default();
    let warn_weak_crypto = first_value(output, WARN_WEAK_CRYPTO_KEYWORD).and_then(parse_warning);

    EffectiveConfig {
        kex_algorithms,
        warn_weak_crypto,
    }
}

/// The value of the first line whose keyword is `keyword` (any case).
fn first_value<'a>(output: &'a str, keyword: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let (line_keyword, value) = line.trim().split_once(char::is_whitespace)?;
        line_keyword
            .eq_ignore_ascii_case(keyword)
            .then(|| value.trim())
    })
}

/// A comma-separated list of names; empty names are skipped.
fn parse_name_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(String::from)
        .collect()
}

/// `WarnWeakCrypto` as printed by `ssh -G`. OpenSSH 10.6 prints `yes` or
/// `no` (also for `no-pq-kex`); `no-pq-kex` is accepted in case a later
/// version prints it as written.
fn parse_warning(value: &str) -> Option<bool> {
    match value {
        "yes" => Some(true),
        "no" | "no-pq-kex" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{EffectiveConfig, parse_effective_config};

    /// Synthetic `ssh -G` output: the two lines localpq uses among others
    /// that hold private things (user, host names, paths, commands).
    const SAMPLE_OUTPUT: &str = "\
host localpq.invalid
user private-user
hostname localpq.invalid
port 22
identityfile ~/.ssh/private-identity
proxycommand ssh -W %h:%p private-jump.example.com
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
warnweakcrypto yes
";

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn keeps_kex_algorithms_in_order_and_the_warning_setting() {
        assert_eq!(
            parse_effective_config(SAMPLE_OUTPUT),
            EffectiveConfig {
                kex_algorithms: names(&[
                    "mlkem768x25519-sha256",
                    "sntrup761x25519-sha512",
                    "curve25519-sha256",
                ]),
                warn_weak_crypto: Some(true),
            }
        );
    }

    #[test]
    fn nothing_else_is_kept() {
        // The result holds only the two settings: no user, host, path or
        // command from the other lines can reach the report.
        let config = parse_effective_config(SAMPLE_OUTPUT);
        let kept = format!("{config:?}");
        for private in ["private-user", "private-identity", "private-jump"] {
            assert!(!kept.contains(private), "{kept}");
        }
    }

    #[test]
    fn warning_switched_off() {
        for value in ["no", "no-pq-kex"] {
            let config = parse_effective_config(&format!("warnweakcrypto {value}\n"));
            assert_eq!(config.warn_weak_crypto, Some(false), "{value}");
        }
    }

    #[test]
    fn warning_setting_missing_or_unknown_is_none() {
        // Missing: OpenSSH older than 10.1. Unknown: a value a later version
        // might print; localpq does not guess.
        for output in [
            "kexalgorithms curve25519-sha256\n",
            "warnweakcrypto maybe\n",
        ] {
            assert_eq!(
                parse_effective_config(output).warn_weak_crypto,
                None,
                "{output}"
            );
        }
    }

    #[test]
    fn missing_kex_algorithms_gives_an_empty_list() {
        assert_eq!(
            parse_effective_config("warnweakcrypto yes\n").kex_algorithms,
            Vec::<String>::new()
        );
    }

    #[test]
    fn keywords_are_case_insensitive() {
        // One release printed some keywords with the wrong case (bz4005).
        let config = parse_effective_config("KexAlgorithms curve25519-sha256\nWarnWeakCrypto no\n");
        assert_eq!(config.kex_algorithms, names(&["curve25519-sha256"]));
        assert_eq!(config.warn_weak_crypto, Some(false));
    }

    #[test]
    fn values_are_case_sensitive() {
        // Algorithm names are exact; `ssh -G` prints them in lower case.
        let config = parse_effective_config("warnweakcrypto NO\n");
        assert_eq!(config.warn_weak_crypto, None);
    }

    #[test]
    fn empty_names_and_surrounding_whitespace_are_ignored() {
        let config =
            parse_effective_config("  kexalgorithms   curve25519-sha256,,ecdh-sha2-nistp256,  \n");
        assert_eq!(
            config.kex_algorithms,
            names(&["curve25519-sha256", "ecdh-sha2-nistp256"])
        );
    }

    #[test]
    fn first_occurrence_wins() {
        // `ssh -G` prints each keyword once; if not, follow ssh's own rule.
        let config = parse_effective_config(
            "kexalgorithms curve25519-sha256\nkexalgorithms mlkem768x25519-sha256\n",
        );
        assert_eq!(config.kex_algorithms, names(&["curve25519-sha256"]));
    }

    #[test]
    fn empty_output_gives_empty_config() {
        assert_eq!(
            parse_effective_config(""),
            EffectiveConfig {
                kex_algorithms: Vec::new(),
                warn_weak_crypto: None,
            }
        );
    }
}

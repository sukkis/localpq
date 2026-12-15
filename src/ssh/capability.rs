//! What the local OpenSSH client supports, as reported by `ssh -Q`, and how
//! that is rated.
//!
//! `ssh -Q kex` lists the supported key exchange methods and `ssh -Q key`
//! the supported key types, one name per line. These lists, not the version
//! number, decide the rating, because distributions backport changes.
//!
//! Key exchange is rated on what the client uses when the order it offers
//! methods in is known (`ssh -G`, see `effective_config`): a server picks
//! the first method in the client's list that it also supports, so the
//! first method decides. The `-Q` list decides the advice.
//! - Ok: an ML-KEM hybrid first (`mlkem768x25519-sha256`, or the NIST-curve
//!   variants `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` from
//!   RFC 10042, which e.g. FIPS-mode systems offer).
//! - Warn: sntrup761 first. Post-quantum, but not the ML-KEM standard that
//!   NIST and EU guidance recommend.
//! - Action: a classical method first, whether post-quantum comes later,
//!   is left out by the configuration, or is not supported at all.
//!
//! Without the order (`ssh -G` failed), the same rules apply to what is
//! supported, and an Info finding says the configuration was not checked.
//!
//! Warn if the configuration switches off OpenSSH's warning about
//! connections without post-quantum key exchange (`WarnWeakCrypto no`,
//! OpenSSH 10.1+), also when key exchange is Ok: the warning is about
//! servers that make a session classical whatever the client offers.
//!
//! Keys: Ok if `ssh-mldsa44-ed25519` is supported, otherwise Info (keys only
//! protect the login itself, so this is less urgent than key exchange).
//!
//! An empty list means the client could not be asked; that is Info, "not
//! checked". Only exact names count. This module is pure: it works on
//! strings only.

use crate::finding::{Finding, Severity};
use crate::platform::Os;
use crate::ssh::effective_config::EffectiveConfig;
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
const CONFIGURATION_SUBJECT: &str = "configuration";
/// Named like the setting, so it can be found in the configuration.
const WARNING_SUBJECT: &str = "WarnWeakCrypto";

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

const LINUX_UPGRADE_ADVICE: &str = "\
Distributions usually keep one OpenSSH version for a whole release
and only add security fixes, so installing updates may not be
enough: a newer release of your operating system usually brings a
newer OpenSSH. Third-party packages or building from source are
possible, but mean trusting another source for a security tool.";

const MACOS_UPGRADE_ADVICE: &str = "\
Apple's ssh is updated with macOS: install macOS updates (System
Settings > General > Software Update). Homebrew's openssh is an
alternative: often newer, but another source to trust for a security
tool, and only programs that use it benefit, not macOS's own tools.";

/// The method Apple's `/etc/ssh/crypto.conf` puts first (macOS 27.2.1:
/// `KexAlgorithms ^ecdh-sha2-nistp256`).
const APPLE_FIRST_KEX: &str = "ecdh-sha2-nistp256";

const APPLE_ORDER_NOTE: &str = "\
On macOS this is Apple's default: /etc/ssh/crypto.conf puts
ecdh-sha2-nistp256 first.
";

const MACOS_WHICH_SSH_NOTE: &str = "\
macOS's own tools and some apps use Apple's /usr/bin/ssh, which may
differ.
";

/// How to get a newer OpenSSH on `os`.
fn upgrade_advice(os: Os) -> &'static str {
    match os {
        Os::Linux => LINUX_UPGRADE_ADVICE,
        Os::MacOs => MACOS_UPGRADE_ADVICE,
    }
}

/// The part of the explanation for a classical method used first that says
/// what that means.
const CLASSICAL_USED_EXPLANATION: &str = "\
Someone who records them today could decrypt them once a large
enough quantum computer exists.";

const CONFIGURATION_NOT_CHECKED_EXPLANATION: &str = "\
'ssh -G' did not report the configuration, so localpq rated only
the key exchange methods your client supports, not the order it
offers them in. OpenSSH older than 8.8 cannot answer the way localpq
asks (localpq passes an option they do not know, which prevents DNS
lookups); an error in your ssh configuration also causes this.";

const WARNING_OFF_EXPLANATION: &str = "\
Your ssh configuration sets WarnWeakCrypto to no (or no-pq-kex).
OpenSSH then no longer warns when a connection does not use
post-quantum key exchange. That happens with servers that do not
support it, even if your client offers it first: those sessions can
be recorded now and decrypted later, and you are not told which
servers they are. To turn the warning back on, remove the
WarnWeakCrypto line from your ssh configuration (~/.ssh/config,
/etc/ssh/ssh_config or files they include), or set:
  WarnWeakCrypto yes";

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

/// Rate the client from its version (`ssh -V`), supported key exchange
/// methods (`ssh -Q kex`), key types (`ssh -Q key`) and effective
/// configuration (`ssh -G`, `None` if it could not be read). `os` chooses
/// platform-specific advice; the ratings do not depend on it. Returns the key
/// exchange finding, then the keys finding, then a Warn finding if the
/// post-quantum warning is switched off, then an Info finding if the
/// configuration gave no key exchange order.
pub fn rate_client(
    version: &OpenSshVersion,
    kex_methods: &[String],
    key_types: &[String],
    effective_config: Option<&EffectiveConfig>,
    os: Os,
) -> Vec<Finding> {
    let offered = effective_config
        .map(|config| config.kex_algorithms.as_slice())
        .filter(|offered| !offered.is_empty());

    let mut findings = vec![
        rate_key_exchange(version, kex_methods, offered, os),
        rate_keys(version, key_types, os),
    ];
    let warning_off = effective_config.and_then(|config| config.warn_weak_crypto) == Some(false);
    if warning_off {
        findings.push(rated_finding(
            version,
            os,
            Severity::Warn,
            WARNING_SUBJECT,
            "post-quantum warning switched off",
            WARNING_OFF_EXPLANATION,
        ));
    }
    if offered.is_none() {
        findings.push(rated_finding(
            version,
            os,
            Severity::Info,
            CONFIGURATION_SUBJECT,
            "configuration could not be read, not checked",
            CONFIGURATION_NOT_CHECKED_EXPLANATION,
        ));
    }
    findings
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

/// Severity, message and explanation of a rating.
type Rating = (Severity, &'static str, String);

/// Rate key exchange: by the order offered (`offered`, from `ssh -G`) if
/// known, otherwise by what is supported (`supported`, from `ssh -Q kex`).
fn rate_key_exchange(
    version: &OpenSshVersion,
    supported: &[String],
    offered: Option<&[String]>,
    os: Os,
) -> Finding {
    let (severity, message, explanation) = if supported.is_empty() {
        (
            Severity::Info,
            "could not list key exchanges, not checked",
            KEX_NOT_LISTED_EXPLANATION.to_string(),
        )
    } else {
        match offered {
            Some(offered) => rate_offered_key_exchange(supported, offered, os),
            None => rate_supported_key_exchange(supported, os),
        }
    };
    rated_finding(version, os, severity, KEX_SUBJECT, message, &explanation)
}

/// Rate by what is supported only.
fn rate_supported_key_exchange(supported: &[String], os: Os) -> Rating {
    if let Some((method, classical)) = MLKEM_KEX_METHODS
        .iter()
        .find(|(method, _)| contains(supported, method))
    {
        mlkem_rating("supports", method, classical)
    } else if supported.iter().any(|name| is_sntrup(name)) {
        sntrup_rating(os)
    } else {
        no_post_quantum_rating(os)
    }
}

/// Rate by the first method offered; `supported` decides the advice.
fn rate_offered_key_exchange(supported: &[String], offered: &[String], os: Os) -> Rating {
    let first = offered[0].as_str();
    if let Some((method, classical)) = MLKEM_KEX_METHODS
        .iter()
        .find(|(method, _)| *method == first)
    {
        return mlkem_rating("offers first", method, classical);
    }
    if is_sntrup(first) {
        return sntrup_rating(os);
    }

    let Some(best) = best_post_quantum_method(supported) else {
        return no_post_quantum_rating(os);
    };
    let fix = format!("{}{}", order_cause(os, first), configuration_fix(best));
    match offered.iter().find(|name| is_post_quantum(name)) {
        Some(later) => (
            Severity::Action,
            "post-quantum available, classical used first",
            format!(
                "Your ssh client offers {} before the\n\
                 post-quantum {later}. A server picks the first method in your\n\
                 list that it also supports, and nearly every server supports\n\
                 classical methods, so in practice your sessions are classical.\n\
                 {CLASSICAL_USED_EXPLANATION}\n{fix}",
                describe_classical(first)
            ),
        ),
        None => (
            Severity::Action,
            "post-quantum turned off by configuration",
            format!(
                "Your ssh client supports the post-quantum {best}, but its\n\
                 configuration offers only classical methods, so your\n\
                 sessions are classical.\n\
                 {CLASSICAL_USED_EXPLANATION}\n{fix}"
            ),
        ),
    }
}

fn mlkem_rating(verb: &str, method: &str, classical: &str) -> Rating {
    (
        Severity::Ok,
        "post-quantum key exchange (ML-KEM)",
        format!(
            "Your ssh client {verb} {method}: the post-quantum\n\
             standard ML-KEM combined with the classical {classical}.\n\
             {MLKEM_EXPLANATION}"
        ),
    )
}

fn sntrup_rating(os: Os) -> Rating {
    (
        Severity::Warn,
        "post-quantum, but not the ML-KEM standard",
        format!("{SNTRUP_EXPLANATION}\n{}", upgrade_advice(os)),
    )
}

fn no_post_quantum_rating(os: Os) -> Rating {
    (
        Severity::Action,
        "no post-quantum key exchange",
        format!("{NO_POST_QUANTUM_KEX_EXPLANATION}\n{}", upgrade_advice(os)),
    )
}

/// Longest method name shown; real names have at most 36 characters.
const MAX_SHOWN_NAME_LENGTH: usize = 64;

/// "the classical <name>" if `name` (from `ssh -G` output) looks like an
/// algorithm name, otherwise "a classical method". A real ssh prints only
/// names it knows, but a wrapper or fake ssh could print anything, and
/// ssh output is never echoed blindly.
fn describe_classical(name: &str) -> String {
    let plain = name.len() <= MAX_SHOWN_NAME_LENGTH
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-@.".contains(character));
    if plain {
        format!("the classical {name}")
    } else {
        String::from("a classical method")
    }
}

/// Where the classical-first order comes from. On macOS, Apple's own
/// configuration puts ECDH P-256 first, so when that method is first the
/// cause is known; otherwise all possible causes are named.
fn order_cause(os: Os, first: &str) -> &'static str {
    if os == Os::MacOs && first == APPLE_FIRST_KEX {
        APPLE_ORDER_NOTE
    } else {
        GENERAL_ORDER_CAUSE
    }
}

const GENERAL_ORDER_CAUSE: &str = "\
The order comes from your ssh configuration (~/.ssh/config,
/etc/ssh/ssh_config or files they include) or from the defaults
of this OpenSSH version.
";

/// How to offer `method` first, for when the configuration puts a
/// classical method first.
fn configuration_fix(method: &str) -> String {
    format!(
        "To offer {method} first, add this\n\
         line to ~/.ssh/config before any Host or Match line, replacing\n\
         any KexAlgorithms line already there:\n  \
         KexAlgorithms ^{method}"
    )
}

/// The post-quantum method to recommend: an ML-KEM hybrid if supported
/// (in `MLKEM_KEX_METHODS` order), else sntrup761 under a name this client
/// knows.
fn best_post_quantum_method(supported: &[String]) -> Option<&'static str> {
    MLKEM_KEX_METHODS
        .iter()
        .map(|(method, _)| *method)
        .chain(SNTRUP_KEX_NAMES)
        .find(|method| contains(supported, method))
}

fn is_sntrup(name: &str) -> bool {
    SNTRUP_KEX_NAMES.contains(&name)
}

fn is_post_quantum(name: &str) -> bool {
    is_sntrup(name) || MLKEM_KEX_METHODS.iter().any(|(method, _)| *method == name)
}

fn rate_keys(version: &OpenSshVersion, key_types: &[String], os: Os) -> Finding {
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
    rated_finding(version, os, severity, KEYS_SUBJECT, message, explanation)
}

fn contains(names: &[String], wanted: &str) -> bool {
    names.iter().any(|name| name == wanted)
}

/// A finding about the client, starting its explanation with which client
/// was checked (and, on macOS, that other programs may use another one).
fn rated_finding(
    version: &OpenSshVersion,
    os: Os,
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
            "Checked: {} (the ssh found on your PATH).\n{}{explanation}",
            version.full(),
            which_ssh_note(os)
        ),
    }
}

/// On macOS, programs may use another ssh than the one on `PATH`.
fn which_ssh_note(os: Os) -> &'static str {
    match os {
        Os::Linux => "",
        Os::MacOs => MACOS_WHICH_SSH_NOTE,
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
    use crate::platform::Os;
    use crate::ssh::effective_config::EffectiveConfig;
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

    /// `ssh -G` output with this key exchange order and the warning on.
    fn offering(kex_order: &[&str]) -> EffectiveConfig {
        EffectiveConfig {
            kex_algorithms: names(kex_order),
            warn_weak_crypto: Some(true),
        }
    }

    /// Key exchange rated from `ssh -Q kex` alone (configuration unknown).
    fn kex_finding(kex: &[String]) -> Finding {
        rate_client(
            &ubuntu_version(),
            kex,
            &names(&CLASSICAL_KEYS),
            None,
            Os::Linux,
        )[0]
        .clone()
    }

    /// Key exchange rated from what is supported (`-Q`) and the order the
    /// configuration offers (`-G`).
    fn used_kex_finding(supported: &[String], offered: &[&str]) -> Finding {
        rate_client(
            &ubuntu_version(),
            supported,
            &names(&CLASSICAL_KEYS),
            Some(&offering(offered)),
            Os::Linux,
        )[0]
        .clone()
    }

    fn keys_finding(key_types: &[String]) -> Finding {
        rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            key_types,
            None,
            Os::Linux,
        )[1]
        .clone()
    }

    /// All findings for a client offering ML-KEM first, with the
    /// post-quantum warning set as given.
    fn findings_with_warning(warn_weak_crypto: Option<bool>) -> Vec<Finding> {
        let config = EffectiveConfig {
            kex_algorithms: names(&[MLKEM, CLASSICAL_KEX[0]]),
            warn_weak_crypto,
        };
        rate_client(
            &ubuntu_version(),
            &with(&CLASSICAL_KEX, &[MLKEM]),
            &names(&CLASSICAL_KEYS),
            Some(&config),
            Os::Linux,
        )
    }

    /// The finding that says the configuration could not be checked.
    fn configuration_not_checked() -> Finding {
        rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
            None,
            Os::Linux,
        )[2]
        .clone()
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
        let all_supported = with(&CLASSICAL_KEX, &[MLKEM, SNTRUP_OPENSSH_NAME]);
        findings.extend([
            used_kex_finding(&all_supported, &[MLKEM, CLASSICAL_KEX[0]]),
            used_kex_finding(&all_supported, &[SNTRUP_OPENSSH_NAME, CLASSICAL_KEX[0]]),
            used_kex_finding(&all_supported, &[CLASSICAL_KEX[0], MLKEM]),
            used_kex_finding(&all_supported, &CLASSICAL_KEX),
            used_kex_finding(&names(&CLASSICAL_KEX), &CLASSICAL_KEX),
        ]);
        findings.extend(key_cases.iter().map(|keys| keys_finding(keys)));
        findings.push(configuration_not_checked());
        findings.push(findings_with_warning(Some(false))[2].clone());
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
            Some(&offering(&CLASSICAL_KEX)),
            Os::Linux,
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].subject, "key exchange");
        assert_eq!(findings[1].subject, "keys");
    }

    #[test]
    fn without_configuration_an_info_line_follows_the_keys() {
        let findings = rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
            None,
            Os::Linux,
        );
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].subject, "key exchange");
        assert_eq!(findings[1].subject, "keys");
        assert_eq!(findings[2].subject, "configuration");
        assert_eq!(findings[2].severity, Severity::Info);
        assert!(
            findings[2].message.contains("not checked"),
            "{}",
            findings[2].message
        );
    }

    #[test]
    fn configuration_not_checked_explains_older_clients() {
        let explanation = configuration_not_checked().explanation;
        assert!(explanation.contains("ssh -G"), "{explanation}");
        assert!(explanation.contains("8.8"), "{explanation}");
    }

    #[test]
    fn empty_offered_list_counts_as_configuration_not_checked() {
        let findings = rate_client(
            &ubuntu_version(),
            &with(&CLASSICAL_KEX, &[MLKEM]),
            &names(&CLASSICAL_KEYS),
            Some(&offering(&[])),
            Os::Linux,
        );
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].severity, Severity::Ok);
        assert_eq!(findings[2].subject, "configuration");
    }

    #[test]
    fn detail_shows_short_version() {
        for finding in rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
            None,
            Os::Linux,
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

    // --- Key exchange in use (order from ssh -G) -------------------------

    fn one_line(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn mlkem_offered_first_is_ok() {
        for name in [MLKEM, MLKEM_NISTP256, MLKEM_NISTP384] {
            let supported = with(&CLASSICAL_KEX, &[name]);
            let finding = used_kex_finding(&supported, &[name, CLASSICAL_KEX[0]]);
            assert_eq!(finding.severity, Severity::Ok, "{name}");
            assert!(
                finding.explanation.contains(name),
                "{}",
                finding.explanation
            );
        }
    }

    #[test]
    fn sntrup_offered_first_is_warn() {
        let supported = with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]);
        let finding = used_kex_finding(&supported, &[SNTRUP_OPENSSH_NAME, CLASSICAL_KEX[0]]);
        assert_eq!(finding.severity, Severity::Warn);
    }

    #[test]
    fn order_decides_not_support() {
        // ML-KEM is supported and offered, but after a classical method: a
        // server that has both picks the classical one.
        let supported = with(&CLASSICAL_KEX, &[MLKEM]);
        let finding = used_kex_finding(&supported, &[CLASSICAL_KEX[0], MLKEM]);
        assert_eq!(finding.severity, Severity::Action);
        assert_eq!(
            finding.message,
            "post-quantum available, classical used first"
        );
        let text = one_line(&finding.explanation);
        assert!(text.contains(CLASSICAL_KEX[0]), "{text}");
        assert!(text.contains(MLKEM), "{text}");
    }

    #[test]
    fn classical_name_with_plain_characters_is_shown() {
        let supported = with(&CLASSICAL_KEX, &[MLKEM]);
        let first = "curve25519-sha256@libssh.org";
        let finding = used_kex_finding(&supported, &[first, MLKEM]);
        assert!(
            one_line(&finding.explanation).contains(first),
            "{}",
            finding.explanation
        );
    }

    #[test]
    fn unusual_first_name_is_not_echoed() {
        // A real ssh only prints names it knows, but a wrapper or fake ssh
        // could print anything: control characters, spaces, long text.
        let supported = with(&CLASSICAL_KEX, &[MLKEM]);
        let long_name = "a".repeat(65);
        for first in [
            "curve25519\u{1b}[2J",
            "private host",
            "private/path",
            long_name.as_str(),
        ] {
            let finding = used_kex_finding(&supported, &[first, MLKEM]);
            assert_eq!(finding.severity, Severity::Action, "{first:?}");
            let text = one_line(&finding.explanation);
            assert!(!finding.explanation.contains(first), "{first:?}: {text}");
            assert!(text.contains("a classical method"), "{first:?}: {text}");
        }
    }

    #[test]
    fn post_quantum_left_out_by_configuration_is_action() {
        let supported = with(&CLASSICAL_KEX, &[MLKEM]);
        let finding = used_kex_finding(&supported, &CLASSICAL_KEX);
        assert_eq!(finding.severity, Severity::Action);
        assert_eq!(finding.message, "post-quantum turned off by configuration");
    }

    #[test]
    fn configuration_fix_puts_the_best_supported_method_first() {
        // ML-KEM is preferred over sntrup761 when both are supported; with
        // only sntrup761, its name as this client knows it is used.
        let cases = [
            (
                with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME, MLKEM]),
                vec![CLASSICAL_KEX[0], SNTRUP_OPENSSH_NAME, MLKEM],
                MLKEM,
            ),
            (
                with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]),
                vec![CLASSICAL_KEX[0], SNTRUP_OPENSSH_NAME],
                SNTRUP_OPENSSH_NAME,
            ),
            (
                with(&CLASSICAL_KEX, &[MLKEM_NISTP256]),
                CLASSICAL_KEX.to_vec(),
                MLKEM_NISTP256,
            ),
        ];
        for (supported, offered, best) in cases {
            let text = one_line(&used_kex_finding(&supported, &offered).explanation);
            assert!(text.contains(&format!("KexAlgorithms ^{best}")), "{text}");
        }
    }

    #[test]
    fn configuration_fix_says_where_the_line_goes() {
        let supported = with(&CLASSICAL_KEX, &[MLKEM]);
        for offered in [vec![CLASSICAL_KEX[0], MLKEM], CLASSICAL_KEX.to_vec()] {
            let text = one_line(&used_kex_finding(&supported, &offered).explanation);
            for wanted in [
                "~/.ssh/config",
                "replacing",
                "before any Host or Match line",
            ] {
                assert!(text.contains(wanted), "{wanted}: {text}");
            }
        }
    }

    #[test]
    fn no_post_quantum_support_with_configuration_advises_an_update() {
        let finding = used_kex_finding(&names(&CLASSICAL_KEX), &CLASSICAL_KEX);
        assert_eq!(finding.severity, Severity::Action);
        assert_eq!(finding.message, "no post-quantum key exchange");
        assert!(
            finding.explanation.contains("operating system"),
            "{}",
            finding.explanation
        );
        assert!(
            !finding.explanation.contains("KexAlgorithms ^"),
            "{}",
            finding.explanation
        );
    }

    #[test]
    fn empty_supported_list_is_not_checked_even_with_configuration() {
        let finding = used_kex_finding(&[], &[MLKEM]);
        assert_eq!(finding.severity, Severity::Info);
        assert!(
            finding.message.contains("not checked"),
            "{}",
            finding.message
        );
    }

    // --- Post-quantum warning (WarnWeakCrypto) ----------------------------

    #[test]
    fn warning_switched_off_is_warn_after_the_keys() {
        let findings = findings_with_warning(Some(false));
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[2].subject, "WarnWeakCrypto");
        assert_eq!(findings[2].severity, Severity::Warn);
        assert_eq!(findings[2].message, "post-quantum warning switched off");
    }

    #[test]
    fn warning_switched_off_is_reported_even_when_key_exchange_is_ok() {
        // The warning is about servers: one without post-quantum support
        // makes the session classical whatever the client offers.
        let findings = findings_with_warning(Some(false));
        assert_eq!(findings[0].severity, Severity::Ok);
        let text = one_line(&findings[2].explanation);
        assert!(text.contains("servers"), "{text}");
    }

    #[test]
    fn warning_explanation_says_how_to_turn_it_back_on() {
        let text = one_line(&findings_with_warning(Some(false))[2].explanation);
        assert!(text.contains("WarnWeakCrypto yes"), "{text}");
        assert!(text.contains("~/.ssh/config"), "{text}");
    }

    #[test]
    fn warning_on_or_unknown_gives_no_finding() {
        // Unknown: line missing (OpenSSH before 10.1) or a value localpq
        // does not know.
        for warn_weak_crypto in [Some(true), None] {
            let findings = findings_with_warning(warn_weak_crypto);
            assert_eq!(findings.len(), 2, "{warn_weak_crypto:?}");
        }
    }

    // --- Platform -------------------------------------------------------

    /// Cases that give update advice: sntrup761 only, no post-quantum key
    /// exchange (each rated from -Q alone and with a -G order).
    fn findings_needing_an_update(os: Os) -> Vec<Finding> {
        let sntrup = with(&CLASSICAL_KEX, &[SNTRUP_OPENSSH_NAME]);
        let classical = names(&CLASSICAL_KEX);
        let keys = names(&CLASSICAL_KEYS);
        let sntrup_first = offering(&[SNTRUP_OPENSSH_NAME, CLASSICAL_KEX[0]]);
        let classical_only = offering(&CLASSICAL_KEX);
        vec![
            rate_client(&ubuntu_version(), &sntrup, &keys, None, os)[0].clone(),
            rate_client(&ubuntu_version(), &classical, &keys, None, os)[0].clone(),
            rate_client(&ubuntu_version(), &sntrup, &keys, Some(&sntrup_first), os)[0].clone(),
            rate_client(
                &ubuntu_version(),
                &classical,
                &keys,
                Some(&classical_only),
                os,
            )[0]
            .clone(),
        ]
    }

    #[test]
    fn macos_update_advice_points_to_macos_updates_and_homebrew() {
        for finding in findings_needing_an_update(Os::MacOs) {
            let text = one_line(&finding.explanation);
            for wanted in [
                "Apple's ssh is updated with macOS",
                "Software Update",
                "Homebrew",
                "another source to trust",
                "not macOS's own tools",
            ] {
                assert!(text.contains(wanted), "{wanted}: {text}");
            }
            assert!(!text.contains("Distributions"), "{text}");
        }
    }

    #[test]
    fn linux_update_advice_is_about_distributions() {
        for finding in findings_needing_an_update(Os::Linux) {
            let text = one_line(&finding.explanation);
            assert!(
                text.contains("Distributions usually keep one OpenSSH version"),
                "{text}"
            );
            assert!(!text.contains("Homebrew"), "{text}");
        }
    }

    #[test]
    fn ratings_do_not_depend_on_the_os() {
        let rated = |os: Os| -> Vec<(Severity, String, String)> {
            findings_needing_an_update(os)
                .into_iter()
                .chain(rate_client(
                    &ubuntu_version(),
                    &with(&CLASSICAL_KEX, &[MLKEM]),
                    &names(&CLASSICAL_KEYS),
                    Some(&offering(&[CLASSICAL_KEX[0], MLKEM])),
                    os,
                ))
                .map(|finding| (finding.severity, finding.subject, finding.message))
                .collect()
        };
        assert_eq!(rated(Os::Linux), rated(Os::MacOs));
    }

    const APPLE_ORDER_SENTENCE: &str =
        "On macOS this is Apple's default: /etc/ssh/crypto.conf puts ecdh-sha2-nistp256 first.";
    const WHICH_SSH_NOTE: &str =
        "macOS's own tools and some apps use Apple's /usr/bin/ssh, which may differ.";
    const APPLE_FIRST: &str = "ecdh-sha2-nistp256";

    /// Key exchange with ML-KEM supported and `offered` as the -G order.
    fn offered_kex_on(os: Os, offered: &[&str]) -> Finding {
        rate_client(
            &ubuntu_version(),
            &with(&CLASSICAL_KEX, &[MLKEM]),
            &names(&CLASSICAL_KEYS),
            Some(&offering(offered)),
            os,
        )[0]
        .clone()
    }

    #[test]
    fn apple_order_is_named_on_macos() {
        // Classical used first (Apple's order), and post-quantum left out.
        for offered in [
            vec![APPLE_FIRST, MLKEM],
            vec![APPLE_FIRST, CLASSICAL_KEX[0]],
        ] {
            let finding = offered_kex_on(Os::MacOs, &offered);
            assert_eq!(finding.severity, Severity::Action);
            let text = one_line(&finding.explanation);
            assert!(text.contains(APPLE_ORDER_SENTENCE), "{text}");
            assert!(
                text.contains("KexAlgorithms ^mlkem768x25519-sha256"),
                "{text}"
            );
        }
    }

    const GENERAL_CAUSE: &str = "The order comes from your ssh configuration";

    #[test]
    fn apple_order_replaces_the_general_cause() {
        // The cause is known, so the fix follows straight after it.
        for offered in [
            vec![APPLE_FIRST, MLKEM],
            vec![APPLE_FIRST, CLASSICAL_KEX[0]],
        ] {
            let text = one_line(&offered_kex_on(Os::MacOs, &offered).explanation);
            assert!(!text.contains(GENERAL_CAUSE), "{text}");
            assert!(
                text.contains(&format!(
                    "{APPLE_ORDER_SENTENCE} To offer mlkem768x25519-sha256 first, add this \
                     line to ~/.ssh/config before any Host or Match line"
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn general_cause_is_kept_without_apples_order() {
        for (os, offered) in [
            (Os::Linux, vec![APPLE_FIRST, MLKEM]),
            (Os::MacOs, vec![CLASSICAL_KEX[0], MLKEM]),
        ] {
            let text = one_line(&offered_kex_on(os, &offered).explanation);
            assert!(text.contains(GENERAL_CAUSE), "{os:?} {offered:?}: {text}");
        }
    }

    #[test]
    fn apple_order_is_not_named_elsewhere() {
        let cases = [
            (Os::Linux, vec![APPLE_FIRST, MLKEM]),
            // macOS, but another classical method first: not Apple's order.
            (Os::MacOs, vec![CLASSICAL_KEX[0], MLKEM]),
            // macOS, ML-KEM first: nothing to explain.
            (Os::MacOs, vec![MLKEM, APPLE_FIRST]),
        ];
        for (os, offered) in cases {
            let text = one_line(&offered_kex_on(os, &offered).explanation);
            assert!(!text.contains("crypto.conf"), "{os:?} {offered:?}: {text}");
        }
    }

    #[test]
    fn apple_order_is_not_named_without_post_quantum_support() {
        // Then the advice is to update; Apple's file is not the cause.
        let findings = rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
            Some(&offering(&[APPLE_FIRST, CLASSICAL_KEX[0]])),
            Os::MacOs,
        );
        assert!(
            !findings[0].explanation.contains("crypto.conf"),
            "{}",
            findings[0].explanation
        );
    }

    /// Every rated finding: key exchange, keys, warning off, and
    /// configuration not checked.
    fn every_rated_finding(os: Os) -> Vec<Finding> {
        let warning_off = EffectiveConfig {
            kex_algorithms: names(&[MLKEM]),
            warn_weak_crypto: Some(false),
        };
        let mut findings = rate_client(
            &ubuntu_version(),
            &with(&CLASSICAL_KEX, &[MLKEM]),
            &names(&CLASSICAL_KEYS),
            Some(&warning_off),
            os,
        );
        findings.extend(rate_client(
            &ubuntu_version(),
            &names(&CLASSICAL_KEX),
            &names(&CLASSICAL_KEYS),
            None,
            os,
        ));
        findings
    }

    #[test]
    fn macos_explanations_say_which_ssh_was_checked() {
        let findings = every_rated_finding(Os::MacOs);
        let subjects: Vec<&str> = findings.iter().map(|f| f.subject.as_str()).collect();
        assert!(subjects.contains(&"WarnWeakCrypto"), "{subjects:?}");
        assert!(subjects.contains(&"configuration"), "{subjects:?}");
        for finding in &findings {
            let text = one_line(&finding.explanation);
            assert!(text.contains(WHICH_SSH_NOTE), "{}: {text}", finding.subject);
            // Right after the line saying which ssh was checked.
            assert!(
                text.contains(&format!("(the ssh found on your PATH). {WHICH_SSH_NOTE}")),
                "{}: {text}",
                finding.subject
            );
        }
    }

    #[test]
    fn linux_explanations_have_no_which_ssh_note() {
        for finding in every_rated_finding(Os::Linux) {
            assert!(
                !finding.explanation.contains("/usr/bin/ssh"),
                "{}",
                finding.explanation
            );
        }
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
            None,
            Os::Linux,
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

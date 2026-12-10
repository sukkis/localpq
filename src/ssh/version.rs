//! Parsing of the OpenSSH client version, as printed by `ssh -V`.
//!
//! `ssh -V` prints one line to stderr, e.g.
//! `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024`:
//! the OpenSSH version, an optional distribution patch level, then the
//! crypto library after a comma. The crypto library is ignored: OpenSSH
//! implements its post-quantum key exchange itself.
//!
//! The version is shown to the user, but it does not decide the rating:
//! distributions backport changes, so what the client supports is asked
//! separately (`ssh -Q`).
//!
//! This module is pure: it works on strings only.

/// Accepted product names, longest first (`OpenSSH_` is a prefix of the
/// Windows one).
const PRODUCT_PREFIXES: [&str; 2] = ["OpenSSH_for_Windows_", "OpenSSH_"];

/// A recognised OpenSSH client version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSshVersion {
    pub major: u32,
    pub minor: u32,
    /// Portable release number, the `1` in `9.6p1`. OpenBSD's own OpenSSH
    /// has none.
    pub portable: Option<u32>,
    /// Distribution patch level, e.g. `Ubuntu-3ubuntu13.20`. Only kept if it
    /// consists of plain characters, because it is printed.
    pub distro: Option<String>,
}

impl OpenSshVersion {
    /// Version only, e.g. `OpenSSH 9.6p1`.
    pub fn short(&self) -> String {
        match self.portable {
            Some(portable) => format!("OpenSSH {}.{}p{}", self.major, self.minor, portable),
            None => format!("OpenSSH {}.{}", self.major, self.minor),
        }
    }

    /// Version with distribution patch level, e.g.
    /// `OpenSSH 9.6p1 Ubuntu-3ubuntu13.20`.
    pub fn full(&self) -> String {
        match &self.distro {
            Some(distro) => format!("{} {}", self.short(), distro),
            None => self.short(),
        }
    }
}

/// Parse the output of `ssh -V`. Only the first line is used. Returns `None`
/// if it does not start with a recognisable OpenSSH version.
pub fn parse_version(output: &str) -> Option<OpenSshVersion> {
    let first_line = output.lines().next()?;

    // Everything before the first comma: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20".
    let openssh_part = first_line.split(',').next()?;
    let (product, distro) = match openssh_part.split_once(' ') {
        Some((product, distro)) => (product, Some(distro)),
        None => (openssh_part, None),
    };

    let version_text = PRODUCT_PREFIXES
        .iter()
        .find_map(|prefix| product.strip_prefix(prefix))?;

    let (numbers, portable) = match version_text.split_once('p') {
        Some((numbers, portable)) => (numbers, Some(parse_number(portable)?)),
        None => (version_text, None),
    };
    let (major, minor) = numbers.split_once('.')?;

    Some(OpenSshVersion {
        major: parse_number(major)?,
        minor: parse_number(minor)?,
        portable,
        distro: distro.filter(|text| is_plain(text)).map(String::from),
    })
}

/// A non-empty run of ASCII digits as a number. (`str::parse` alone would
/// also accept a leading `+`.)
fn parse_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Safe to print: non-empty, only letters, digits and `.-+~_:`.
fn is_plain(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-+~_:".contains(character))
}

#[cfg(test)]
mod tests {
    use super::{OpenSshVersion, parse_version};

    fn version(
        major: u32,
        minor: u32,
        portable: Option<u32>,
        distro: Option<&str>,
    ) -> OpenSshVersion {
        OpenSshVersion {
            major,
            minor,
            portable,
            distro: distro.map(String::from),
        }
    }

    // --- Recognised formats ---

    #[test]
    fn parses_ubuntu_version_with_distro_suffix() {
        assert_eq!(
            parse_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n"),
            Some(version(9, 6, Some(1), Some("Ubuntu-3ubuntu13.20")))
        );
    }

    #[test]
    fn parses_two_digit_major_version() {
        assert_eq!(
            parse_version("OpenSSH_10.0p2 Debian-5, OpenSSL 3.5.1 1 Jul 2025"),
            Some(version(10, 0, Some(2), Some("Debian-5")))
        );
    }

    #[test]
    fn parses_version_without_distro_suffix() {
        assert_eq!(
            parse_version("OpenSSH_9.9p1, OpenSSL 3.2.4 11 Feb 2025"),
            Some(version(9, 9, Some(1), None))
        );
    }

    #[test]
    fn parses_openbsd_version_without_portable_release() {
        assert_eq!(
            parse_version("OpenSSH_10.6, LibreSSL 4.2.0"),
            Some(version(10, 6, None, None))
        );
    }

    #[test]
    fn parses_windows_version() {
        assert_eq!(
            parse_version("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2"),
            Some(version(9, 5, Some(1), None))
        );
    }

    #[test]
    fn parses_version_without_library_part() {
        assert_eq!(
            parse_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"),
            Some(version(9, 6, Some(1), Some("Ubuntu-3ubuntu13.20")))
        );
    }

    #[test]
    fn ignores_crlf_and_later_lines() {
        assert_eq!(
            parse_version("OpenSSH_9.9p1, OpenSSL 3.2.4 11 Feb 2025\r\nsecond line\n"),
            Some(version(9, 9, Some(1), None))
        );
    }

    // --- Distro suffix is printed later, so only safe characters are kept ---

    #[test]
    fn drops_distro_suffix_with_unexpected_characters() {
        assert_eq!(
            parse_version("OpenSSH_9.6p1 Ubuntu\u{1b}[31m, OpenSSL 3.0.13 30 Jan 2024"),
            Some(version(9, 6, Some(1), None))
        );
    }

    // --- Unrecognised output ---

    #[test]
    fn rejects_empty_output() {
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn rejects_error_message() {
        assert_eq!(parse_version("ssh: illegal option -- V"), None);
    }

    #[test]
    fn rejects_other_ssh_implementation() {
        assert_eq!(parse_version("Dropbear v2022.83"), None);
    }

    #[test]
    fn rejects_text_before_openssh() {
        assert_eq!(
            parse_version("warning: OpenSSH_9.6p1, OpenSSL 3.0.13"),
            None
        );
    }

    #[test]
    fn rejects_missing_minor_version() {
        assert_eq!(parse_version("OpenSSH_9, OpenSSL 3.0.13"), None);
    }

    #[test]
    fn rejects_non_numeric_version() {
        assert_eq!(parse_version("OpenSSH_x.y, OpenSSL 3.0.13"), None);
    }

    #[test]
    fn rejects_portable_marker_without_number() {
        assert_eq!(parse_version("OpenSSH_9.6p, OpenSSL 3.0.13"), None);
    }

    #[test]
    fn rejects_trailing_garbage_after_version() {
        assert_eq!(parse_version("OpenSSH_9.6p1x, OpenSSL 3.0.13"), None);
    }

    // --- Display ---

    #[test]
    fn short_form_has_version_only() {
        let parsed = version(9, 6, Some(1), Some("Ubuntu-3ubuntu13.20"));
        assert_eq!(parsed.short(), "OpenSSH 9.6p1");
    }

    #[test]
    fn short_form_without_portable_release() {
        assert_eq!(version(10, 6, None, None).short(), "OpenSSH 10.6");
    }

    #[test]
    fn full_form_includes_distro_suffix() {
        let parsed = version(9, 6, Some(1), Some("Ubuntu-3ubuntu13.20"));
        assert_eq!(parsed.full(), "OpenSSH 9.6p1 Ubuntu-3ubuntu13.20");
    }

    #[test]
    fn full_form_without_distro_suffix_equals_short_form() {
        assert_eq!(version(9, 9, Some(1), None).full(), "OpenSSH 9.9p1");
    }
}

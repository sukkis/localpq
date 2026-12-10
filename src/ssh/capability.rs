//! What the local OpenSSH client supports, as reported by `ssh -Q`.
//!
//! `ssh -Q kex` lists the supported key exchange methods and `ssh -Q key`
//! the supported key types, one name per line. These lists, not the version
//! number, decide the rating, because distributions backport changes.
//!
//! This module is pure: it works on strings only.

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

#[cfg(test)]
mod tests {
    use super::parse_algorithm_list;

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
}

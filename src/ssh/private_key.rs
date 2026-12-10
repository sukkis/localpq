//! Recognising private key files by their first line.
//!
//! When a directory contains a file without a matching `.pub`, localpq needs
//! to know whether it is a lone private key (worth reporting) or something
//! else (config, known_hosts, notes; ignored). Every common private key format
//! starts with a fixed marker line, e.g. `-----BEGIN OPENSSH PRIVATE KEY-----`,
//! so the marker alone answers the question.
//!
//! Privacy: the caller reads at most `PRIVATE_KEY_HEADER_LIMIT` bytes from the
//! start of the file, and this module only answers yes or no. No key
//! material is read, kept or returned. Pure: no file access here.
//!
//! Recognised: PEM-style markers `-----BEGIN ... PRIVATE KEY-----` (OpenSSH,
//! RSA, DSA, EC, PKCS#8, encrypted PKCS#8). Not recognised: PuTTY `.ppk`
//! files; they need a different hint and come with Windows support.

/// How many bytes from the start of a file the caller needs to read. Enough
/// for the longest marker line plus a line ending.
pub const PRIVATE_KEY_HEADER_LIMIT: usize = 64;

/// True if the first line of `start_of_file` is a private key marker.
/// `start_of_file` may be cut off anywhere after the marker.
pub fn looks_like_private_key(start_of_file: &[u8]) -> bool {
    let first_line_bytes = start_of_file
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default();

    let Ok(first_line) = std::str::from_utf8(first_line_bytes) else {
        return false; // Binary data, not a text marker.
    };
    let first_line = first_line.trim_end(); // Drops a Windows `\r`.

    first_line.starts_with("-----BEGIN ") && first_line.ends_with("PRIVATE KEY-----")
}

#[cfg(test)]
mod tests {
    use super::{PRIVATE_KEY_HEADER_LIMIT, looks_like_private_key};

    #[test]
    fn recognises_pem_style_private_key_markers() {
        let markers = [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        ];
        for marker in markers {
            let start_of_file = format!("{marker}\nb3BlbnNzaC1rZXktdjEAAAAA\n");
            assert!(looks_like_private_key(start_of_file.as_bytes()), "{marker}");
        }
    }

    #[test]
    fn accepts_windows_line_endings() {
        assert!(looks_like_private_key(
            b"-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3Blbn\r\n"
        ));
    }

    #[test]
    fn accepts_marker_without_newline_within_limit() {
        // The caller may cut the read off before the end of the first line.
        assert!(looks_like_private_key(
            b"-----BEGIN OPENSSH PRIVATE KEY-----"
        ));
    }

    #[test]
    fn longest_marker_fits_within_header_limit() {
        let longest = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n";
        assert!(longest.len() <= PRIVATE_KEY_HEADER_LIMIT);
    }

    #[test]
    fn ignores_public_keys_and_certificates() {
        let not_private = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@example.com\n",
            "-----BEGIN PUBLIC KEY-----\n",
            "---- BEGIN SSH2 PUBLIC KEY ----\n",
            "-----BEGIN CERTIFICATE-----\n",
        ];
        for content in not_private {
            assert!(!looks_like_private_key(content.as_bytes()), "{content}");
        }
    }

    #[test]
    fn ignores_other_ssh_files() {
        let not_private = [
            "Host example.com\n    User user\n",
            "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\n",
            "# notes about my keys\n",
        ];
        for content in not_private {
            assert!(!looks_like_private_key(content.as_bytes()), "{content}");
        }
    }

    #[test]
    fn marker_must_be_on_first_line() {
        assert!(!looks_like_private_key(
            b"some text\n-----BEGIN OPENSSH PRIVATE KEY-----\n"
        ));
    }

    #[test]
    fn ignores_empty_and_binary_files() {
        assert!(!looks_like_private_key(b""));
        assert!(!looks_like_private_key(&[0xff, 0xfe, 0x00, 0x2d, 0x2d]));
    }
}

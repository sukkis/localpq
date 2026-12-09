//! Parsing of OpenSSH public key lines, as found in `*.pub` files.
//!
//! A line looks like `<key type> <base64 key data> [comment]`, e.g.
//! `ssh-ed25519 AAAAC3Nz... user@example.com`. We keep the key type (used
//! to classify the key) and the base64 key data (used to read the RSA key
//! size). The comment is dropped on purpose: it often contains user and host
//! names, and localpq never prints it.
//!
//! This module is pure: it works on strings and never touches the file system.

/// The parts of a public key line that localpq uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyLine {
    /// Key type as written in the line, e.g. `ssh-ed25519` or `ssh-rsa`.
    pub key_type: String,
    /// Base64-encoded key data, not yet decoded or validated.
    pub blob: String,
}

/// Why a line could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// The line is empty or contains only whitespace.
    Empty,
    /// The line has a key type but no key data.
    Malformed,
}

/// Parse one public key line. Fields are separated by spaces or tabs;
/// everything after the key data is the comment and is ignored.
pub fn parse_line(line: &str) -> Result<PublicKeyLine, ParseError> {
    let mut fields = line.split_whitespace();

    let key_type = fields.next().ok_or(ParseError::Empty)?;
    let blob = fields.next().ok_or(ParseError::Malformed)?;

    Ok(PublicKeyLine {
        key_type: key_type.to_string(),
        blob: blob.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::{ParseError, PublicKeyLine, parse_line};

    // Synthetic Ed25519 key data (not a real key): the key type followed by
    // 32 bytes 0x00..0x1f, base64 encoded.
    const ED25519_BLOB: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn expected_ed25519() -> PublicKeyLine {
        PublicKeyLine {
            key_type: String::from("ssh-ed25519"),
            blob: String::from(ED25519_BLOB),
        }
    }

    #[test]
    fn parses_line_with_comment() {
        let line = format!("ssh-ed25519 {ED25519_BLOB} user@example.com");
        assert_eq!(parse_line(&line), Ok(expected_ed25519()));
    }

    #[test]
    fn parses_line_without_comment() {
        let line = format!("ssh-ed25519 {ED25519_BLOB}");
        assert_eq!(parse_line(&line), Ok(expected_ed25519()));
    }

    #[test]
    fn parses_line_with_spaces_in_comment() {
        let line = format!("ssh-ed25519 {ED25519_BLOB} work laptop key");
        assert_eq!(parse_line(&line), Ok(expected_ed25519()));
    }

    #[test]
    fn ignores_surrounding_whitespace_and_crlf() {
        let line = format!("  ssh-ed25519 {ED25519_BLOB} user@example.com\r\n");
        assert_eq!(parse_line(&line), Ok(expected_ed25519()));
    }

    #[test]
    fn accepts_tab_as_separator() {
        let line = format!("ssh-ed25519\t{ED25519_BLOB}\tuser@example.com");
        assert_eq!(parse_line(&line), Ok(expected_ed25519()));
    }

    #[test]
    fn empty_line_is_rejected() {
        assert_eq!(parse_line(""), Err(ParseError::Empty));
    }

    #[test]
    fn whitespace_only_line_is_rejected() {
        assert_eq!(parse_line("   \t \n"), Err(ParseError::Empty));
    }

    #[test]
    fn line_with_only_key_type_is_malformed() {
        assert_eq!(parse_line("ssh-ed25519"), Err(ParseError::Malformed));
    }
}

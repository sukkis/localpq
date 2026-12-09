//! Parsing of OpenSSH public key lines, as found in `*.pub` files.
//!
//! A line looks like `<key type> <base64 key data> [comment]`, e.g.
//! `ssh-ed25519 AAAAC3Nz... user@example.com`. We keep the key type (used
//! to classify the key) and the base64 key data (used to read the RSA key
//! size). The comment is dropped on purpose: it often contains user and host
//! names, and localpq never prints it.
//!
//! The key data, once base64-decoded, is a sequence of fields, each prefixed
//! with its length as a 4-byte big-endian number (RFC 4253, section 6.6). For
//! RSA keys we read it to find the key size.
//!
//! This module is pure: it works on strings and bytes and never touches the
//! file system.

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

/// The decoded key data is not valid RSA key data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDataError;

/// Size in bits of an RSA public key (plain or certificate), read from its
/// base64-decoded key data. This is the number `ssh-keygen -l` reports.
///
/// Layout: key type, [nonce, for certificates only], exponent e, modulus n.
/// Anything after n is ignored.
pub fn rsa_key_bits(key_data: &[u8]) -> Result<u32, KeyDataError> {
    let (key_type, rest) = split_field(key_data)?;

    let rest = match key_type {
        b"ssh-rsa" => rest,
        b"ssh-rsa-cert-v01@openssh.com" => {
            let (_nonce, rest) = split_field(rest)?;
            rest
        }
        _ => return Err(KeyDataError),
    };

    let (_exponent, rest) = split_field(rest)?;
    let (modulus, _rest) = split_field(rest)?;

    bit_length(modulus).ok_or(KeyDataError)
}

/// Split off one field: a 4-byte big-endian length followed by that many
/// bytes. Returns the field and the data after it.
fn split_field(data: &[u8]) -> Result<(&[u8], &[u8]), KeyDataError> {
    let (length_bytes, rest) = data.split_first_chunk::<4>().ok_or(KeyDataError)?;
    let length = usize::try_from(u32::from_be_bytes(*length_bytes)).map_err(|_| KeyDataError)?;

    if rest.len() < length {
        return Err(KeyDataError);
    }
    Ok(rest.split_at(length))
}

/// Number of significant bits in a big-endian unsigned number, ignoring
/// leading zero bytes. `None` if the number is zero.
fn bit_length(number: &[u8]) -> Option<u32> {
    let first_nonzero = number.iter().position(|&byte| byte != 0)?;
    let significant = &number[first_nonzero..];

    let byte_count = u32::try_from(significant.len()).ok()?;
    let unused_bits_in_first_byte = significant[0].leading_zeros();

    byte_count
        .checked_mul(8)
        .map(|bits| bits - unused_bits_in_first_byte)
}

#[cfg(test)]
mod tests {
    use super::{KeyDataError, ParseError, PublicKeyLine, parse_line, rsa_key_bits};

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

    // --- RSA key size -------------------------------------------------

    /// Encode a field as in SSH key data: 4-byte big-endian length, then bytes.
    fn field(bytes: &[u8]) -> Vec<u8> {
        let length = u32::try_from(bytes.len()).unwrap();
        let mut encoded = length.to_be_bytes().to_vec();
        encoded.extend_from_slice(bytes);
        encoded
    }

    /// Synthetic RSA key data with exponent 65537 and the given modulus bytes.
    fn rsa_key_data(modulus: &[u8]) -> Vec<u8> {
        let mut data = field(b"ssh-rsa");
        data.extend(field(&[0x01, 0x00, 0x01]));
        data.extend(field(modulus));
        data
    }

    /// A modulus of `byte_count` bytes starting with `first_byte`, preceded by
    /// the 0x00 sign byte SSH adds when the top bit is set.
    fn modulus(first_byte: u8, byte_count: usize) -> Vec<u8> {
        let mut bytes = vec![0x00, first_byte];
        bytes.resize(byte_count + 1, 0xab);
        bytes
    }

    #[test]
    fn reads_2048_bit_rsa_key() {
        let data = rsa_key_data(&modulus(0xc3, 256));
        assert_eq!(rsa_key_bits(&data), Ok(2048));
    }

    #[test]
    fn reads_3072_bit_rsa_key() {
        let data = rsa_key_data(&modulus(0x80, 384));
        assert_eq!(rsa_key_bits(&data), Ok(3072));
    }

    #[test]
    fn counts_bits_when_top_bit_is_not_set() {
        // 0x7f has its top bit clear, so no sign byte and 128 * 8 - 1 bits.
        let mut bytes = vec![0x7f];
        bytes.resize(128, 0xab);
        assert_eq!(rsa_key_bits(&rsa_key_data(&bytes)), Ok(1023));
    }

    #[test]
    fn reads_rsa_certificate_key_size() {
        // Certificate layout (OpenSSH PROTOCOL.certkeys): key type, nonce,
        // e, n, then more certificate fields that we do not need.
        let mut data = field(b"ssh-rsa-cert-v01@openssh.com");
        data.extend(field(&[0x5a; 32]));
        data.extend(field(&[0x01, 0x00, 0x01]));
        data.extend(field(&modulus(0xc3, 256)));
        data.extend(field(b"remaining certificate fields"));
        assert_eq!(rsa_key_bits(&data), Ok(2048));
    }

    #[test]
    fn rejects_non_rsa_key_data() {
        let mut data = field(b"ssh-ed25519");
        data.extend(field(&[0x01; 32]));
        assert_eq!(rsa_key_bits(&data), Err(KeyDataError));
    }

    #[test]
    fn rejects_empty_key_data() {
        assert_eq!(rsa_key_bits(&[]), Err(KeyDataError));
    }

    #[test]
    fn rejects_truncated_key_data() {
        let data = rsa_key_data(&modulus(0xc3, 256));
        assert_eq!(rsa_key_bits(&data[..data.len() - 1]), Err(KeyDataError));
    }

    #[test]
    fn rejects_missing_modulus() {
        let mut data = field(b"ssh-rsa");
        data.extend(field(&[0x01, 0x00, 0x01]));
        assert_eq!(rsa_key_bits(&data), Err(KeyDataError));
    }

    #[test]
    fn rejects_zero_modulus() {
        assert_eq!(
            rsa_key_bits(&rsa_key_data(&[0x00, 0x00])),
            Err(KeyDataError)
        );
    }
}

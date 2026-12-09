//! Minimal base64 decoder (RFC 4648, standard alphabet, `=` padding).
//!
//! Public key files store the key data as base64. localpq decodes it only to
//! read details such as the RSA key size. Written by hand to keep the project
//! free of dependencies. Only the padded standard form that OpenSSH writes is
//! accepted; anything else is an error.
//!
//! Lenient on one point: unused bits in the last character before padding
//! are ignored (e.g. `Zh==` decodes like `Zg==`), as they carry no data.

/// The input is not valid padded standard base64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

/// Decode padded standard base64 into bytes.
///
/// Works in groups of 4 characters (24 bits), each giving 3 bytes. Only the
/// last group may end in `=` or `==`, giving 2 or 1 bytes instead.
pub fn decode(input: &str) -> Result<Vec<u8>, DecodeError> {
    let characters = input.as_bytes();
    if !characters.len().is_multiple_of(4) {
        return Err(DecodeError);
    }

    let group_count = characters.len() / 4;
    let mut output = Vec::with_capacity(group_count * 3);

    for (index, group) in characters.chunks(4).enumerate() {
        let is_last_group = index == group_count - 1;
        let padding = padding_length(group, is_last_group)?;

        // Collect the 6-bit values of the non-padding characters into 24 bits.
        let mut bits: u32 = 0;
        for &character in &group[..4 - padding] {
            bits = (bits << 6) | u32::from(sextet(character)?);
        }
        bits <<= 6 * padding;

        // `bits` holds 24 bits in the low three bytes of the u32.
        let [_, first, second, third] = bits.to_be_bytes();
        let group_bytes = [first, second, third];
        output.extend_from_slice(&group_bytes[..3 - padding]);
    }

    Ok(output)
}

/// Number of `=` characters at the end of a 4-character group (0, 1 or 2).
/// Padding is only allowed in the last group.
fn padding_length(group: &[u8], is_last_group: bool) -> Result<usize, DecodeError> {
    let padding = match group {
        [_, _, b'=', b'='] => 2,
        [_, _, _, b'='] => 1,
        _ => 0,
    };

    if padding > 0 && !is_last_group {
        return Err(DecodeError);
    }
    Ok(padding)
}

/// The 6-bit value of one base64 character.
fn sextet(character: u8) -> Result<u8, DecodeError> {
    match character {
        b'A'..=b'Z' => Ok(character - b'A'),
        b'a'..=b'z' => Ok(character - b'a' + 26),
        b'0'..=b'9' => Ok(character - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(DecodeError),
    }
}

#[cfg(test)]
mod tests {
    use super::{DecodeError, decode};

    // Test vectors from RFC 4648, section 10.
    #[test]
    fn decodes_rfc4648_test_vectors() {
        assert_eq!(decode(""), Ok(b"".to_vec()));
        assert_eq!(decode("Zg=="), Ok(b"f".to_vec()));
        assert_eq!(decode("Zm8="), Ok(b"fo".to_vec()));
        assert_eq!(decode("Zm9v"), Ok(b"foo".to_vec()));
        assert_eq!(decode("Zm9vYg=="), Ok(b"foob".to_vec()));
        assert_eq!(decode("Zm9vYmE="), Ok(b"fooba".to_vec()));
        assert_eq!(decode("Zm9vYmFy"), Ok(b"foobar".to_vec()));
    }

    #[test]
    fn decodes_all_alphabet_characters() {
        // The whole alphabet in order: character n has value n, so every range
        // boundary (A/Z, a/z, 0/9, +, /) is checked. Expected bytes computed
        // with an independent implementation (Python's base64 module).
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let expected = vec![
            0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14,
            0x93, 0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92,
            0x59, 0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7,
            0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf,
        ];
        assert_eq!(decode(alphabet), Ok(expected));
    }

    #[test]
    fn decodes_ssh_key_data() {
        // Synthetic Ed25519 key data: length-prefixed "ssh-ed25519",
        // then length-prefixed 32 bytes 0x00..0x1f.
        let decoded =
            decode("AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f").unwrap();

        let mut expected = vec![0, 0, 0, 11];
        expected.extend_from_slice(b"ssh-ed25519");
        expected.extend_from_slice(&[0, 0, 0, 32]);
        expected.extend(0u8..32);

        assert_eq!(decoded, expected);
    }

    #[test]
    fn rejects_length_not_multiple_of_four() {
        assert_eq!(decode("Zg"), Err(DecodeError));
        assert_eq!(decode("Zm9vY"), Err(DecodeError));
    }

    #[test]
    fn rejects_invalid_characters() {
        // Each input has a valid length (a multiple of 4 bytes), so only the
        // character check can reject it. "ä" is 2 bytes in UTF-8.
        assert_eq!(decode("Zm9!"), Err(DecodeError));
        assert_eq!(decode("Zm 9"), Err(DecodeError));
        assert_eq!(decode("Zmä"), Err(DecodeError));
    }

    #[test]
    fn rejects_url_safe_alphabet() {
        assert_eq!(decode("-_-_"), Err(DecodeError));
    }

    #[test]
    fn rejects_misplaced_padding() {
        assert_eq!(decode("Z==="), Err(DecodeError));
        assert_eq!(decode("===="), Err(DecodeError));
        assert_eq!(decode("Zg=a"), Err(DecodeError));
        assert_eq!(decode("Zg==Zm9v"), Err(DecodeError));
    }
}

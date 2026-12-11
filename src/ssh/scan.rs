//! Scanning one directory for SSH keys.
//!
//! This is where localpq touches the file system. For one directory (no
//! recursion) it produces one finding per relevant file:
//!
//! - `*.pub`: the first non-empty line is parsed and the key rated. Extra
//!   lines, unreadable files and invalid lines give Info findings.
//! - A file with a matching `.pub` (the private key of a pair) is never
//!   opened.
//! - Any other file: at most `PRIVATE_KEY_HEADER_LIMIT` bytes are read to see
//!   whether it is a lone private key (Info finding); otherwise it is ignored.
//! - Directories, symlinks to directories and special files (sockets, named
//!   pipes) are skipped. Symlinks to files are followed.
//!
//! Key comments are never put into findings. Findings are sorted by file name.

use crate::base64;
use crate::finding::{Finding, Severity};
use crate::ssh::classify::{classify_key, is_recognised_key_type};
use crate::ssh::private_key::{PRIVATE_KEY_HEADER_LIMIT, looks_like_private_key};
use crate::ssh::pubkey::{parse_line, rsa_key_bits};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

const PUBLIC_KEY_EXTENSION: &str = ".pub";

/// Largest `.pub` file read, in bytes. Real public keys and certificates are
/// a few KiB at most; anything bigger is not read in full.
pub(crate) const PUBLIC_KEY_SIZE_LIMIT: usize = 64 * 1024;

/// Shown in place of a key type localpq does not know by name.
const UNKNOWN_TYPE_DETAIL: &str = "unknown type";

// Explanations for files that could not be assessed (shown with --explain).

const UNREADABLE_EXPLANATION: &str = "\
localpq could not read this file (for example because of its
permissions), so it was not assessed.";

const EMPTY_EXPLANATION: &str = "\
This .pub file is empty, so there is no key to assess.";

const INVALID_EXPLANATION: &str = "\
The first line does not look like a public key, which should be a
key type followed by key data (e.g. ssh-ed25519 AAAA...).";

const TOO_LARGE_EXPLANATION: &str = "\
This file is larger than 64 KiB. A public key is much smaller, so
this is probably not a key file; localpq did not read it.";
const BROKEN_LINK_EXPLANATION: &str = "\
This is a symbolic link to a file that does not exist (or a link that
leads back to itself). If the key it pointed to has moved, update or
remove the link.";
const EXTRA_LINES_EXPLANATION: &str = "\
This file contains more than one line. A .pub file normally holds
one key; localpq checked only the first.";

/// Scan one directory (not its subdirectories) and return findings sorted by
/// file name. Fails only if the directory itself cannot be read.
pub fn scan_directory(dir: &Path) -> io::Result<Vec<Finding>> {
    let entries = scannable_entries(dir)?;
    let mut findings = Vec::new();

    for (file_name, kind) in &entries {
        let path = dir.join(file_name);
        let subject = file_name.to_string_lossy();

        if *kind == EntryKind::BrokenPublicKeyLink {
            findings.push(info(
                &subject,
                "broken link",
                "link points nowhere, not assessed",
                BROKEN_LINK_EXPLANATION,
            ));
        } else if is_public_key_file(file_name) {
            findings.extend(scan_public_key_file(&path, &subject));
        } else if has_public_key_partner(file_name, &entries) {
            // Private key of a pair: everything we need is in the .pub file.
            continue;
        } else if starts_like_private_key(&path) {
            findings.push(lone_private_key_finding(&path, &subject));
        }
    }

    Ok(findings)
}

/// What a directory entry worth looking at is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    /// A regular file, or a symlink to one.
    File,
    /// A symlink named `*.pub` that leads to nothing: a missing target or a
    /// loop.
    BrokenPublicKeyLink,
}

/// The entries of `dir` worth looking at, sorted by name: regular files and
/// broken `*.pub` symlinks. Symlinks are followed, so a symlink to a file
/// counts and a symlink to a directory does not. Other entries that cannot
/// be inspected are left out.
fn scannable_entries(dir: &Path) -> io::Result<BTreeMap<OsString, EntryKind>> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let kind = match fs::metadata(entry.path()) {
            Ok(metadata) if metadata.is_file() => Some(EntryKind::File),
            Ok(_) => None,
            Err(_) if is_public_key_file(&file_name) && is_symlink(&entry.path()) => {
                Some(EntryKind::BrokenPublicKeyLink)
            }
            Err(_) => None,
        };
        if let Some(kind) = kind {
            entries.insert(file_name, kind);
        }
    }
    Ok(entries)
}

/// Whether `path` itself is a symlink (not followed).
fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_public_key_file(file_name: &OsStr) -> bool {
    file_name.to_string_lossy().ends_with(PUBLIC_KEY_EXTENSION)
}

fn has_public_key_partner(file_name: &OsStr, entries: &BTreeMap<OsString, EntryKind>) -> bool {
    let mut partner = file_name.to_os_string();
    partner.push(PUBLIC_KEY_EXTENSION);
    entries.contains_key(&partner)
}

/// Findings for one `.pub` file: the rating of its first non-empty line, plus
/// an Info finding if more lines follow.
fn scan_public_key_file(path: &Path, subject: &str) -> Vec<Finding> {
    let content = match read_public_key_file(path) {
        Ok(content) => content,
        Err(PublicKeyFileError::TooLarge) => {
            return vec![info(
                subject,
                "too large",
                "larger than 64 KiB, not assessed",
                TOO_LARGE_EXPLANATION,
            )];
        }
        Err(PublicKeyFileError::Unreadable) => {
            return vec![info(
                subject,
                "unreadable",
                "could not be read, not assessed",
                UNREADABLE_EXPLANATION,
            )];
        }
    };

    let mut lines = content.lines().filter(|line| !line.trim().is_empty());
    let Some(first_line) = lines.next() else {
        return vec![info(
            subject,
            "empty",
            "empty file, not assessed",
            EMPTY_EXPLANATION,
        )];
    };

    let mut findings = vec![assess_public_key_line(first_line, subject)];

    let extra_line_count = lines.count();
    if extra_line_count > 0 {
        findings.push(info(
            subject,
            &format!("{extra_line_count} more lines"),
            "only the first key was checked",
            EXTRA_LINES_EXPLANATION,
        ));
    }
    findings
}

/// Why a `.pub` file's text could not be had.
enum PublicKeyFileError {
    /// Larger than `PUBLIC_KEY_SIZE_LIMIT`.
    TooLarge,
    /// Could not be opened or read, or is not valid UTF-8.
    Unreadable,
}

/// Read a `.pub` file as text, reading at most one byte more than
/// `PUBLIC_KEY_SIZE_LIMIT` (enough to tell that it is too large).
fn read_public_key_file(path: &Path) -> Result<String, PublicKeyFileError> {
    let file = File::open(path).map_err(|_| PublicKeyFileError::Unreadable)?;

    let read_limit = u64::try_from(PUBLIC_KEY_SIZE_LIMIT + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| PublicKeyFileError::Unreadable)?;

    if bytes.len() > PUBLIC_KEY_SIZE_LIMIT {
        return Err(PublicKeyFileError::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| PublicKeyFileError::Unreadable)
}

/// Rate one public key line. The comment is dropped by `parse_line` and never
/// reaches the finding.
fn assess_public_key_line(line: &str, subject: &str) -> Finding {
    let Ok(key) = parse_line(line) else {
        return info(
            subject,
            "invalid",
            "not a valid public key, not assessed",
            INVALID_EXPLANATION,
        );
    };

    // Key size is only needed (and only readable) for RSA keys and certificates.
    let rsa_bits = if key.key_type.starts_with("ssh-rsa") {
        base64::decode(&key.blob)
            .ok()
            .and_then(|key_data| rsa_key_bits(&key_data).ok())
    } else {
        None
    };

    // Show only exact, known key type names: anything else may be private,
    // e.g. the host name at the start of a pasted known_hosts line.
    let detail = if !is_recognised_key_type(&key.key_type) {
        String::from(UNKNOWN_TYPE_DETAIL)
    } else if let Some(bits) = rsa_bits {
        format!("{} {bits} bit", key.key_type)
    } else {
        key.key_type.clone()
    };

    let assessment = classify_key(&key.key_type, rsa_bits);
    Finding {
        severity: assessment.severity,
        subject: subject.to_string(),
        detail,
        message: assessment.message,
        explanation: assessment.explanation,
    }
}

/// Read at most `PRIVATE_KEY_HEADER_LIMIT` bytes and check for a private key
/// marker. Any read problem means "no".
fn starts_like_private_key(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };

    let mut start_of_file = Vec::with_capacity(PRIVATE_KEY_HEADER_LIMIT);
    let limit = u64::try_from(PRIVATE_KEY_HEADER_LIMIT).unwrap_or(u64::MAX);
    if file.take(limit).read_to_end(&mut start_of_file).is_err() {
        return false;
    }

    looks_like_private_key(&start_of_file)
}

fn lone_private_key_finding(path: &Path, subject: &str) -> Finding {
    let path = path.display();
    info(
        subject,
        "private key only",
        "no .pub file, not assessed",
        &format!(
            "This is a private key without its public key (.pub) next to it.\n\
             localpq never reads private keys, so it cannot tell what kind of\n\
             key this is. To check it, create the public key next to it:\n  \
             ssh-keygen -y -f {path} > {path}.pub"
        ),
    )
}

fn info(subject: &str, detail: &str, message: &str, explanation: &str) -> Finding {
    Finding {
        severity: Severity::Info,
        subject: subject.to_string(),
        detail: detail.to_string(),
        message: message.to_string(),
        explanation: explanation.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{PUBLIC_KEY_SIZE_LIMIT, scan_directory};
    use crate::finding::{Finding, Severity};
    use crate::ssh::private_key::PRIVATE_KEY_HEADER_LIMIT;
    use crate::test_support::{ED25519_BLOB, TestDir, ed25519_line};
    use std::fs;

    // Synthetic RSA key data (not a real key) with a 2048-bit modulus.
    const RSA_2048_PREFIX: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDD";

    fn rsa_2048_blob() -> String {
        format!("{RSA_2048_PREFIX}{}", "q6ur".repeat(85))
    }

    fn subjects(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.subject.as_str()).collect()
    }

    // --- Basics -----------------------------------------------------------

    #[test]
    fn empty_directory_has_no_findings() {
        let dir = TestDir::new("empty");
        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    #[test]
    fn missing_directory_is_an_error() {
        let dir = TestDir::new("missing");
        assert!(scan_directory(&dir.path().join("does-not-exist")).is_err());
    }

    #[test]
    fn rates_ed25519_public_key() {
        let dir = TestDir::new("ed25519");
        dir.write("id_ed25519.pub", &ed25519_line("user@example.com"));

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].subject, "id_ed25519.pub");
        assert_eq!(findings[0].detail, "ssh-ed25519");
    }

    #[test]
    fn rates_rsa_public_key_by_size() {
        let dir = TestDir::new("rsa");
        dir.write(
            "id_rsa.pub",
            &format!("ssh-rsa {} user@example.com\n", rsa_2048_blob()),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Action);
        assert_eq!(findings[0].detail, "ssh-rsa 2048 bit");
    }

    #[test]
    fn findings_are_sorted_by_file_name() {
        let dir = TestDir::new("sorted");
        dir.write("c.pub", &ed25519_line("user@example.com"));
        dir.write("a.pub", &ed25519_line("user@example.com"));
        dir.write("b.pub", &ed25519_line("user@example.com"));

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["a.pub", "b.pub", "c.pub"]);
    }

    // --- Privacy ----------------------------------------------------------

    #[test]
    fn key_comment_never_appears_in_findings() {
        // The comment in every kind of key line localpq rates: known type,
        // RSA, unknown type, and a second line in the same file.
        let comment = "private-comment@example.com";
        let dir = TestDir::new("comment");
        dir.write("id_ed25519.pub", &ed25519_line(comment));
        dir.write(
            "id_rsa.pub",
            &format!("ssh-rsa {} {comment}\n", rsa_2048_blob()),
        );
        dir.write("odd.pub", &format!("ssh-made-up AAAA {comment}\n"));
        dir.write(
            "two.pub",
            &format!("{}{}", ed25519_line(comment), ed25519_line(comment)),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 5);
        for finding in findings {
            let text = format!(
                "{} {} {} {}",
                finding.subject, finding.detail, finding.message, finding.explanation
            );
            assert!(!text.contains("private-comment"), "{text}");
        }
    }

    #[test]
    fn host_names_in_pasted_lines_never_appear_in_findings() {
        // A known_hosts line (plain or hashed host name) or an authorized_keys
        // line with options, saved as a .pub file: the first field is not a
        // key type and is not shown.
        let dir = TestDir::new("pasted");
        dir.write(
            "known-host.pub",
            &format!("private-host.example.com ssh-ed25519 {ED25519_BLOB}\n"),
        );
        dir.write(
            "look-alike.pub",
            &format!("ecdsa-sha2-private-host.example.com {ED25519_BLOB}\n"),
        );
        dir.write(
            "hashed-host.pub",
            &format!("|1|cHJpdmF0ZS1ob3N0|aGFzaA== ssh-ed25519 {ED25519_BLOB}\n"),
        );
        dir.write(
            "options.pub",
            &format!("from=\"private-host.example.com\" ssh-ed25519 {ED25519_BLOB}\n"),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 4);
        for finding in findings {
            assert_eq!(finding.detail, "unknown type", "{}", finding.subject);
            let text = format!(
                "{} {} {} {}",
                finding.subject, finding.detail, finding.message, finding.explanation
            );
            assert!(!text.contains("private-host"), "{text}");
            assert!(!text.contains("cHJpdmF0ZS1ob3N0"), "{text}");
        }
    }

    // --- Private keys -----------------------------------------------------

    #[test]
    fn private_key_with_public_key_gives_one_finding() {
        // Guards "the private key of a pair is never opened": the private
        // key is readable and has a marker, so opening it would add a
        // "private key only" finding.
        let dir = TestDir::new("pair");
        dir.write("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
        dir.write("id_ed25519.pub", &ed25519_line("user@example.com"));

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["id_ed25519.pub"]);
    }

    #[test]
    fn lone_private_key_is_reported_as_info() {
        let dir = TestDir::new("lone");
        dir.write(
            "deploy_key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n",
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].subject, "deploy_key");
        assert_eq!(findings[0].detail, "private key only");

        // The fix command, with the full path, is in the explanation.
        let key_path = dir.path().join("deploy_key");
        let expected_command = format!(
            "ssh-keygen -y -f {} > {}.pub",
            key_path.display(),
            key_path.display()
        );
        assert!(
            findings[0].explanation.contains(&expected_command),
            "{}",
            findings[0].explanation
        );
        assert!(!findings[0].message.contains("ssh-keygen"));
    }

    #[test]
    fn every_scan_finding_has_short_message_and_explanation() {
        let dir = TestDir::new("all-kinds");
        dir.write("deploy_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
        dir.write("broken.pub", "not-a-key\n");
        dir.write("empty.pub", "");
        dir.write("huge.pub", &"x".repeat(PUBLIC_KEY_SIZE_LIMIT + 1));
        dir.write(
            "keys.pub",
            &format!(
                "{}{}",
                ed25519_line("user@example.com"),
                ed25519_line("user@example.com")
            ),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 6);
        for finding in &findings {
            assert!(
                finding.message.chars().count() <= 50,
                "{}: {}",
                finding.subject,
                finding.message
            );
            assert!(!finding.explanation.is_empty(), "{}", finding.subject);
        }
    }

    #[test]
    fn other_files_are_ignored() {
        let dir = TestDir::new("other");
        dir.write("config", "Host example.com\n    User user\n");
        dir.write(
            "known_hosts",
            &format!("example.com ssh-ed25519 {ED25519_BLOB}\n"),
        );
        dir.write("authorized_keys", &ed25519_line("user@example.com"));

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    // --- Directories and symlinks -----------------------------------------

    #[test]
    fn subdirectories_are_not_scanned() {
        let dir = TestDir::new("subdir");
        fs::create_dir(dir.path().join("nested")).unwrap();
        dir.write("nested/id_ed25519.pub", &ed25519_line("user@example.com"));

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_public_key_is_followed() {
        let dir = TestDir::new("symlink-file");
        fs::create_dir(dir.path().join("dotfiles")).unwrap();
        let target = dir.write("dotfiles/work.pub", &ed25519_line("user@example.com"));
        std::os::unix::fs::symlink(&target, dir.path().join("id_work.pub")).unwrap();

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["id_work.pub"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directory_is_not_followed() {
        let dir = TestDir::new("symlink-dir");
        fs::create_dir(dir.path().join("real")).unwrap();
        dir.write("real/id_ed25519.pub", &ed25519_line("user@example.com"));
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("linked.pub")).unwrap();

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    #[cfg(unix)]
    #[test]
    fn broken_public_key_symlink_gives_info() {
        // Points nowhere: a missing target, and a link to itself (a loop).
        let dir = TestDir::new("symlink-broken");
        std::os::unix::fs::symlink(
            dir.path().join("private-target/missing.pub"),
            dir.path().join("id_work.pub"),
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.path().join("loop.pub"), dir.path().join("loop.pub"))
            .unwrap();

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["id_work.pub", "loop.pub"]);
        for finding in &findings {
            assert_eq!(finding.severity, Severity::Info);
            assert_eq!(finding.detail, "broken link");
            // Where the link points is not shown: it may be a private path.
            let text = format!("{} {}", finding.message, finding.explanation);
            assert!(!text.contains("private-target"), "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_not_named_pub_is_skipped() {
        let dir = TestDir::new("symlink-broken-other");
        std::os::unix::fs::symlink(dir.path().join("missing"), dir.path().join("id_work")).unwrap();

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_with_broken_public_key_symlink_is_not_opened() {
        // The broken .pub still marks id_work as one half of a pair, so the
        // private key is not opened and gives no "private key only" finding.
        let dir = TestDir::new("symlink-broken-pair");
        dir.write("id_work", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
        std::os::unix::fs::symlink(
            dir.path().join("missing.pub"),
            dir.path().join("id_work.pub"),
        )
        .unwrap();

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["id_work.pub"]);
        assert_eq!(findings[0].detail, "broken link");
    }

    // --- Unusual .pub files -----------------------------------------------

    #[test]
    fn extra_lines_in_public_key_file_give_info() {
        let dir = TestDir::new("multiline");
        let content = format!(
            "{}{}",
            ed25519_line("user@example.com"),
            ed25519_line("user@example.com")
        );
        dir.write("keys.pub", &content);

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[1].severity, Severity::Info);
        assert_eq!(findings[1].subject, "keys.pub");
        assert!(findings[1].message.contains("only the first"));
    }

    #[test]
    fn leading_blank_lines_are_skipped() {
        let dir = TestDir::new("blank-lines");
        dir.write(
            "id_ed25519.pub",
            &format!("\n\n{}", ed25519_line("user@example.com")),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
    }

    #[test]
    fn unusable_public_key_files_give_info() {
        // Each file reaches a different branch; `detail` shows which one.
        let dir = TestDir::new("invalid");
        dir.write("a-single-word.pub", "not-a-key\n");
        dir.write("b-empty.pub", "");
        dir.write("c-blank-lines.pub", "  \n\n");
        dir.write("d-unknown-type.pub", "this is not a key\n");

        let findings = scan_directory(dir.path()).unwrap();

        let summary: Vec<(&str, Severity, &str)> = findings
            .iter()
            .map(|f| (f.subject.as_str(), f.severity, f.detail.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("a-single-word.pub", Severity::Info, "invalid"),
                ("b-empty.pub", Severity::Info, "empty"),
                ("c-blank-lines.pub", Severity::Info, "empty"),
                ("d-unknown-type.pub", Severity::Info, "unknown type"),
            ]
        );
    }

    #[test]
    fn rsa_key_with_broken_key_data_gives_info() {
        let dir = TestDir::new("rsa-broken");
        dir.write("id_rsa.pub", "ssh-rsa AAAA!!!! user@example.com\n");

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn unreadable_public_key_file_gives_info() {
        // Not valid UTF-8, so it cannot be read as text.
        let dir = TestDir::new("unreadable");
        fs::write(dir.path().join("garbled.pub"), [0xff, 0xfe, 0x00, 0x01]).unwrap();

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].detail, "unreadable");
    }

    // --- Privacy and safety guarantees --------------------------------------

    /// An Ed25519 key line whose comment pads it to exactly `size` bytes.
    fn ed25519_line_of_size(size: usize) -> String {
        let without_padding = ed25519_line("");
        let padding = size - without_padding.len();
        ed25519_line(&"x".repeat(padding))
    }

    #[test]
    fn public_key_file_at_the_size_limit_is_rated() {
        let dir = TestDir::new("size-limit");
        let line = ed25519_line_of_size(PUBLIC_KEY_SIZE_LIMIT);
        assert_eq!(line.len(), PUBLIC_KEY_SIZE_LIMIT);
        dir.write("id_ed25519.pub", &line);

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detail, "ssh-ed25519");
    }

    #[test]
    fn public_key_file_over_the_size_limit_gives_info() {
        let dir = TestDir::new("too-large");
        dir.write(
            "id_ed25519.pub",
            &ed25519_line_of_size(PUBLIC_KEY_SIZE_LIMIT + 1),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].detail, "too large");
    }

    #[test]
    fn size_limit_is_64_kib() {
        assert_eq!(PUBLIC_KEY_SIZE_LIMIT, 64 * 1024);
    }

    #[test]
    fn files_without_public_key_are_read_only_up_to_the_limit() {
        // A marker-shaped first line of 90 bytes. Reading only the first
        // PRIVATE_KEY_HEADER_LIMIT (64) bytes cuts it off before
        // "PRIVATE KEY-----", so it must NOT be recognised. If the whole line
        // were read, it would be.
        let long_marker = format!("-----BEGIN {} PRIVATE KEY-----\n", "X".repeat(62));
        assert!(long_marker.len() > PRIVATE_KEY_HEADER_LIMIT);
        let dir = TestDir::new("bounded-read");
        dir.write("long_header", &long_marker);

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }

    #[cfg(unix)]
    #[test]
    fn special_files_are_skipped() {
        // A socket named like a public key: if it were not skipped, reading
        // it would fail and produce an "unreadable" finding. (Named pipes are
        // skipped by the same check; std cannot create one.)
        let dir = TestDir::new("socket");
        let _listener =
            std::os::unix::net::UnixListener::bind(dir.path().join("agent.pub")).unwrap();

        assert_eq!(scan_directory(dir.path()).unwrap(), vec![]);
    }
}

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
use crate::ssh::classify::classify_key;
use crate::ssh::private_key::{PRIVATE_KEY_HEADER_LIMIT, looks_like_private_key};
use crate::ssh::pubkey::{parse_line, rsa_key_bits};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

const PUBLIC_KEY_EXTENSION: &str = ".pub";

// Explanations for files that could not be assessed (shown with --explain).

const UNREADABLE_EXPLANATION: &str = "\
localpq could not read this file (for example because of its
permissions), so it was not assessed.";

const EMPTY_EXPLANATION: &str = "\
This .pub file is empty, so there is no key to assess.";

const INVALID_EXPLANATION: &str = "\
The first line does not look like a public key, which should be a
key type followed by key data (e.g. ssh-ed25519 AAAA...).";

const EXTRA_LINES_EXPLANATION: &str = "\
This file contains more than one line. A .pub file normally holds
one key; localpq checked only the first.";

/// Scan one directory (not its subdirectories) and return findings sorted by
/// file name. Fails only if the directory itself cannot be read.
pub fn scan_directory(dir: &Path) -> io::Result<Vec<Finding>> {
    let file_names = regular_file_names(dir)?;
    let mut findings = Vec::new();

    for file_name in &file_names {
        let path = dir.join(file_name);
        let subject = file_name.to_string_lossy();

        if is_public_key_file(file_name) {
            findings.extend(scan_public_key_file(&path, &subject));
        } else if has_public_key_partner(file_name, &file_names) {
            // Private key of a pair: everything we need is in the .pub file.
            continue;
        } else if starts_like_private_key(&path) {
            findings.push(lone_private_key_finding(&path, &subject));
        }
    }

    Ok(findings)
}

/// Names of the regular files in `dir`, sorted. Symlinks are followed, so a
/// symlink to a file counts and a symlink to a directory does not. Entries
/// that cannot be inspected (e.g. broken symlinks) are left out.
fn regular_file_names(dir: &Path) -> io::Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let is_regular_file = fs::metadata(entry.path())
            .map(|metadata| metadata.is_file())
            .unwrap_or(false);
        if is_regular_file {
            names.insert(entry.file_name());
        }
    }
    Ok(names)
}

fn is_public_key_file(file_name: &OsStr) -> bool {
    file_name.to_string_lossy().ends_with(PUBLIC_KEY_EXTENSION)
}

fn has_public_key_partner(file_name: &OsStr, file_names: &BTreeSet<OsString>) -> bool {
    let mut partner = file_name.to_os_string();
    partner.push(PUBLIC_KEY_EXTENSION);
    file_names.contains(&partner)
}

/// Findings for one `.pub` file: the rating of its first non-empty line, plus
/// an Info finding if more lines follow.
fn scan_public_key_file(path: &Path, subject: &str) -> Vec<Finding> {
    let Ok(content) = fs::read_to_string(path) else {
        return vec![info(
            subject,
            "unreadable",
            "could not be read, not assessed",
            UNREADABLE_EXPLANATION,
        )];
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

    let detail = match rsa_bits {
        Some(bits) => format!("{} {bits} bit", key.key_type),
        None => key.key_type.clone(),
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
    use super::scan_directory;
    use crate::finding::{Finding, Severity};
    use std::fs;
    use std::path::{Path, PathBuf};

    // Synthetic key data (not real keys). The RSA one has a 2048-bit modulus.
    const ED25519_BLOB: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const RSA_2048_PREFIX: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDD";

    fn rsa_2048_blob() -> String {
        format!("{RSA_2048_PREFIX}{}", "q6ur".repeat(85))
    }

    fn ed25519_line(comment: &str) -> String {
        format!("ssh-ed25519 {ED25519_BLOB} {comment}\n")
    }

    /// A uniquely named directory under the system temp dir, removed on drop
    /// (also when a test fails).
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(test_name: &str) -> TestDir {
            let path = std::env::temp_dir()
                .join(format!("localpq-test-{}-{test_name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            TestDir { path }
        }

        fn write(&self, name: &str, content: &str) -> PathBuf {
            let path = self.path.join(name);
            fs::write(&path, content).unwrap();
            path
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            restore_permissions(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Make every entry accessible again so the directory can be removed.
    /// 0o700 works for files and directories alike. Symlinks are skipped:
    /// changing permissions through them would affect their targets.
    #[cfg(unix)]
    fn restore_permissions(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let is_symlink = entry.file_type().is_ok_and(|kind| kind.is_symlink());
                if !is_symlink {
                    let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700));
                }
            }
        }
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
        let dir = TestDir::new("comment");
        dir.write(
            "id_ed25519.pub",
            &ed25519_line("private-comment@example.com"),
        );

        for finding in scan_directory(dir.path()).unwrap() {
            let text = format!("{} {} {}", finding.subject, finding.detail, finding.message);
            assert!(!text.contains("private-comment"), "{text}");
        }
    }

    // --- Private keys -----------------------------------------------------

    #[test]
    fn private_key_with_public_key_gives_one_finding() {
        let dir = TestDir::new("pair");
        dir.write("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
        dir.write("id_ed25519.pub", &ed25519_line("user@example.com"));

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["id_ed25519.pub"]);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_with_public_key_is_never_opened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new("pair-unreadable");
        let private_key = dir.write("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
        fs::set_permissions(&private_key, fs::Permissions::from_mode(0o000)).unwrap();
        dir.write("id_ed25519.pub", &ed25519_line("user@example.com"));

        // Opening the unreadable file would fail; the scan must not try.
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
        dir.write(
            "keys.pub",
            &format!(
                "{}{}",
                ed25519_line("user@example.com"),
                ed25519_line("user@example.com")
            ),
        );

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 5);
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
    fn invalid_public_key_file_gives_info() {
        let dir = TestDir::new("invalid");
        dir.write("broken.pub", "this is not a key\n");
        dir.write("empty.pub", "");

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(subjects(&findings), ["broken.pub", "empty.pub"]);
        for finding in &findings {
            assert_eq!(finding.severity, Severity::Info);
        }
    }

    #[test]
    fn rsa_key_with_broken_key_data_gives_info() {
        let dir = TestDir::new("rsa-broken");
        dir.write("id_rsa.pub", "ssh-rsa AAAA!!!! user@example.com\n");

        let findings = scan_directory(dir.path()).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }
}

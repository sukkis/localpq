//! Running the SSH key check over all directories.
//!
//! The user's own SSH directory (`~/.ssh`) is always scanned first, then any
//! directories given with `--ssh-dir`, in order. Rules:
//!
//! - If `~/.ssh` is missing or unreadable, or the home directory is unknown,
//!   that is reported as an Info finding and the run continues: many users
//!   simply have no SSH keys.
//! - If a `--ssh-dir` directory cannot be read, that is an error: the user
//!   asked for it explicitly.
//! - A directory given more than once (also via a trailing slash, a symlink,
//!   or `--ssh-dir ~/.ssh`) is scanned once. Paths are compared by their
//!   resolved location; the report shows the path as first given.

use crate::finding::{Finding, Severity};
use crate::report::ScannedDirectory;
use crate::ssh::scan::scan_directory;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Shown as the directory when the home directory is unknown.
const UNKNOWN_HOME_PATH: &str = "~/.ssh";
/// Subject of findings about a directory itself rather than a file in it.
const DIRECTORY_SUBJECT: &str = "(directory)";

const DEFAULT_NOT_FOUND_EXPLANATION: &str = "\
localpq looks for SSH keys in ~/.ssh. This directory does not exist,
which usually means no SSH keys were created for this user. If your
keys are kept elsewhere, name the directory with --ssh-dir.";

const UNKNOWN_HOME_EXPLANATION: &str = "\
localpq could not determine your home directory (the HOME variable
is missing or not an absolute path), so ~/.ssh was not checked.
Name your SSH directory with --ssh-dir instead.";

/// A directory given with `--ssh-dir` could not be read.
#[derive(Debug)]
pub struct DirectoryError {
    pub path: PathBuf,
    pub error: io::Error,
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cannot read {}: {}",
            self.path.display(),
            self.error
        )
    }
}

impl std::error::Error for DirectoryError {}

/// Scan the default SSH directory (if known) and then each extra directory,
/// skipping directories already scanned. See the module docs for the rules.
pub fn scan_ssh_directories(
    default_dir: Option<&Path>,
    extra_dirs: &[PathBuf],
) -> Result<Vec<ScannedDirectory>, DirectoryError> {
    let mut directories = Vec::new();
    let mut scanned_locations: Vec<PathBuf> = Vec::new();

    match default_dir {
        None => directories.push(unknown_home()),
        Some(dir) => match scan_directory(dir) {
            Ok(findings) => {
                scanned_locations.push(resolved_location(dir));
                directories.push(ScannedDirectory {
                    path: dir.to_path_buf(),
                    findings,
                });
            }
            // Not remembered as scanned: asking for it with --ssh-dir
            // still gives the error.
            Err(error) => directories.push(default_dir_problem(dir, &error)),
        },
    }

    for dir in extra_dirs {
        let location = resolved_location(dir);
        if scanned_locations.contains(&location) {
            continue;
        }

        let findings = scan_directory(dir).map_err(|error| DirectoryError {
            path: dir.clone(),
            error,
        })?;
        scanned_locations.push(location);
        directories.push(ScannedDirectory {
            path: dir.clone(),
            findings,
        });
    }

    Ok(directories)
}

/// Where a directory really is: symlinks, `..` and trailing slashes resolved.
/// Falls back to the path as given if it cannot be resolved.
fn resolved_location(dir: &Path) -> PathBuf {
    fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

fn unknown_home() -> ScannedDirectory {
    ScannedDirectory {
        path: PathBuf::from(UNKNOWN_HOME_PATH),
        findings: vec![directory_info(
            "home unknown",
            "home directory unknown, skipped",
            UNKNOWN_HOME_EXPLANATION.to_string(),
        )],
    }
}

/// Info finding for a default directory that could not be scanned.
fn default_dir_problem(dir: &Path, error: &io::Error) -> ScannedDirectory {
    let finding = if error.kind() == io::ErrorKind::NotFound {
        directory_info(
            "not found",
            "no SSH directory, nothing to check",
            DEFAULT_NOT_FOUND_EXPLANATION.to_string(),
        )
    } else {
        directory_info(
            "unreadable",
            "could not be read, skipped",
            format!(
                "localpq could not read this directory ({error}), so it was\n\
                 not checked. Check its permissions, or name another directory\n\
                 with --ssh-dir."
            ),
        )
    };

    ScannedDirectory {
        path: dir.to_path_buf(),
        findings: vec![finding],
    }
}

fn directory_info(detail: &str, message: &str, explanation: String) -> Finding {
    Finding {
        severity: Severity::Info,
        subject: DIRECTORY_SUBJECT.to_string(),
        detail: detail.to_string(),
        message: message.to_string(),
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::{DirectoryError, scan_ssh_directories};
    use crate::finding::Severity;
    use crate::report::ScannedDirectory;
    use std::fs;
    use std::path::{Path, PathBuf};

    const ED25519_LINE: &str = "ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f \
        user@example.com\n";

    /// A uniquely named directory under the system temp dir, removed on drop.
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(test_name: &str) -> TestDir {
            let path = std::env::temp_dir().join(format!(
                "localpq-audit-test-{}-{test_name}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            TestDir { path }
        }

        /// Create a subdirectory and return its path.
        fn subdir(&self, name: &str) -> PathBuf {
            let path = self.path.join(name);
            fs::create_dir(&path).unwrap();
            path
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn paths(directories: &[ScannedDirectory]) -> Vec<PathBuf> {
        directories.iter().map(|d| d.path.clone()).collect()
    }

    // --- Default directory --------------------------------------------------

    #[test]
    fn default_directory_is_scanned() {
        let root = TestDir::new("default");
        let ssh_dir = root.subdir(".ssh");
        fs::write(ssh_dir.join("id_ed25519.pub"), ED25519_LINE).unwrap();

        let directories = scan_ssh_directories(Some(&ssh_dir), &[]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir]);
        assert_eq!(directories[0].findings.len(), 1);
        assert_eq!(directories[0].findings[0].severity, Severity::Warn);
    }

    #[test]
    fn missing_default_directory_is_info_not_error() {
        let root = TestDir::new("default-missing");
        let ssh_dir = root.path().join(".ssh");

        let directories = scan_ssh_directories(Some(&ssh_dir), &[]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir]);
        let findings = &directories[0].findings;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].subject, "(directory)");
        assert_eq!(findings[0].detail, "not found");
        assert!(findings[0].explanation.contains("--ssh-dir"));
    }

    #[test]
    fn unknown_home_is_info_not_error() {
        let directories = scan_ssh_directories(None, &[]).unwrap();

        assert_eq!(paths(&directories), [PathBuf::from("~/.ssh")]);
        let findings = &directories[0].findings;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].explanation.contains("--ssh-dir"));
    }

    // --- Extra directories --------------------------------------------------

    #[test]
    fn extra_directories_follow_default_in_order() {
        let root = TestDir::new("extra-order");
        let ssh_dir = root.subdir(".ssh");
        let second = root.subdir("b-keys");
        let first = root.subdir("a-keys");

        let directories =
            scan_ssh_directories(Some(&ssh_dir), &[second.clone(), first.clone()]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir, second, first]);
    }

    #[test]
    fn missing_extra_directory_is_an_error_naming_it() {
        let root = TestDir::new("extra-missing");
        let ssh_dir = root.subdir(".ssh");
        let missing = root.path().join("no-such-dir");

        let result = scan_ssh_directories(Some(&ssh_dir), std::slice::from_ref(&missing));

        let DirectoryError { path, .. } = result.unwrap_err();
        assert_eq!(path, missing);
    }

    // --- Duplicates -----------------------------------------------------------

    #[test]
    fn extra_directory_equal_to_default_is_scanned_once() {
        let root = TestDir::new("dup-default");
        let ssh_dir = root.subdir(".ssh");

        let directories =
            scan_ssh_directories(Some(&ssh_dir), std::slice::from_ref(&ssh_dir)).unwrap();

        assert_eq!(paths(&directories), [ssh_dir]);
    }

    #[test]
    fn repeated_extra_directory_is_scanned_once() {
        let root = TestDir::new("dup-extra");
        let ssh_dir = root.subdir(".ssh");
        let keys = root.subdir("keys");

        let directories =
            scan_ssh_directories(Some(&ssh_dir), &[keys.clone(), keys.clone()]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir, keys]);
    }

    #[test]
    fn trailing_slash_and_dot_segments_count_as_same_directory() {
        let root = TestDir::new("dup-spelling");
        let ssh_dir = root.subdir(".ssh");
        let keys = root.subdir("keys");
        let with_slash = PathBuf::from(format!("{}/", keys.display()));
        let with_dots = keys.join("..").join("keys");

        let directories =
            scan_ssh_directories(Some(&ssh_dir), &[keys.clone(), with_slash, with_dots]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir, keys]);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_default_directory_is_scanned_once() {
        let root = TestDir::new("dup-symlink");
        let ssh_dir = root.subdir(".ssh");
        let link = root.path().join("ssh-link");
        std::os::unix::fs::symlink(&ssh_dir, &link).unwrap();

        let directories = scan_ssh_directories(Some(&ssh_dir), &[link]).unwrap();

        assert_eq!(paths(&directories), [ssh_dir]);
    }

    #[test]
    fn missing_default_given_again_as_extra_is_an_error() {
        // Asking explicitly for a directory that does not exist is an error,
        // even if it is also the (missing) default.
        let root = TestDir::new("dup-missing");
        let ssh_dir = root.path().join(".ssh");

        let result = scan_ssh_directories(Some(&ssh_dir), std::slice::from_ref(&ssh_dir));

        assert!(result.is_err());
    }
}

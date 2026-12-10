//! Shared helpers for unit tests (compiled only for tests).
//!
//! - `TestDir`: a temporary directory that is removed again when the test
//!   ends, also when it fails.
//!   `write_executable` creates fake programs such as an `ssh` script.
//! - Synthetic key data. These are not real keys: the bytes are made up but
//!   laid out like real OpenSSH key data.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Synthetic Ed25519 key data: the key type followed by 32 bytes 0x00..0x1f.
pub const ED25519_BLOB: &str =
    "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

/// A public key line as found in a `.pub` file, with the given comment.
pub fn ed25519_line(comment: &str) -> String {
    format!("ssh-ed25519 {ED25519_BLOB} {comment}\n")
}

/// Makes every `TestDir` name unique, even if two tests pick the same label.
static NEXT_DIR_NUMBER: AtomicUsize = AtomicUsize::new(0);

/// A uniquely named directory under the system temp dir, removed on drop.
pub struct TestDir {
    path: PathBuf,
}

impl TestDir {
    /// Create a fresh directory. `label` only makes the name readable when
    /// debugging; uniqueness comes from the process id and a counter.
    pub fn new(label: &str) -> TestDir {
        let number = NEXT_DIR_NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "localpq-test-{}-{number}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        TestDir { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write a file (name may include an existing subdirectory) and return
    /// its path.
    pub fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// Write a file that can be run as a program (mode 0o755) and return
    /// its path. Used for fake `ssh` scripts.
    #[cfg(unix)]
    pub fn write_executable(&self, name: &str, content: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.write(name, content);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Create a subdirectory and return its path.
    pub fn subdir(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore_permissions(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Make every entry accessible again so the directory can be removed (some
/// tests make files unreadable). 0o700 works for files and directories alike.
/// Symlinks are skipped: changing permissions through them would affect their
/// targets.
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

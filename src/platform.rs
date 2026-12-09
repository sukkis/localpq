//! Operating-system specific knowledge, kept in one place.
//!
//! Currently: where the user's SSH directory is. On Linux (and Unix in
//! general) that is `$HOME/.ssh`. Other platforms are not supported yet;
//! Windows will need `%USERPROFILE%\.ssh` here later.
//!
//! The logic is a pure function of the home directory value so it can be
//! tested without changing the real environment.
//!
//! Note: OpenSSH itself takes the home directory from the user database
//! (`/etc/passwd`), not `$HOME`. They almost always agree; reading the user
//! database would need `libc` or `unsafe`, so localpq uses `$HOME`.

use std::ffi::OsString;
use std::path::PathBuf;

/// The current user's SSH directory, or `None` if it cannot be determined
/// (no usable `HOME`, or a platform that is not supported yet).
#[cfg(unix)]
pub fn default_ssh_dir() -> Option<PathBuf> {
    ssh_dir_from_home(std::env::var_os("HOME"))
}

/// Not supported yet on this platform.
#[cfg(not(unix))]
pub fn default_ssh_dir() -> Option<PathBuf> {
    None
}

/// `<home>/.ssh`, if `home` is set and an absolute path. A relative home is
/// treated as a misconfiguration rather than resolved against the current
/// directory.
pub fn ssh_dir_from_home(home: Option<OsString>) -> Option<PathBuf> {
    let home = PathBuf::from(home?);
    if !home.is_absolute() {
        return None; // Also covers an empty value.
    }
    Some(home.join(".ssh"))
}

#[cfg(test)]
mod tests {
    use super::ssh_dir_from_home;
    use std::ffi::OsString;
    use std::path::PathBuf;

    #[test]
    fn ssh_dir_is_inside_home() {
        assert_eq!(
            ssh_dir_from_home(Some(OsString::from("/home/user"))),
            Some(PathBuf::from("/home/user/.ssh"))
        );
    }

    #[test]
    fn trailing_slash_in_home_is_fine() {
        assert_eq!(
            ssh_dir_from_home(Some(OsString::from("/home/user/"))),
            Some(PathBuf::from("/home/user/.ssh"))
        );
    }

    #[test]
    fn missing_home_gives_none() {
        assert_eq!(ssh_dir_from_home(None), None);
    }

    #[test]
    fn empty_home_gives_none() {
        assert_eq!(ssh_dir_from_home(Some(OsString::new())), None);
    }

    #[test]
    fn relative_home_gives_none() {
        assert_eq!(ssh_dir_from_home(Some(OsString::from("home/user"))), None);
    }
}

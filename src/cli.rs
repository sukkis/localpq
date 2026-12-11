//! Command-line argument parsing, using only the standard library.
//!
//! Turns the arguments (without the program name) into a `Command`: run the
//! checks with some options, show help, or show the version. Running anything
//! is the binary's job. Arguments are `OsString`s so that directory names that
//! are not valid UTF-8 still work.
//!
//! Supported:
//!   --ssh-dir PATH | --ssh-dir=PATH   extra directory to scan (repeatable)
//!   --explain                         show details for each finding
//!   -h, --help                        show help
//!   -V, --version                     show version
//!
//! The `--ssh-dir=PATH` form needs a UTF-8 path; `--ssh-dir PATH` takes any.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;

const SSH_DIR_FLAG: &str = "--ssh-dir";
const SSH_DIR_EQUALS_PREFIX: &str = "--ssh-dir=";

pub const HELP_TEXT: &str = "\
localpq - check this computer for post-quantum readiness

Checks your SSH keys and what your OpenSSH client (ssh) supports.
Reads only public keys, changes nothing, makes no network connections.

Usage: localpq [OPTIONS]

Options:
  --ssh-dir PATH   Also scan PATH for SSH keys (repeatable).
                   ~/.ssh is always scanned.
  --explain        Explain each finding and how to fix it.
  -h, --help       Show this help.
  -V, --version    Show the version.

Exit codes: 0 = nothing to do, 1 = action needed, 2 = error.
";

/// Options for a normal run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Extra directories to scan, in the order given. The default `~/.ssh`
    /// is added elsewhere.
    pub ssh_dirs: Vec<PathBuf>,
    /// Show a detailed explanation for each finding.
    pub explain: bool,
}

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Options),
    Help,
    Version,
}

/// Why the arguments could not be understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// An argument that is not a known option.
    UnknownArgument(String),
    /// `--ssh-dir` without a directory after it.
    MissingValue,
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::UnknownArgument(argument) => {
                write!(formatter, "unknown argument '{argument}' (see --help)")
            }
            CliError::MissingValue => {
                write!(
                    formatter,
                    "{SSH_DIR_FLAG} needs a directory, e.g. {SSH_DIR_FLAG} /path/to/keys"
                )
            }
        }
    }
}

impl std::error::Error for CliError {}

/// Parse the arguments, without the program name.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, CliError> {
    let args: Vec<OsString> = args.into_iter().collect();

    // Help wins over everything else, then version.
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Ok(Command::Help);
    }
    if args.iter().any(|arg| arg == "-V" || arg == "--version") {
        return Ok(Command::Version);
    }

    let mut options = Options::default();
    let mut remaining = args.into_iter();

    while let Some(arg) = remaining.next() {
        if arg == "--explain" {
            options.explain = true;
        } else if arg == SSH_DIR_FLAG {
            let value = remaining.next().ok_or(CliError::MissingValue)?;
            options.ssh_dirs.push(ssh_dir_value(value)?);
        } else if let Some(value) = equals_form_value(&arg) {
            options.ssh_dirs.push(ssh_dir_value(value)?);
        } else {
            return Err(CliError::UnknownArgument(
                arg.to_string_lossy().into_owned(),
            ));
        }
    }

    Ok(Command::Run(options))
}

/// The `PATH` in `--ssh-dir=PATH`, if `arg` has that form.
fn equals_form_value(arg: &OsStr) -> Option<OsString> {
    let text = arg.to_str()?;
    let value = text.strip_prefix(SSH_DIR_EQUALS_PREFIX)?;
    Some(OsString::from(value))
}

/// Check a directory given to `--ssh-dir`. An empty value or another flag
/// (e.g. `--ssh-dir --explain`) means the directory is missing.
fn ssh_dir_value(value: OsString) -> Result<PathBuf, CliError> {
    let bytes = value.as_encoded_bytes();
    if bytes.is_empty() || bytes.starts_with(b"--") {
        return Err(CliError::MissingValue);
    }
    Ok(PathBuf::from(value))
}

#[cfg(test)]
mod tests {
    use super::{CliError, Command, HELP_TEXT, Options, parse_args};
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn parse(args: &[&str]) -> Result<Command, CliError> {
        parse_args(args.iter().map(OsString::from))
    }

    fn run(ssh_dirs: &[&str], explain: bool) -> Command {
        Command::Run(Options {
            ssh_dirs: ssh_dirs.iter().map(PathBuf::from).collect(),
            explain,
        })
    }

    // --- Running ----------------------------------------------------------

    #[test]
    fn no_arguments_runs_with_defaults() {
        assert_eq!(parse(&[]), Ok(run(&[], false)));
    }

    #[test]
    fn ssh_dir_takes_next_argument() {
        assert_eq!(
            parse(&["--ssh-dir", "/home/user/keys"]),
            Ok(run(&["/home/user/keys"], false))
        );
    }

    #[test]
    fn ssh_dir_accepts_equals_form() {
        assert_eq!(
            parse(&["--ssh-dir=/home/user/keys"]),
            Ok(run(&["/home/user/keys"], false))
        );
    }

    #[test]
    fn ssh_dir_is_repeatable_and_keeps_order() {
        assert_eq!(
            parse(&["--ssh-dir", "/b", "--ssh-dir=/a", "--ssh-dir", "/c"]),
            Ok(run(&["/b", "/a", "/c"], false))
        );
    }

    #[test]
    fn explain_flag_is_set() {
        assert_eq!(parse(&["--explain"]), Ok(run(&[], true)));
    }

    #[test]
    fn flags_combine_in_any_order() {
        assert_eq!(
            parse(&["--explain", "--ssh-dir", "/a"]),
            Ok(run(&["/a"], true))
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_directory_name_is_accepted() {
        use std::os::unix::ffi::OsStringExt;
        let odd_name = OsString::from_vec(vec![b'/', b'k', 0xff]);
        let args = vec![OsString::from("--ssh-dir"), odd_name.clone()];

        assert_eq!(
            parse_args(args),
            Ok(Command::Run(Options {
                ssh_dirs: vec![PathBuf::from(odd_name)],
                explain: false,
            }))
        );
    }

    // --- Help and version -------------------------------------------------

    #[test]
    fn help_flags() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["-h"]), Ok(Command::Help));
    }

    #[test]
    fn version_flags() {
        assert_eq!(parse(&["--version"]), Ok(Command::Version));
        assert_eq!(parse(&["-V"]), Ok(Command::Version));
    }

    #[test]
    fn help_wins_over_other_flags() {
        assert_eq!(
            parse(&["--explain", "--help", "--ssh-dir", "/a"]),
            Ok(Command::Help)
        );
    }

    #[test]
    fn help_text_mentions_every_option() {
        for option in ["--ssh-dir", "--explain", "--help", "--version"] {
            assert!(HELP_TEXT.contains(option), "{option}");
        }
    }

    #[test]
    fn help_text_says_what_is_checked() {
        let one_line = HELP_TEXT.split_whitespace().collect::<Vec<_>>().join(" ");
        for phrase in ["SSH keys", "OpenSSH client"] {
            assert!(one_line.contains(phrase), "{phrase}");
        }
    }

    // --- Errors -----------------------------------------------------------

    #[test]
    fn unknown_flag_is_an_error() {
        assert_eq!(
            parse(&["--verbose"]),
            Err(CliError::UnknownArgument(String::from("--verbose")))
        );
    }

    #[test]
    fn stray_word_is_an_error() {
        assert_eq!(
            parse(&["keys"]),
            Err(CliError::UnknownArgument(String::from("keys")))
        );
    }

    #[test]
    fn ssh_dir_without_value_is_an_error() {
        assert_eq!(parse(&["--ssh-dir"]), Err(CliError::MissingValue));
        assert_eq!(parse(&["--ssh-dir="]), Err(CliError::MissingValue));
    }

    #[test]
    fn ssh_dir_followed_by_flag_is_an_error() {
        assert_eq!(
            parse(&["--ssh-dir", "--explain"]),
            Err(CliError::MissingValue)
        );
    }

    #[test]
    fn error_messages_name_the_problem() {
        let unknown = CliError::UnknownArgument(String::from("--verbose")).to_string();
        assert!(unknown.contains("--verbose"), "{unknown}");
        assert!(CliError::MissingValue.to_string().contains("--ssh-dir"));
    }
}

//! End-to-end tests: run the real `localpq` binary as a separate process.
//!
//! Every run gets `HOME` pointed at an empty temporary directory, so the
//! tests never look at the real `~/.ssh` of whoever runs them.
//!
//! The exact output layout is not tested here (that belongs to the report
//! module); these tests check exit codes and that the right things appear.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ED25519_LINE: &str = "ssh-ed25519 \
    AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f \
    user@example.com\n";

// Synthetic DSA key line; only the key type matters for the rating.
const DSA_LINE: &str = "ssh-dss AAAAB3NzaC1kc3MAAAAA user@example.com\n";

/// A uniquely named directory under the system temp dir, removed on drop.
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(test_name: &str) -> TestDir {
        let path = std::env::temp_dir().join(format!(
            "localpq-cli-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        TestDir { path }
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.path.join(name), content).unwrap();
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

/// Run localpq with `args`, with `HOME` set to `home`.
fn run_localpq(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_localpq"))
        .args(args)
        .env("HOME", home)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

// --- Help, version, argument errors -----------------------------------------

#[test]
fn version_prints_version_and_exits_zero() {
    let home = TestDir::new("version");
    let output = run_localpq(home.path(), &["--version"]);

    assert_eq!(output.status.code(), Some(0));
    let expected = format!("localpq {}", env!("CARGO_PKG_VERSION"));
    assert!(stdout(&output).contains(&expected), "{}", stdout(&output));
}

#[test]
fn help_prints_usage_and_exits_zero() {
    let home = TestDir::new("help");
    let output = run_localpq(home.path(), &["--help"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("--ssh-dir"), "{}", stdout(&output));
}

#[test]
fn unknown_argument_exits_two_with_message_on_stderr() {
    let home = TestDir::new("unknown");
    let output = run_localpq(home.path(), &["--verbose"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--verbose"), "{}", stderr(&output));
    assert_eq!(stdout(&output), "");
}

// --- Scanning ---------------------------------------------------------------

#[test]
fn scans_given_directory_and_exits_zero_without_action() {
    let home = TestDir::new("scan-warn");
    let keys = TestDir::new("scan-warn-keys");
    keys.write("id_ed25519.pub", ED25519_LINE);

    let output = run_localpq(home.path(), &["--ssh-dir", keys.path().to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(0));
    assert!(
        stdout(&output).contains("id_ed25519.pub"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn action_finding_exits_one() {
    let home = TestDir::new("scan-action");
    let keys = TestDir::new("scan-action-keys");
    keys.write("id_dsa.pub", DSA_LINE);

    let output = run_localpq(home.path(), &["--ssh-dir", keys.path().to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stdout(&output).contains("id_dsa.pub"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn missing_ssh_dir_exits_two_and_prints_no_report() {
    // ~/.ssh has a key, so a half report would have something to show.
    let home = TestDir::new("missing-dir");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    fs::write(home.path().join(".ssh/id_ed25519.pub"), ED25519_LINE).unwrap();
    let missing = home.path().join("no-such-dir");

    let output = run_localpq(home.path(), &["--ssh-dir", missing.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("no-such-dir"),
        "{}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "");
}

#[test]
fn key_comment_is_not_printed() {
    let home = TestDir::new("comment");
    let keys = TestDir::new("comment-keys");
    keys.write("id_ed25519.pub", ED25519_LINE);

    for extra_args in [&[][..], &["--explain"][..]] {
        let mut args = vec!["--ssh-dir", keys.path().to_str().unwrap()];
        args.extend_from_slice(extra_args);

        let output = run_localpq(home.path(), &args);

        assert!(
            !stdout(&output).contains("user@example.com"),
            "{args:?}: {}",
            stdout(&output)
        );
    }
}

// --- Report -------------------------------------------------------------------

#[test]
fn output_is_the_report_with_summary_and_hint() {
    let home = TestDir::new("report");
    // An empty ~/.ssh, so the default directory adds no findings.
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let keys = TestDir::new("report-keys");
    keys.write("id_dsa.pub", DSA_LINE);

    let output = run_localpq(home.path(), &["--ssh-dir", keys.path().to_str().unwrap()]);
    let text = stdout(&output);

    assert!(
        text.starts_with("localpq - post-quantum readiness check\n"),
        "{text}"
    );
    assert!(text.contains("    ACTION  id_dsa.pub"), "{text}");
    assert!(
        text.contains("Summary: ACTION 1, WARN 0, INFO 0, OK 0\n"),
        "{text}"
    );
    assert!(text.contains("Run with --explain"), "{text}");
}

#[test]
fn explain_shows_how_to_fix() {
    let home = TestDir::new("explain");
    let keys = TestDir::new("explain-keys");
    keys.write("id_dsa.pub", DSA_LINE);

    let output = run_localpq(
        home.path(),
        &["--explain", "--ssh-dir", keys.path().to_str().unwrap()],
    );
    let text = stdout(&output);

    assert!(text.contains("ssh-keygen -t"), "{text}");
    assert!(!text.contains("Run with --explain"), "{text}");
}

// --- Default ~/.ssh -------------------------------------------------------------

#[test]
fn no_arguments_scans_home_ssh_directory() {
    let home = TestDir::new("default-scan");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    fs::write(home.path().join(".ssh/id_dsa.pub"), DSA_LINE).unwrap();

    let output = run_localpq(home.path(), &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(1));
    assert!(text.contains("id_dsa.pub"), "{text}");
}

#[test]
fn missing_home_ssh_directory_is_info_and_exits_zero() {
    let home = TestDir::new("default-missing");

    let output = run_localpq(home.path(), &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0));
    assert!(text.contains("(directory)"), "{text}");
    assert!(text.contains("not found"), "{text}");
}

#[test]
fn home_ssh_directory_given_again_is_listed_once() {
    let home = TestDir::new("default-dup");
    let ssh_dir = home.path().join(".ssh");
    fs::create_dir(&ssh_dir).unwrap();
    fs::write(ssh_dir.join("id_dsa.pub"), DSA_LINE).unwrap();

    let output = run_localpq(home.path(), &["--ssh-dir", ssh_dir.to_str().unwrap()]);
    let text = stdout(&output);

    assert_eq!(text.matches("id_dsa.pub").count(), 1, "{text}");
}

#[test]
fn unusable_home_is_info_and_exits_zero() {
    // HOME missing, or relative: ~/.ssh cannot be located.
    let unset = Command::new(env!("CARGO_BIN_EXE_localpq"))
        .env_remove("HOME")
        .output()
        .unwrap();
    let relative = Command::new(env!("CARGO_BIN_EXE_localpq"))
        .env("HOME", "relative/home")
        .output()
        .unwrap();

    for output in [unset, relative] {
        let text = stdout(&output);
        assert_eq!(output.status.code(), Some(0), "{text}");
        assert!(text.contains("  ~/.ssh\n"), "{text}");
        assert!(text.contains("home unknown"), "{text}");
    }
}

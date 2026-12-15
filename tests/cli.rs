//! End-to-end tests: run the real `localpq` binary as a separate process.
//!
//! Every run gets `HOME` pointed at an empty temporary directory, so the
//! tests never look at the real `~/.ssh` of whoever runs them, and `PATH`
//! pointed at a directory that holds either nothing or a fake `ssh` script,
//! so they never run the real `ssh` either.
//!
//! Unix only: the fake `ssh` is a `/bin/sh` script and the `HOME` handling
//! is the Unix one. Revisit when other platforms are supported.
//!
//! The exact output layout is not tested here (that belongs to the report
//! module); these tests check exit codes and that the right things appear.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};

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

const UBUNTU_VERSION: &str = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024";
const SNTRUP_KEX: &str = "curve25519-sha256\\nsntrup761x25519-sha512@openssh.com\\n";
const MLKEM_KEX: &str = "mlkem768x25519-sha256\\ncurve25519-sha256\\n";
const CLASSICAL_KEX: &str = "curve25519-sha256\\necdh-sha2-nistp256\\n";
const CLASSICAL_KEYS: &str = "ssh-ed25519\\nssh-rsa\\n";
const MLDSA_KEYS: &str = "ssh-mldsa44-ed25519\\nssh-ed25519\\n";

/// Writing a fake `ssh` while another test thread starts a process can make
/// running it fail with "Text file busy" (ETXTBSY). Every test that writes a
/// script or starts localpq therefore takes turns.
static PROCESS_LOCK: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    // A failed (panicked) test only poisons the lock; the data is ().
    PROCESS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Directory used as `PATH`. It does not exist unless a fake `ssh` is
/// written, so by default there is no `ssh` to find.
fn bin_dir(home: &Path) -> PathBuf {
    home.join("bin")
}

/// Run localpq with `args`, with `HOME` set to `home` and `PATH` to
/// `<home>/bin`.
fn run_localpq(home: &Path, args: &[&str]) -> Output {
    let _turn = one_at_a_time();
    run_unlocked(home, args)
}

fn run_unlocked(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_localpq"))
        .args(args)
        .env("HOME", home)
        .env("PATH", bin_dir(home))
        .output()
        .unwrap()
}

/// A fake `ssh` that answers `-V` on stderr (like the real one) and
/// `-Q kex` / `-Q key` on stdout.
fn fake_ssh_script(version: &str, kex: &str, keys: &str) -> String {
    format!(
        "#!/bin/sh\n\
         case \"$1 $2\" in\n\
         \"-V \") printf '%s\\n' '{version}' >&2 ;;\n\
         \"-Q kex\") printf '{kex}' ;;\n\
         \"-Q key\") printf '{keys}' ;;\n\
         *) exit 1 ;;\n\
         esac\n"
    )
}

const MODERN_VERSION: &str = "OpenSSH_10.6p1, OpenSSL 3.5.1 1 Jul 2025";

/// A fake `ssh` like `fake_ssh_script` that also answers `ssh -G` with
/// `config` (the effective configuration). Without it, `-G` fails, as on a
/// client older than OpenSSH 8.8.
fn fake_ssh_with_config(kex: &str, keys: &str, config: &str) -> String {
    format!(
        "#!/bin/sh\n\
         if [ \"$1\" = -G ]; then printf '{config}'; exit 0; fi\n\
         case \"$1 $2\" in\n\
         \"-V \") printf '%s\\n' '{MODERN_VERSION}' >&2 ;;\n\
         \"-Q kex\") printf '{kex}' ;;\n\
         \"-Q key\") printf '{keys}' ;;\n\
         *) exit 1 ;;\n\
         esac\n"
    )
}

/// Put `script` as `ssh` into `<home>/bin` and run localpq.
fn run_with_fake_ssh(home: &Path, script: &str, args: &[&str]) -> Output {
    use std::os::unix::fs::PermissionsExt;
    let _turn = one_at_a_time();
    let bin = bin_dir(home);
    fs::create_dir_all(&bin).unwrap();
    let ssh = bin.join("ssh");
    fs::write(&ssh, script).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    run_unlocked(home, args)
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
        text.contains("Summary: ACTION 1, WARN 0, INFO 1, OK 0\n"),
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
    // HOME missing, or relative: ~/.ssh cannot be located. PATH points at
    // an empty directory, so no real ssh is run.
    let empty_path = TestDir::new("unusable-home-path");
    let _turn = one_at_a_time();
    let unset = Command::new(env!("CARGO_BIN_EXE_localpq"))
        .env_remove("HOME")
        .env("PATH", empty_path.path())
        .output()
        .unwrap();
    let relative = Command::new(env!("CARGO_BIN_EXE_localpq"))
        .env("HOME", "relative/home")
        .env("PATH", empty_path.path())
        .output()
        .unwrap();

    for output in [unset, relative] {
        let text = stdout(&output);
        assert_eq!(output.status.code(), Some(0), "{text}");
        assert!(text.contains("  ~/.ssh\n"), "{text}");
        assert!(text.contains("home unknown"), "{text}");
    }
}

// --- OpenSSH client -----------------------------------------------------------

#[test]
fn missing_ssh_client_is_info_and_exits_zero() {
    let home = TestDir::new("client-missing");
    fs::create_dir(home.path().join(".ssh")).unwrap();

    let output = run_localpq(home.path(), &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("OpenSSH client\n"), "{text}");
    assert!(text.contains("OpenSSH client not found"), "{text}");
}

#[test]
fn client_section_comes_before_ssh_keys() {
    let home = TestDir::new("client-order");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(UBUNTU_VERSION, SNTRUP_KEX, CLASSICAL_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    let client = text.find("OpenSSH client\n").expect(&text);
    let keys = text.find("SSH keys\n").expect(&text);
    assert!(client < keys, "{text}");
}

#[test]
fn sntrup_only_client_is_warn_and_exits_zero() {
    let home = TestDir::new("client-sntrup");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(UBUNTU_VERSION, SNTRUP_KEX, CLASSICAL_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("WARN    key exchange"), "{text}");
    assert!(text.contains("OpenSSH 9.6p1"), "{text}");
}

#[test]
fn client_without_post_quantum_key_exchange_exits_one() {
    let home = TestDir::new("client-classical");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(UBUNTU_VERSION, CLASSICAL_KEX, CLASSICAL_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("ACTION  key exchange"), "{text}");
}

#[test]
fn modern_client_is_ok() {
    let home = TestDir::new("client-modern");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(
        "OpenSSH_10.6p1, OpenSSL 3.5.1 1 Jul 2025",
        MLKEM_KEX,
        MLDSA_KEYS,
    );

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("OK      key exchange"), "{text}");
    assert!(text.contains("OK      keys"), "{text}");
}

#[test]
fn explain_names_the_full_client_version() {
    let home = TestDir::new("client-explain");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(UBUNTU_VERSION, SNTRUP_KEX, CLASSICAL_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &["--explain"]);
    let text = stdout(&output);

    assert!(
        text.contains("Checked: OpenSSH 9.6p1 Ubuntu-3ubuntu13.20"),
        "{text}"
    );
}

// --- Effective configuration (ssh -G) -----------------------------------------

/// `ssh -G` output offering a classical method before ML-KEM, with private
/// values in other lines.
/// Shown on macOS builds only: proves the build's platform reaches the
/// output (platform::CURRENT_OS passed through to the ratings).
const WHICH_SSH_NOTE: &str = "macOS's own tools and some apps use Apple's /usr/bin/ssh";

#[test]
fn explain_notes_apples_ssh_on_macos_builds_only() {
    let home = TestDir::new("client-which-ssh");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(UBUNTU_VERSION, SNTRUP_KEX, CLASSICAL_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &["--explain"]);
    // The note's line break falls between words; compare with one space.
    let text = stdout(&output)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    assert_eq!(
        text.contains(WHICH_SSH_NOTE),
        cfg!(target_os = "macos"),
        "{text}"
    );
}

const CLASSICAL_FIRST_CONFIG: &str = "\
user private-user\\n\
hostname localpq.invalid\\n\
identityfile ~/.ssh/private-identity\\n\
proxycommand ssh -W %%h:%%p private-jump.example.com\\n\
kexalgorithms curve25519-sha256,mlkem768x25519-sha256\\n\
warnweakcrypto yes\\n";

const MLKEM_FIRST_WARNING_OFF_CONFIG: &str = "\
kexalgorithms mlkem768x25519-sha256,curve25519-sha256\\n\
warnweakcrypto no\\n";

#[test]
fn classical_method_offered_first_exits_one() {
    let home = TestDir::new("config-classical-first");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_with_config(MLKEM_KEX, MLDSA_KEYS, CLASSICAL_FIRST_CONFIG);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("ACTION  key exchange"), "{text}");
    assert!(text.contains("classical used first"), "{text}");
    assert!(!text.contains("configuration"), "{text}");
}

#[test]
fn explain_gives_the_kex_algorithms_fix() {
    let home = TestDir::new("config-fix");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_with_config(MLKEM_KEX, MLDSA_KEYS, CLASSICAL_FIRST_CONFIG);

    let output = run_with_fake_ssh(home.path(), &script, &["--explain"]);
    let text = stdout(&output);

    assert!(
        text.contains("KexAlgorithms ^mlkem768x25519-sha256"),
        "{text}"
    );
}

#[test]
fn private_configuration_values_are_never_printed() {
    let home = TestDir::new("config-privacy");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_with_config(MLKEM_KEX, MLDSA_KEYS, CLASSICAL_FIRST_CONFIG);

    for args in [&[][..], &["--explain"][..]] {
        let output = run_with_fake_ssh(home.path(), &script, args);
        let text = stdout(&output);
        for private in ["private-user", "private-identity", "private-jump"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }
}

#[test]
fn warning_switched_off_is_warn_and_exits_zero() {
    let home = TestDir::new("config-warning-off");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_with_config(MLKEM_KEX, MLDSA_KEYS, MLKEM_FIRST_WARNING_OFF_CONFIG);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("OK      key exchange"), "{text}");
    assert!(text.contains("WARN    WarnWeakCrypto"), "{text}");
}

#[test]
fn configuration_not_checked_is_info_and_exits_zero() {
    // The plain fake answers no -G, as a client older than OpenSSH 8.8.
    let home = TestDir::new("config-not-checked");
    fs::create_dir(home.path().join(".ssh")).unwrap();
    let script = fake_ssh_script(MODERN_VERSION, MLKEM_KEX, MLDSA_KEYS);

    let output = run_with_fake_ssh(home.path(), &script, &[]);
    let text = stdout(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("OK      key exchange"), "{text}");
    assert!(text.contains("INFO    configuration"), "{text}");
}

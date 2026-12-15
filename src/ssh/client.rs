//! Running the local OpenSSH client to find out what it supports.
//!
//! Runs `<program> -V`, `<program> -Q kex` and `<program> -Q key`. None of
//! these connect anywhere or read keys. The program's stdin is empty
//! (`/dev/null`), so it cannot wait for input; there is no timeout.
//!
//! - Program not found: Info "not found".
//! - It cannot be started for another reason, or `-V` is not a recognised
//!   OpenSSH version: Info "unrecognised", no further queries.
//! - A `-Q` query fails (cannot run, or exits with an error): its list is
//!   empty, which the rating reports as "not checked".
//!
//! The version is read from stderr, where `ssh -V` prints it; query results
//! from stdout. Rating lives in `capability`; this module only runs things.

use crate::finding::Finding;
use crate::ssh::capability::{
    client_not_found, parse_algorithm_list, rate_client, unrecognised_version,
};
use crate::ssh::version::parse_version;
use std::ffi::OsStr;
use std::io;
use std::process::{Command, Output, Stdio};

/// Check the OpenSSH client `program` (a name looked up on `PATH`, or a
/// path) and return its findings.
pub fn check_client(program: &OsStr) -> Vec<Finding> {
    let version_output = match run(program, &["-V"]) {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return vec![client_not_found()],
        Err(_) => return vec![unrecognised_version()],
    };

    let Some(version) = parse_version(&String::from_utf8_lossy(&version_output.stderr)) else {
        return vec![unrecognised_version()];
    };

    let kex_methods = query(program, "kex");
    let key_types = query(program, "key");
    // The effective configuration (`ssh -G`) is not queried yet.
    rate_client(&version, &kex_methods, &key_types, None)
}

/// The names `<program> -Q <what>` lists, or an empty list if it fails.
fn query(program: &OsStr, what: &str) -> Vec<String> {
    match run(program, &["-Q", what]) {
        Ok(output) if output.status.success() => {
            parse_algorithm_list(&String::from_utf8_lossy(&output.stdout))
        }
        _ => Vec::new(),
    }
}

/// Run `program` with `args` and empty stdin; capture stdout and stderr.
fn run(program: &OsStr, args: &[&str]) -> io::Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
}

#[cfg(all(test, unix))]
mod tests {
    use super::check_client;
    use crate::finding::{Finding, Severity};
    use crate::ssh::capability::{client_not_found, unrecognised_version};
    use crate::test_support::TestDir;
    use std::ffi::OsStr;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};

    /// Writing a script and running it while another test thread starts a
    /// process can fail with "Text file busy" (ETXTBSY): the other child
    /// briefly inherits the open file. These tests therefore take turns.
    static PROCESS_LOCK: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> MutexGuard<'static, ()> {
        // A failed (panicked) test only poisons the lock; the data is ().
        PROCESS_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn check_program(program: &OsStr) -> Vec<Finding> {
        let _turn = one_at_a_time();
        check_client(program)
    }

    const UBUNTU_VERSION: &str = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024";

    /// A fake `ssh` that answers `-V` on stderr (like the real one) and
    /// `-Q kex` / `-Q key` on stdout. Anything else exits with 1.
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

    fn check(dir: &TestDir, script: &str) -> Vec<Finding> {
        let _turn = one_at_a_time();
        let program: PathBuf = dir.write_executable("ssh", script);
        check_client(program.as_os_str())
    }

    fn severities(findings: &[Finding]) -> Vec<Severity> {
        findings.iter().map(|finding| finding.severity).collect()
    }

    #[test]
    fn missing_program_is_reported_as_not_found() {
        let dir = TestDir::new("client-missing");
        let program = dir.path().join("ssh");
        assert_eq!(check_program(program.as_os_str()), vec![client_not_found()]);
    }

    #[test]
    fn rates_a_working_client() {
        let dir = TestDir::new("client-working");
        let script = fake_ssh_script(
            UBUNTU_VERSION,
            "curve25519-sha256\\nsntrup761x25519-sha512@openssh.com\\n",
            "ssh-ed25519\\nssh-rsa\\n",
        );

        let findings = check(&dir, &script);

        // The fake answers no `-G`, so the configuration is not checked.
        assert_eq!(
            severities(&findings),
            vec![Severity::Warn, Severity::Info, Severity::Info]
        );
        assert_eq!(findings[0].detail, "OpenSSH 9.6p1");
    }

    #[test]
    fn mlkem_and_mldsa_client_is_ok() {
        let dir = TestDir::new("client-modern");
        let script = fake_ssh_script(
            "OpenSSH_10.6p1, OpenSSL 3.5.1 1 Jul 2025",
            "mlkem768x25519-sha256\\ncurve25519-sha256\\n",
            "ssh-mldsa44-ed25519\\nssh-ed25519\\n",
        );

        let findings = check(&dir, &script);

        assert_eq!(
            severities(&findings),
            vec![Severity::Ok, Severity::Ok, Severity::Info]
        );
    }

    #[test]
    fn unrecognised_version_is_not_checked_further() {
        let dir = TestDir::new("client-unrecognised");
        let script = fake_ssh_script("Dropbear v2022.83", "mlkem768x25519-sha256\\n", "");
        assert_eq!(check(&dir, &script), vec![unrecognised_version()]);
    }

    #[test]
    fn version_is_read_from_stderr_only() {
        let dir = TestDir::new("client-stdout-version");
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{UBUNTU_VERSION}'\n");
        assert_eq!(check(&dir, &script), vec![unrecognised_version()]);
    }

    #[test]
    fn failing_queries_give_not_checked_findings() {
        let dir = TestDir::new("client-query-fails");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = -V ]; then printf '%s\\n' '{UBUNTU_VERSION}' >&2; exit 0; fi\n\
             exit 1\n"
        );

        let findings = check(&dir, &script);

        assert_eq!(
            severities(&findings),
            vec![Severity::Info, Severity::Info, Severity::Info]
        );
        for finding in &findings {
            assert!(
                finding.message.contains("not checked"),
                "{}",
                finding.message
            );
        }
    }

    #[test]
    fn query_output_is_ignored_when_it_exits_with_an_error() {
        let dir = TestDir::new("client-query-error-status");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = -V ]; then printf '%s\\n' '{UBUNTU_VERSION}' >&2; exit 0; fi\n\
             printf 'mlkem768x25519-sha256\\nssh-mldsa44-ed25519\\n'\n\
             exit 1\n"
        );

        let findings = check(&dir, &script);

        assert_eq!(
            severities(&findings),
            vec![Severity::Info, Severity::Info, Severity::Info]
        );
    }

    /// stdin must be empty (`/dev/null`), so a broken or fake `ssh` cannot
    /// wait for input. The fake only answers if its stdin is /dev/null.
    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_gets_empty_stdin() {
        let dir = TestDir::new("client-stdin");
        let script = format!(
            "#!/bin/sh\n\
             [ \"$(readlink /proc/$$/fd/0)\" = /dev/null ] || exit 1\n\
             printf '%s\\n' '{UBUNTU_VERSION}' >&2\n"
        );

        let findings = check(&dir, &script);

        assert_ne!(findings, vec![unrecognised_version()]);
    }
}

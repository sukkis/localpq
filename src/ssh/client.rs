//! Running the local OpenSSH client to find out what it supports.
//!
//! Runs `<program> -V`, `<program> -Q kex`, `<program> -Q key` and
//! `<program> -G` (see `CONFIG_ARGS`). None of these connect anywhere or read
//! keys. The program's stdin is empty
//! (`/dev/null`), so it cannot wait for input, and each run is killed after
//! `CHILD_TIMEOUT`.
//!
//! - Program not found: Info "not found".
//! - It cannot be started for another reason, times out, or `-V` is not a
//!   recognised OpenSSH version: Info "unrecognised", no further queries.
//! - A `-Q` query fails (cannot run, exits with an error, times out): its
//!   list is empty, which the rating reports as "not checked".
//! - `-G` fails the same way: no configuration, which the rating reports as
//!   "configuration not checked". Clients older than OpenSSH 8.8 always fail
//!   here, as they do not know `CanonicalizePermittedCNAMEs=none`.
//!
//! The version is read from stderr, where `ssh -V` prints it; query results
//! from stdout. Rating lives in `capability`; this module only runs things.

use crate::finding::Finding;
use crate::platform::CURRENT_OS;
use crate::ssh::capability::{
    client_not_found, parse_algorithm_list, rate_client, unrecognised_version,
};
use crate::ssh::effective_config::{EffectiveConfig, parse_effective_config};
use crate::ssh::version::parse_version;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// Longest time one run of `ssh` may take before it is killed. The real
/// `ssh -V` and `-Q` answer at once; this guards against a broken or fake
/// `ssh`.
pub(crate) const CHILD_TIMEOUT: Duration = Duration::from_secs(10);

/// Arguments for `ssh -G`: print the effective configuration for a host,
/// without connecting. `localpq.invalid` is a reserved name (RFC 2606) that
/// no `Host` block is likely to match, so the result is what applies to any
/// host. The two options stop `-G` from looking up host names in DNS, which
/// a configuration with hostname canonicalisation would otherwise do; they
/// override the configuration files.
const CONFIG_ARGS: [&str; 6] = [
    "-G",
    "-o",
    "CanonicalizeHostname=no",
    "-o",
    "CanonicalizePermittedCNAMEs=none",
    "localpq.invalid",
];

/// How often to check whether the program has exited.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Check the OpenSSH client `program` (a name looked up on `PATH`, or a
/// path) and return its findings.
pub fn check_client(program: &OsStr) -> Vec<Finding> {
    let version_output = match run(program, &["-V"], CHILD_TIMEOUT) {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return vec![client_not_found()],
        Err(_) => return vec![unrecognised_version()],
    };

    let Some(version) = parse_version(&String::from_utf8_lossy(&version_output.stderr)) else {
        return vec![unrecognised_version()];
    };

    let kex_methods = query(program, "kex");
    let key_types = query(program, "key");
    let effective_config = query_effective_config(program);
    rate_client(
        &version,
        &kex_methods,
        &key_types,
        effective_config.as_ref(),
        CURRENT_OS,
    )
}

/// The effective configuration from `ssh -G`, or `None` if it fails.
fn query_effective_config(program: &OsStr) -> Option<EffectiveConfig> {
    match run(program, &CONFIG_ARGS, CHILD_TIMEOUT) {
        Ok(output) if output.status.success() => Some(parse_effective_config(
            &String::from_utf8_lossy(&output.stdout),
        )),
        _ => None,
    }
}

/// The names `<program> -Q <what>` lists, or an empty list if it fails.
fn query(program: &OsStr, what: &str) -> Vec<String> {
    match run(program, &["-Q", what], CHILD_TIMEOUT) {
        Ok(output) if output.status.success() => {
            parse_algorithm_list(&String::from_utf8_lossy(&output.stdout))
        }
        _ => Vec::new(),
    }
}

/// Run `program` with `args` and empty stdin; capture stdout and stderr.
/// If it has not finished within `timeout`, kill it and return a
/// `TimedOut` error.
///
/// stdout and stderr are read in background threads while the program runs,
/// so it cannot block on a full pipe. After a kill the readers are not waited
/// for: a command the program started (e.g. by ssh for `Match exec`) may
/// still hold stderr open. They end when it closes, or when localpq exits.
fn run(program: &OsStr, args: &[&str], timeout: Duration) -> io::Result<Output> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = read_in_background(child.stdout.take());
    let stderr = read_in_background(child.stderr.take());

    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            // Errors here mean it has already exited; either way it is gone.
            let _ = child.kill();
            let _ = child.wait();
            return Err(timed_out());
        }
        thread::sleep(POLL_INTERVAL);
    };

    // The program has exited, but a command it started may still hold its
    // output open, so collecting also stops at the deadline.
    Ok(Output {
        status,
        stdout: collect(&stdout, deadline)?,
        stderr: collect(&stderr, deadline)?,
    })
}

/// Read all of `pipe` in a new thread; the result arrives on the receiver.
fn read_in_background<R: Read + Send + 'static>(pipe: Option<R>) -> Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = match pipe {
            Some(mut pipe) => pipe.read_to_end(&mut bytes).map(|_| bytes),
            None => Ok(bytes),
        };
        // The receiver is gone only if `run` has given up; nothing to do.
        let _ = sender.send(result);
    });
    receiver
}

/// Wait for a reader's result until `deadline`.
fn collect(reader: &Receiver<io::Result<Vec<u8>>>, deadline: Instant) -> io::Result<Vec<u8>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match reader.recv_timeout(remaining) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(timed_out()),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other("output reader stopped")),
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out")
}

#[cfg(all(test, unix))]
mod tests {
    use super::{CHILD_TIMEOUT, check_client, run};
    use crate::finding::{Finding, Severity};
    use crate::ssh::capability::{client_not_found, unrecognised_version};
    use crate::test_support::TestDir;
    use std::ffi::OsStr;
    use std::io;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard};
    use std::time::{Duration, Instant};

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

    // --- Effective configuration (ssh -G) ---------------------------------

    /// The exact arguments localpq must pass: the two options that prevent
    /// DNS lookups, and the reserved host name.
    const CONFIG_ARGS: &str =
        "-G -o CanonicalizeHostname=no -o CanonicalizePermittedCNAMEs=none localpq.invalid";

    /// A fake `ssh` like `fake_ssh_script` that also answers `ssh -G`, but
    /// only when called with exactly `CONFIG_ARGS`; it then prints `config`
    /// and exits with `config_status`.
    fn fake_ssh_with_config(kex: &str, config: &str, config_status: u8) -> String {
        format!(
            "#!/bin/sh\n\
             if [ \"$*\" = '{CONFIG_ARGS}' ]; then printf '{config}'; exit {config_status}; fi\n\
             case \"$1 $2\" in\n\
             \"-V \") printf '%s\\n' '{UBUNTU_VERSION}' >&2 ;;\n\
             \"-Q kex\") printf '{kex}' ;;\n\
             \"-Q key\") printf 'ssh-ed25519\\n' ;;\n\
             *) exit 1 ;;\n\
             esac\n"
        )
    }

    const SUPPORTS_MLKEM: &str = "curve25519-sha256\\nmlkem768x25519-sha256\\n";

    #[test]
    fn configuration_order_is_used_with_the_exact_arguments() {
        // Supported, but the configuration offers a classical method first.
        let dir = TestDir::new("client-config-order");
        let script = fake_ssh_with_config(
            SUPPORTS_MLKEM,
            "user someone\\nkexalgorithms curve25519-sha256,mlkem768x25519-sha256\\n",
            0,
        );

        let findings = check(&dir, &script);

        // Key exchange, keys; no "configuration not checked" line.
        assert_eq!(
            severities(&findings),
            vec![Severity::Action, Severity::Info]
        );
        assert_eq!(
            findings[0].message,
            "post-quantum available, classical used first"
        );
    }

    #[test]
    fn warning_setting_from_the_configuration_is_rated() {
        let dir = TestDir::new("client-config-warning");
        let script = fake_ssh_with_config(
            SUPPORTS_MLKEM,
            "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\\nwarnweakcrypto no\\n",
            0,
        );

        let findings = check(&dir, &script);

        assert_eq!(
            severities(&findings),
            vec![Severity::Ok, Severity::Info, Severity::Warn]
        );
        assert_eq!(findings[2].subject, "WarnWeakCrypto");
    }

    #[test]
    fn configuration_output_is_ignored_when_it_exits_with_an_error() {
        // E.g. a client older than 8.8 rejecting an option, or a config
        // error: whatever it printed does not count.
        let dir = TestDir::new("client-config-error");
        let script = fake_ssh_with_config(
            SUPPORTS_MLKEM,
            "kexalgorithms curve25519-sha256\\nwarnweakcrypto no\\n",
            255,
        );

        let findings = check(&dir, &script);

        // Rated from -Q (ML-KEM supported: Ok), plus "not checked".
        assert_eq!(
            severities(&findings),
            vec![Severity::Ok, Severity::Info, Severity::Info]
        );
        assert_eq!(findings[2].subject, "configuration");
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
    /// Linux only because the fake reads `/proc`; the code under test is the
    /// same on every Unix.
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

    // --- Timeout ----------------------------------------------------------

    const SHORT_TIMEOUT: Duration = Duration::from_millis(200);

    /// Run `script` as a program with the given timeout.
    fn run_script(
        dir: &TestDir,
        script: &str,
        timeout: Duration,
    ) -> io::Result<std::process::Output> {
        let _turn = one_at_a_time();
        let program: PathBuf = dir.write_executable("ssh", script);
        run(program.as_os_str(), &["-V"], timeout)
    }

    #[test]
    fn timeout_is_ten_seconds() {
        assert_eq!(CHILD_TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn fast_program_output_is_returned() {
        let dir = TestDir::new("timeout-fast");
        let output = run_script(
            &dir,
            "#!/bin/sh\nprintf out; printf err >&2\n",
            SHORT_TIMEOUT,
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
    }

    #[test]
    fn output_larger_than_a_pipe_buffer_is_read_in_full() {
        // A pipe holds about 64 KiB. If output were only read after the
        // program exits, the program would block on a full pipe and time out.
        let dir = TestDir::new("timeout-large");
        let script = "#!/bin/sh\ni=0\nwhile [ $i -lt 4000 ]; do\n  \
                      printf '%063d\\n' $i\n  printf '%063d\\n' $i >&2\n  \
                      i=$((i + 1))\ndone\n";
        // The full timeout, so a slow machine does not fail this test.
        let output = run_script(&dir, script, CHILD_TIMEOUT).unwrap();
        assert_eq!(output.stdout.len(), 4000 * 64);
        assert_eq!(output.stderr.len(), 4000 * 64);
    }

    // The two tests below wait for timeouts (about 2 s together), so they are
    // ignored by default. Run with: just timeout

    #[test]
    #[ignore = "slow: waits for a timeout"]
    fn slow_program_is_killed_after_the_timeout() {
        // Without a kill, the marker file would appear after a second.
        let dir = TestDir::new("timeout-slow");
        let marker = dir.path().join("still-running");
        let script = format!("#!/bin/sh\nsleep 1\ntouch '{}'\n", marker.display());

        let started = Instant::now();
        let result = run_script(&dir, &script, SHORT_TIMEOUT);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "{:?}",
            started.elapsed()
        );
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!marker.exists(), "the program was not killed");
    }

    #[test]
    #[ignore = "slow: waits for a timeout"]
    fn timeout_does_not_wait_for_a_command_holding_stderr() {
        // Like a `Match exec` command that ssh started: it keeps stderr open
        // after the program itself is killed. localpq must not wait for it.
        let dir = TestDir::new("timeout-stderr-held");
        let script = "#!/bin/sh\n(sleep 2) &\nsleep 2\n";

        let started = Instant::now();
        let result = run_script(&dir, script, SHORT_TIMEOUT);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
    }
}

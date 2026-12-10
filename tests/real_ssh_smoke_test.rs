//! Opt-in smoke test against the real `ssh` on `PATH`.
//!
//! All other tests use fake `ssh` scripts. This one checks that localpq
//! understands what a real OpenSSH client prints, so a change in the output
//! format shows up. It asserts no particular version or algorithms, so it
//! passes on any machine with a working OpenSSH client, and it keeps nothing
//! from the machine it runs on.
//!
//! Ignored by default (a machine without `ssh` would fail it). Run with:
//!   cargo test --test real_ssh_smoke_test -- --ignored

use localpq::platform::SSH_PROGRAM;
use localpq::ssh::capability::{client_not_found, unrecognised_version};
use localpq::ssh::client::check_client;
use std::ffi::OsStr;

#[test]
#[ignore = "runs the real ssh on PATH"]
fn real_ssh_client_is_recognised_and_answers_queries() {
    let findings = check_client(OsStr::new(SSH_PROGRAM));

    assert_ne!(findings, vec![client_not_found()], "no ssh on PATH");
    assert_ne!(
        findings,
        vec![unrecognised_version()],
        "ssh -V output not recognised"
    );
    assert_eq!(findings.len(), 2, "{findings:?}");
    for finding in &findings {
        assert!(
            !finding.message.contains("not checked"),
            "ssh -Q gave no list: {finding:?}"
        );
    }
}

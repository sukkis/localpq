//! Findings: the common result type every check produces.
//!
//! A check (SSH keys now; OpenSSH version and config later) inspects
//! something on the local machine and reports one `Finding` per thing it
//! looked at. The overall exit code of localpq is derived from the findings.

/// How serious a finding is, from "all good" to "you should do something".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Already post-quantum ready.
    Ok,
    /// Worth knowing, nothing to do (e.g. a file that could not be assessed).
    Info,
    /// Not post-quantum safe, but no urgent action (e.g. an Ed25519 key).
    Warn,
    /// The user should act (e.g. a DSA key or a weak RSA key).
    Action,
}

/// One result of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// What the finding is about, e.g. a key file name.
    pub subject: String,
    /// Short facts about the subject, e.g. `ssh-rsa 2048 bit`.
    pub detail: String,
    /// Short, human-readable explanation.
    pub message: String,
    /// Longer explanation and how to fix it, shown with `--explain`. May be
    /// empty; may span several lines.
    pub explanation: String,
}

/// Exit code for a set of findings: 1 if any finding requires action,
/// otherwise 0. Errors (exit code 2) are handled by the binary, not here.
pub fn exit_code(findings: &[Finding]) -> u8 {
    let action_needed = findings
        .iter()
        .any(|finding| finding.severity == Severity::Action);

    if action_needed { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::{Finding, Severity, exit_code};

    fn finding(severity: Severity) -> Finding {
        Finding {
            severity,
            subject: String::from("id_example.pub"),
            detail: String::from("ssh-ed25519"),
            message: String::from("example message"),
            explanation: String::new(),
        }
    }

    #[test]
    fn no_findings_exits_zero() {
        assert_eq!(exit_code(&[]), 0);
    }

    #[test]
    fn ok_info_and_warn_exit_zero() {
        let findings = [
            finding(Severity::Ok),
            finding(Severity::Info),
            finding(Severity::Warn),
        ];
        assert_eq!(exit_code(&findings), 0);
    }

    #[test]
    fn single_action_exits_one() {
        assert_eq!(exit_code(&[finding(Severity::Action)]), 1);
    }

    #[test]
    fn action_among_others_exits_one() {
        let findings = [
            finding(Severity::Warn),
            finding(Severity::Action),
            finding(Severity::Ok),
        ];
        assert_eq!(exit_code(&findings), 1);
    }
}

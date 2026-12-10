//! The text report: turns findings into what the user reads.
//!
//! Pure: builds a `String`, printing is the binary's job. Layout:
//!
//! ```text
//! localpq - post-quantum readiness check
//!
//! OpenSSH client
//!     WARN    key exchange    OpenSSH 9.6p1     post-quantum, but not the ML-KEM standard
//!
//! SSH keys
//!   /home/user/.ssh
//!     WARN    id_ed25519.pub  ssh-ed25519       classical key, not quantum-safe
//!     ACTION  old_rsa.pub     ssh-rsa 2048 bit  weak RSA key, replace
//!
//! Summary: ACTION 1, WARN 2, INFO 0, OK 0
//! Run with --explain for what each finding means and how to fix it.
//! ```
//!
//! Columns are aligned across the whole report. With `--explain`, each
//! finding's explanation follows it as indented lines and the hint is left out.

use crate::finding::{Finding, Severity};
use std::path::PathBuf;

const TITLE: &str = "localpq - post-quantum readiness check";
const CLIENT_SECTION_TITLE: &str = "OpenSSH client";
const SSH_SECTION_TITLE: &str = "SSH keys";
const EXPLAIN_HINT: &str = "Run with --explain for what each finding means and how to fix it.";

const DIRECTORY_INDENT: &str = "  ";
const FINDING_INDENT: &str = "    ";
/// Two spaces deeper than the subject column (4 indent + 6 label + 2 gap).
const EXPLANATION_INDENT: &str = "              ";
/// Width of the longest severity label, "ACTION".
const LABEL_WIDTH: usize = 6;

/// One scanned directory and what was found in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedDirectory {
    pub path: PathBuf,
    pub findings: Vec<Finding>,
}

/// Build the full report text: the OpenSSH client findings (section left
/// out if there are none), then the key findings per directory. With
/// `explain`, each finding's explanation is shown below it.
pub fn render(
    client_findings: &[Finding],
    directories: &[ScannedDirectory],
    explain: bool,
) -> String {
    let all_findings: Vec<&Finding> = client_findings
        .iter()
        .chain(directories.iter().flat_map(|directory| &directory.findings))
        .collect();
    let widths = ColumnWidths {
        subject: widest(all_findings.iter().map(|finding| finding.subject.as_str())),
        detail: widest(all_findings.iter().map(|finding| finding.detail.as_str())),
    };

    let mut report = format!("{TITLE}\n\n");

    if !client_findings.is_empty() {
        report.push_str(&format!("{CLIENT_SECTION_TITLE}\n"));
        for finding in client_findings {
            push_finding(&mut report, finding, &widths, explain);
        }
        report.push('\n');
    }

    report.push_str(&format!("{SSH_SECTION_TITLE}\n"));
    for directory in directories {
        report.push_str(&format!("{DIRECTORY_INDENT}{}\n", directory.path.display()));

        if directory.findings.is_empty() {
            report.push_str(&format!("{FINDING_INDENT}no SSH keys found\n"));
        }

        for finding in &directory.findings {
            push_finding(&mut report, finding, &widths, explain);
        }
    }

    report.push('\n');
    report.push_str(&summary_line(&all_findings));

    if !explain && !all_findings.is_empty() {
        report.push_str(EXPLAIN_HINT);
        report.push('\n');
    }

    report
}

/// Widths of the subject and detail columns, shared by all sections.
struct ColumnWidths {
    subject: usize,
    detail: usize,
}

/// Append one finding line and, with `explain`, its explanation.
fn push_finding(report: &mut String, finding: &Finding, widths: &ColumnWidths, explain: bool) {
    let subject_width = widths.subject;
    let detail_width = widths.detail;
    report.push_str(&format!(
        "{FINDING_INDENT}{:<LABEL_WIDTH$}  {:<subject_width$}  {:<detail_width$}  {}\n",
        label(finding.severity),
        finding.subject,
        finding.detail,
        finding.message,
    ));
    if explain {
        for line in finding.explanation.lines() {
            report.push_str(&format!("{EXPLANATION_INDENT}{line}\n"));
        }
    }
}

/// The label shown for a severity.
fn label(severity: Severity) -> &'static str {
    match severity {
        Severity::Ok => "OK",
        Severity::Info => "INFO",
        Severity::Warn => "WARN",
        Severity::Action => "ACTION",
    }
}

/// `Summary: ACTION n, WARN n, INFO n, OK n`, most serious first.
fn summary_line(findings: &[&Finding]) -> String {
    let count = |severity: Severity| {
        findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    };
    format!(
        "Summary: ACTION {}, WARN {}, INFO {}, OK {}\n",
        count(Severity::Action),
        count(Severity::Warn),
        count(Severity::Info),
        count(Severity::Ok),
    )
}

/// Length in characters of the longest text, 0 if there is none.
fn widest<'a>(texts: impl Iterator<Item = &'a str>) -> usize {
    texts.map(|text| text.chars().count()).max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{ScannedDirectory, render};
    use crate::finding::{Finding, Severity};
    use std::path::PathBuf;

    fn finding(severity: Severity, subject: &str, detail: &str, message: &str) -> Finding {
        Finding {
            severity,
            subject: subject.to_string(),
            detail: detail.to_string(),
            message: message.to_string(),
            explanation: String::new(),
        }
    }

    fn directory(path: &str, findings: Vec<Finding>) -> ScannedDirectory {
        ScannedDirectory {
            path: PathBuf::from(path),
            findings,
        }
    }

    fn sample_findings() -> Vec<Finding> {
        vec![
            finding(
                Severity::Warn,
                "id_ed25519.pub",
                "ssh-ed25519",
                "classical key, not quantum-safe",
            ),
            finding(
                Severity::Action,
                "old_rsa.pub",
                "ssh-rsa 2048 bit",
                "weak RSA key, replace",
            ),
            finding(
                Severity::Info,
                "deploy_key",
                "private key only",
                "not assessed (no .pub)",
            ),
        ]
    }

    fn lines(lines: &[&str]) -> String {
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }

    #[test]
    fn renders_full_report() {
        let report = render(
            &[],
            &[directory("/home/user/.ssh", sample_findings())],
            false,
        );

        let expected = lines(&[
            "localpq - post-quantum readiness check",
            "",
            "SSH keys",
            "  /home/user/.ssh",
            "    WARN    id_ed25519.pub  ssh-ed25519       classical key, not quantum-safe",
            "    ACTION  old_rsa.pub     ssh-rsa 2048 bit  weak RSA key, replace",
            "    INFO    deploy_key      private key only  not assessed (no .pub)",
            "",
            "Summary: ACTION 1, WARN 1, INFO 1, OK 0",
            "Run with --explain for what each finding means and how to fix it.",
        ]);
        assert_eq!(report, expected);
    }

    #[test]
    fn columns_align_across_directories() {
        let report = render(
            &[],
            &[
                directory(
                    "/home/user/.ssh",
                    vec![finding(
                        Severity::Ok,
                        "pq.pub",
                        "ssh-mldsa44-ed25519",
                        "fine",
                    )],
                ),
                directory(
                    "/home/user/keys",
                    vec![finding(
                        Severity::Warn,
                        "a-long-name.pub",
                        "ssh-ed25519",
                        "classical",
                    )],
                ),
            ],
            false,
        );

        assert!(report.contains(
            "  /home/user/.ssh\n    OK      pq.pub           ssh-mldsa44-ed25519  fine\n"
        ));
        assert!(report.contains(
            "  /home/user/keys\n    WARN    a-long-name.pub  ssh-ed25519          classical\n"
        ));
    }

    #[test]
    fn empty_directory_says_no_keys_found() {
        let report = render(&[], &[directory("/home/user/.ssh", vec![])], false);

        assert!(
            report.contains("  /home/user/.ssh\n    no SSH keys found\n"),
            "{report}"
        );
        assert!(report.contains("Summary: ACTION 0, WARN 0, INFO 0, OK 0\n"));
    }

    #[test]
    fn no_explain_hint_when_there_are_no_findings() {
        let report = render(&[], &[directory("/home/user/.ssh", vec![])], false);
        assert!(!report.contains("--explain"), "{report}");
    }

    #[test]
    fn summary_counts_each_severity() {
        let mut findings = sample_findings();
        findings.push(finding(Severity::Warn, "b.pub", "ssh-ed25519", "classical"));
        findings.push(finding(
            Severity::Ok,
            "c.pub",
            "ssh-mldsa44-ed25519",
            "fine",
        ));

        let report = render(&[], &[directory("/home/user/.ssh", findings)], false);

        assert!(
            report.contains("Summary: ACTION 1, WARN 2, INFO 1, OK 1\n"),
            "{report}"
        );
    }

    #[test]
    fn explain_shows_explanations_indented_below_each_finding() {
        let mut warn = finding(Severity::Warn, "id_ed25519.pub", "ssh-ed25519", "classical");
        warn.explanation = String::from("First line of advice.\nSecond line.");
        let ok = finding(Severity::Ok, "pq.pub", "ssh-mldsa44-ed25519", "fine");

        let report = render(&[], &[directory("/home/user/.ssh", vec![warn, ok])], true);

        let expected_block = lines(&[
            "    WARN    id_ed25519.pub  ssh-ed25519          classical",
            "              First line of advice.",
            "              Second line.",
            "    OK      pq.pub          ssh-mldsa44-ed25519  fine",
        ]);
        assert!(report.contains(&expected_block), "{report}");
        assert!(!report.contains("Run with --explain"), "{report}");
    }

    #[test]
    fn explanations_are_hidden_without_explain() {
        let mut warn = finding(Severity::Warn, "id_ed25519.pub", "ssh-ed25519", "classical");
        warn.explanation = String::from("Advice text.");

        let report = render(&[], &[directory("/home/user/.ssh", vec![warn])], false);

        assert!(!report.contains("Advice text."), "{report}");
    }

    // --- OpenSSH client section ------------------------------------------

    fn client_findings() -> Vec<Finding> {
        vec![
            finding(
                Severity::Warn,
                "key exchange",
                "OpenSSH 9.6p1",
                "post-quantum, but not the ML-KEM standard",
            ),
            finding(
                Severity::Info,
                "keys",
                "OpenSSH 9.6p1",
                "no post-quantum keys (needs OpenSSH 10.6+)",
            ),
        ]
    }

    #[test]
    fn renders_client_section_before_keys() {
        let key = finding(
            Severity::Warn,
            "id_ed25519.pub",
            "ssh-ed25519",
            "classical key, not quantum-safe",
        );
        let report = render(
            &client_findings(),
            &[directory("/home/user/.ssh", vec![key])],
            false,
        );

        let expected = lines(&[
            "localpq - post-quantum readiness check",
            "",
            "OpenSSH client",
            "    WARN    key exchange    OpenSSH 9.6p1  post-quantum, but not the ML-KEM standard",
            "    INFO    keys            OpenSSH 9.6p1  no post-quantum keys (needs OpenSSH 10.6+)",
            "",
            "SSH keys",
            "  /home/user/.ssh",
            "    WARN    id_ed25519.pub  ssh-ed25519    classical key, not quantum-safe",
            "",
            "Summary: ACTION 0, WARN 2, INFO 1, OK 0",
            "Run with --explain for what each finding means and how to fix it.",
        ]);
        assert_eq!(report, expected);
    }

    #[test]
    fn no_client_section_without_client_findings() {
        let report = render(
            &[],
            &[directory("/home/user/.ssh", sample_findings())],
            false,
        );
        assert!(!report.contains("OpenSSH client"), "{report}");
    }

    #[test]
    fn explain_shows_explanations_in_client_section() {
        let mut warn = finding(
            Severity::Warn,
            "key exchange",
            "OpenSSH 9.6p1",
            "not ML-KEM",
        );
        warn.explanation = String::from("Checked: OpenSSH 9.6p1.\nUpdate when you can.");

        let report = render(&[warn], &[directory("/home/user/.ssh", vec![])], true);

        let expected_block = lines(&[
            "OpenSSH client",
            "    WARN    key exchange  OpenSSH 9.6p1  not ML-KEM",
            "              Checked: OpenSSH 9.6p1.",
            "              Update when you can.",
            "",
            "SSH keys",
        ]);
        assert!(report.contains(&expected_block), "{report}");
    }

    #[test]
    fn explain_hint_shown_when_only_client_has_findings() {
        let report = render(
            &client_findings(),
            &[directory("/home/user/.ssh", vec![])],
            false,
        );
        assert!(report.contains("Run with --explain"), "{report}");
    }
}

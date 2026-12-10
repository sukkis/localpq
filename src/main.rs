//! The `localpq` command: parse arguments, run the checks, print the
//! findings and exit with 0 (nothing to do), 1 (action needed) or 2 (error).
//!
//! Kept thin on purpose: all logic lives in the library.

use localpq::audit::scan_ssh_directories;
use localpq::cli::{self, Command, Options};
use localpq::finding::{self, Finding};
use localpq::platform;
use localpq::report;
use localpq::ssh::client::check_client;
use std::ffi::OsStr;
use std::process::ExitCode;

const ERROR_EXIT_CODE: u8 = 2;

fn main() -> ExitCode {
    let command = match cli::parse_args(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => return exit_with_error(&error.to_string()),
    };

    match command {
        Command::Help => {
            print!("{}", cli::HELP_TEXT);
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("localpq {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Run(options) => run(&options),
    }
}

/// Check everything first, then print. If a `--ssh-dir` directory cannot be
/// read, report it and print nothing else, so the output is never half a
/// report.
fn run(options: &Options) -> ExitCode {
    let default_dir = platform::default_ssh_dir();

    let directories = match scan_ssh_directories(default_dir.as_deref(), &options.ssh_dirs) {
        Ok(directories) => directories,
        Err(error) => return exit_with_error(&error.to_string()),
    };
    let client_findings = check_client(OsStr::new(platform::SSH_PROGRAM));

    print!(
        "{}",
        report::render(&client_findings, &directories, options.explain)
    );

    let all_findings: Vec<Finding> = client_findings
        .into_iter()
        .chain(
            directories
                .into_iter()
                .flat_map(|directory| directory.findings),
        )
        .collect();
    ExitCode::from(finding::exit_code(&all_findings))
}

fn exit_with_error(message: &str) -> ExitCode {
    eprintln!("localpq: {message}");
    ExitCode::from(ERROR_EXIT_CODE)
}

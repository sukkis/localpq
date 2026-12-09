//! The `localpq` command: parse arguments, run the checks, print the
//! findings and exit with 0 (nothing to do), 1 (action needed) or 2 (error).
//!
//! Kept thin on purpose: all logic lives in the library.
//!
//! Temporary: the default `~/.ssh` is not scanned yet.

use localpq::cli::{self, Command, Options};
use localpq::finding::{self, Finding};
use localpq::report::{self, ScannedDirectory};
use localpq::ssh::scan::scan_directory;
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

/// Scan every directory first, then print. If any directory cannot be read,
/// report it and print nothing else, so the output is never half a report.
fn run(options: &Options) -> ExitCode {
    let mut directories = Vec::new();

    for dir in &options.ssh_dirs {
        match scan_directory(dir) {
            Ok(findings) => directories.push(ScannedDirectory {
                path: dir.clone(),
                findings,
            }),
            Err(error) => {
                return exit_with_error(&format!("cannot read {}: {error}", dir.display()));
            }
        }
    }

    print!("{}", report::render(&directories, options.explain));

    let all_findings: Vec<Finding> = directories
        .into_iter()
        .flat_map(|directory| directory.findings)
        .collect();
    ExitCode::from(finding::exit_code(&all_findings))
}

fn exit_with_error(message: &str) -> ExitCode {
    eprintln!("localpq: {message}");
    ExitCode::from(ERROR_EXIT_CODE)
}

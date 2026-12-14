//! Executable workspace build firewall.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_build_firewall::{check_workspace, Violation};

fn print_usage(program: &str) {
    eprintln!("usage: {program} [workspace-root]");
}

fn main() -> ExitCode {
    let mut workspace_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() > 1 {
        eprintln!("error: expected at most one workspace root");
        return ExitCode::from(2);
    }
    if let Some(arg) = args.first() {
        match arg.as_str() {
            "--help" | "-h" => {
                let program = env::args()
                    .next()
                    .unwrap_or_else(|| "pqvcs-build-firewall".to_owned());
                print_usage(&program);
                return ExitCode::SUCCESS;
            }
            _ if arg.starts_with('-') => {
                eprintln!("error: unknown option {arg}");
                return ExitCode::from(2);
            }
            _ => workspace_root = PathBuf::from(arg),
        }
    }

    match check_workspace(&workspace_root) {
        Ok(report) if report.violations.is_empty() => {
            let qualification = report.qualification.as_ref();
            println!(
                "build firewall: PASS ({} workspace crates, {} resolved packages; locked graph: {} registry + {} workspace packages, reproducibility {})",
                report.workspace_crates,
                report.resolved_packages,
                qualification.map_or(0, |report| report.registry_packages),
                qualification.map_or(0, |report| report.workspace_packages),
                qualification.map_or_else(
                    || "unknown".to_owned(),
                    |report| report.reproducibility.to_string(),
                ),
            );
            ExitCode::SUCCESS
        }
        Ok(report) => {
            eprintln!(
                "build firewall: FAIL ({} violation{} across {} workspace crates)",
                report.violations.len(),
                if report.violations.len() == 1 {
                    ""
                } else {
                    "s"
                },
                report.workspace_crates
            );
            for violation in report.violations {
                let code = violation.code();
                eprintln!("{code}: {violation}");
                if matches!(violation, Violation::MissingBoundaryCrate { .. }) {
                    eprintln!("hint: required trust-boundary crates must remain workspace members");
                }
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("build firewall: ERROR: {error}");
            ExitCode::FAILURE
        }
    }
}

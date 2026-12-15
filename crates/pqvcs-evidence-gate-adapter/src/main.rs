#![forbid(unsafe_code)]

use pqvcs_evidence_gate_adapter::verify_artifact_dir;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h")
        || args.len() != 6
        || args.first().map(String::as_str) != Some("verify")
        || args.get(1).map(String::as_str) != Some("--commit")
        || args.get(3).map(String::as_str) != Some("--tree")
    {
        eprintln!("Usage: pqvcs-evidence-gate-adapter verify --commit <git-commit-sha1> --tree <git-tree-sha1> <artifact-dir>\n\nValidates linux.json and windows.json evidence artifacts against the exact freeze tree. Artifacts are immutable runner outputs; this adapter never infers evidence from process success.");
        std::process::exit(if args.iter().any(|arg| arg == "--help" || arg == "-h") {
            0
        } else {
            2
        });
    }
    let commit = args.get(2).cloned().unwrap_or_default();
    let tree = args.get(4).cloned().unwrap_or_default();
    let Some(dir) = args.get(5).map(PathBuf::from) else {
        eprintln!("missing artifact directory");
        std::process::exit(2);
    };
    match verify_artifact_dir(&dir, &commit, &tree) {
        Ok(verified) => println!(
            "evidence-only gate verified: hosts={} lanes={} tests={} fuzz_targets={} mutations={}",
            verified.hosts,
            verified.lanes,
            verified.tests,
            verified.fuzz_targets,
            verified.mutations
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

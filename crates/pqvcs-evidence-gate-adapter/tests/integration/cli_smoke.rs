#![forbid(unsafe_code)]

//! Dedicated CLI smoke tests for the `pqvcs-evidence-gate-adapter` binary.
//!
//! Full packet matrices execute in-process in the sibling integration suites;
//! this binary covers argument parsing, `--help`, pass paths, exit code 1
//! failures, and exit code 7 for external-pending public-release packets.

use crate::common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_server_qualification::contract_vector_checkpoint::CHECKPOINT_SCHEMA_VERSION;
use serde_json::json;

use common::{
    contract_vector_valid_packet, final_unresolved_valid_packet, public_release_closed_packet,
    public_release_pending_packet, COMMIT, TREE,
};

fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(adapter_binary()).args(args).output().unwrap()
}

fn run_subcommand(subcommand: &str, path: &Path, commit: &str, tree: &str) -> Output {
    Command::new(adapter_binary())
        .args([subcommand, "--commit", commit, "--tree", tree])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn cli_help_and_argument_parsing_exit_codes() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let stderr = String::from_utf8(help.stderr).unwrap();
    assert!(stderr.contains("Usage:"));
    assert!(stderr.contains("verify-public-release"));
    assert!(stderr.contains("verify-contract-vector"));

    let bad = run_cli(&["verify-public-release", "--commit", COMMIT]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8(bad.stderr).unwrap().contains("Usage:"));
}

#[test]
fn cli_public_release_pass_pending_exit_seven_and_failure_exit_one() {
    let closed_path = common::write_packet(
        "evidence-cli-smoke",
        "public-closed",
        &public_release_closed_packet(),
    );
    let pass = run_subcommand("verify-public-release", &closed_path, COMMIT, TREE);
    assert_eq!(pass.status.code(), Some(0));
    let stdout = String::from_utf8(pass.stdout).unwrap();
    assert!(stdout.contains("automated public-release evidence closed"));
    assert!(stdout.contains("publication rights are not implied"));
    assert!(stdout.contains("separate explicit authority is required"));

    let fail = run_subcommand("verify-public-release", &closed_path, TREE, COMMIT);
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8(fail.stderr)
        .unwrap()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = fs::remove_file(&closed_path);

    let pending_path = common::write_packet(
        "evidence-cli-smoke",
        "public-pending",
        &public_release_pending_packet(),
    );
    let pending_out = run_subcommand("verify-public-release", &pending_path, COMMIT, TREE);
    assert_eq!(pending_out.status.code(), Some(7));
    let stderr = String::from_utf8(pending_out.stderr).unwrap();
    assert!(stderr.contains("pending_signoffs=2"));
    assert!(stderr.contains("naming_pending=1"));
    assert!(stderr.contains("not publication authorization"));
    let _ = fs::remove_file(&pending_path);
}

#[test]
fn cli_contract_vector_and_final_unresolved_register_pass_and_fail_paths() {
    let cv_path = common::write_packet(
        "evidence-cli-smoke",
        "cv-valid",
        &contract_vector_valid_packet(),
    );
    let pass = run_subcommand("verify-contract-vector", &cv_path, COMMIT, TREE);
    assert_eq!(pass.status.code(), Some(0));
    let stdout = String::from_utf8(pass.stdout).unwrap();
    assert!(stdout.contains("contract-vector checkpoint closed"));
    assert!(stdout.contains("record_types=35"));
    assert!(stdout.contains("negative_cases=90"));
    let _ = fs::remove_file(&cv_path);

    let bad_cv_path = common::write_packet(
        "evidence-cli-smoke",
        "cv-malformed",
        &json!({"schema_version": CHECKPOINT_SCHEMA_VERSION}),
    );
    let fail = run_subcommand("verify-contract-vector", &bad_cv_path, COMMIT, TREE);
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8(fail.stderr)
        .unwrap()
        .contains("packet: missing object field freeze"));
    let _ = fs::remove_file(&bad_cv_path);

    let register_path = common::write_packet(
        "evidence-cli-smoke",
        "register-valid",
        &final_unresolved_valid_packet(),
    );
    let reg_pass = run_subcommand(
        "verify-final-unresolved-register",
        &register_path,
        COMMIT,
        TREE,
    );
    assert_eq!(reg_pass.status.code(), Some(0));
    let reg_stdout = String::from_utf8(reg_pass.stdout).unwrap();
    assert!(reg_stdout.contains("final unresolved-items register verified"));
    assert!(reg_stdout.contains("no item is closed"));
    assert!(reg_stdout.contains("no dependent claim is qualified"));
    let _ = fs::remove_file(&register_path);
}

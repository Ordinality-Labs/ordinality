//! Unit and end-to-end tests for blast-radius budget enforcement at agent run close.

use std::fs;
use std::io::Cursor;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};

use super::{
    apply_blast_radius_decision, check_view_diff_blast_radius,
    prompt_blast_radius_violation_with_io, BlastRadiusMeasurement,
};
use crate::commands::agent::close::{end_run_with_context, ScopePromptDecision};
use crate::commands::agent::scope::build_delegation_patterns;
use crate::commands::{BridgeContext, RunContext};
use crate::error::{CliError, ScopeViolationDisposition};
use crate::keys::{publish_delegation, Signer};
use crate::ops::record;
use crate::ops::test_support::{fixture, init, Fixture};
use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};
use crate::wc;

fn start_agent_run(f: &mut Fixture, run: [u8; 16], scopes: &[String]) -> Signer {
    let now = SystemClock.now();
    let agent_key = KeyPair::generate(Profile::Default).unwrap();
    let delegation = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:budget-test".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: build_delegation_patterns(scopes, &[]).unwrap(),
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(60_000),
    };
    let signed = SignedRecord::sign(&delegation, f.device.key(), Profile::Default).unwrap();
    publish_delegation(&f.repo, &run, &signed, f.device.key().public()).unwrap();
    let delegation_id = signed.entry_id(f.repo.config().hash);
    let agent = Signer::Agent {
        key: agent_key,
        delegation: signed,
        delegation_id,
        run,
    };
    let view = crate::commands::agent::current_view(&f.repo, &f.idx).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    agent
}

#[test]
fn prompt_blast_radius_handles_approve_keep_revert_eof_and_non_interactive() {
    let measured = BlastRadiusMeasurement {
        files: 5,
        lines: 120,
        bytes: 4096,
    };
    let budget = BlastRadiusBudget {
        max_files: Some(3),
        max_lines: Some(200),
        max_bytes: None,
    };

    // Non-interactive falls back to Revert without writing a prompt.
    let mut out = Vec::new();
    let dec = prompt_blast_radius_violation_with_io(
        measured,
        budget,
        false,
        &mut Cursor::new(b"a\n"),
        &mut out,
    )
    .unwrap();
    assert_eq!(dec, ScopePromptDecision::Revert);
    assert!(out.is_empty());

    // Approve.
    let mut out = Vec::new();
    let dec = prompt_blast_radius_violation_with_io(
        measured,
        budget,
        true,
        &mut Cursor::new(b"a\n"),
        &mut out,
    )
    .unwrap();
    assert_eq!(dec, ScopePromptDecision::ApproveWithDeviceKey);
    let rendered = String::from_utf8(out).unwrap();
    assert!(
        rendered.contains("files: 5  (limit: 3, EXCEEDED)"),
        "{rendered}"
    );
    assert!(rendered.contains("lines: 120  (limit: 200)"), "{rendered}");
    assert!(rendered.contains("bytes: 4096  (unbounded)"), "{rendered}");

    // Keep.
    let dec = prompt_blast_radius_violation_with_io(
        measured,
        budget,
        true,
        &mut Cursor::new(b"keep\n"),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(dec, ScopePromptDecision::Keep);

    // Empty / default -> Revert.
    let dec = prompt_blast_radius_violation_with_io(
        measured,
        budget,
        true,
        &mut Cursor::new(b"\n"),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(dec, ScopePromptDecision::Revert);

    // EOF -> Revert.
    let dec = prompt_blast_radius_violation_with_io(
        measured,
        budget,
        true,
        &mut Cursor::new(b""),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(dec, ScopePromptDecision::Revert);
}

#[test]
fn end_run_within_budget_records_snapshot_and_run_end() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x11; 16], &["**".to_owned()]);
    fs::write(f.repo.root().join("hello.txt"), "line1\nline2\n").unwrap();

    let before_ops = f.idx.ops().len();
    end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Revert,
        BlastRadiusBudget {
            max_files: Some(2),
            max_lines: Some(5),
            max_bytes: Some(1024),
        },
        None,
    )
    .unwrap();

    // Snapshot + RUN_END both recorded.
    assert_eq!(f.idx.ops().len(), before_ops + 2);
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::RUN_END);
    assert_eq!(
        fs::read_to_string(f.repo.root().join("hello.txt")).unwrap(),
        "line1\nline2\n"
    );
}

#[test]
fn end_run_exceeding_max_files_reverts_changes_and_closes_run() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x22; 16], &["**".to_owned()]);
    fs::write(f.repo.root().join("a.txt"), "one\n").unwrap();
    fs::write(f.repo.root().join("b.txt"), "two\n").unwrap();

    let pre_run_view = f.idx.current_view().cloned();
    let before_ops = f.idx.ops().len();
    let err = end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Revert,
        BlastRadiusBudget {
            max_files: Some(1),
            ..BlastRadiusBudget::default()
        },
        None,
    )
    .unwrap_err();

    match err {
        CliError::AgentBlastRadiusViolation {
            changed_files,
            max_files,
            disposition,
            ..
        } => {
            assert_eq!(changed_files, 2);
            assert_eq!(max_files, Some(1));
            assert_eq!(disposition, ScopeViolationDisposition::Reverted);
        }
        other => panic!("expected AgentBlastRadiusViolation, got {other:?}"),
    }

    // No snapshot recorded; RUN_END recorded at pre-run view; files reverted on disk.
    assert_eq!(f.idx.ops().len(), before_ops + 1);
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::RUN_END);
    assert_eq!(f.idx.current_view().cloned(), pre_run_view);
    assert!(!f.repo.root().join("a.txt").exists());
    assert!(!f.repo.root().join("b.txt").exists());
}

#[test]
fn end_run_exceeding_max_lines_under_keep_leaves_files_on_disk() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x33; 16], &["**".to_owned()]);
    fs::write(f.repo.root().join("big.txt"), "1\n2\n3\n4\n5\n").unwrap();

    let pre_run_view = f.idx.current_view().cloned();
    let err = end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Keep,
        BlastRadiusBudget {
            max_lines: Some(3),
            ..BlastRadiusBudget::default()
        },
        None,
    )
    .unwrap_err();

    match err {
        CliError::AgentBlastRadiusViolation {
            changed_lines,
            max_lines,
            disposition,
            ..
        } => {
            assert_eq!(changed_lines, 5);
            assert_eq!(max_lines, Some(3));
            assert_eq!(disposition, ScopeViolationDisposition::Kept);
        }
        other => panic!("expected AgentBlastRadiusViolation, got {other:?}"),
    }

    // No snapshot recorded, RUN_END recorded, modified file kept on disk.
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::RUN_END);
    assert_eq!(f.idx.current_view().cloned(), pre_run_view);
    assert!(f.repo.root().join("big.txt").exists());
}

#[test]
fn end_run_exceeding_max_bytes_for_binary_file_reverts_and_blocks() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x44; 16], &["**".to_owned()]);
    // Binary payload with NUL bytes larger than max_bytes = 64.
    let payload = vec![0u8; 256];
    fs::write(f.repo.root().join("blob.bin"), &payload).unwrap();

    let err = end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Revert,
        BlastRadiusBudget {
            max_bytes: Some(64),
            ..BlastRadiusBudget::default()
        },
        None,
    )
    .unwrap_err();

    match err {
        CliError::AgentBlastRadiusViolation {
            changed_files,
            diff_bytes,
            max_bytes,
            disposition,
            ..
        } => {
            assert_eq!(changed_files, 1);
            assert!(diff_bytes >= 256, "diff_bytes={diff_bytes}");
            assert_eq!(max_bytes, Some(64));
            assert_eq!(disposition, ScopeViolationDisposition::Reverted);
        }
        other => panic!("expected AgentBlastRadiusViolation, got {other:?}"),
    }
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::RUN_END);
    assert!(!f.repo.root().join("blob.bin").exists());
}

#[test]
fn path_scope_violation_takes_precedence_over_blast_radius_budget() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x55; 16], &["src/**".to_owned()]);
    fs::write(f.repo.root().join("outside1.txt"), "a\nb\nc\n").unwrap();
    fs::write(f.repo.root().join("outside2.txt"), "d\ne\nf\n").unwrap();

    let err = end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Revert,
        BlastRadiusBudget {
            max_files: Some(1),
            ..BlastRadiusBudget::default()
        },
        None,
    )
    .unwrap_err();

    assert!(
        matches!(err, CliError::AgentScopeViolation { .. }),
        "expected AgentScopeViolation before blast-radius check, got {err:?}"
    );
}

#[test]
fn prompt_non_interactive_falls_back_to_revert_and_approve_records_with_device_key() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_agent_run(&mut f, [0x66; 16], &["**".to_owned()]);
    fs::write(f.repo.root().join("f1.txt"), "a\n").unwrap();
    fs::write(f.repo.root().join("f2.txt"), "b\n").unwrap();

    // Non-interactive Prompt (ctx = None) falls back to Revert.
    let err = end_run_with_context(
        &f.repo,
        &mut f.idx,
        &agent,
        false,
        ScopeViolationAction::Prompt,
        BlastRadiusBudget {
            max_files: Some(1),
            ..BlastRadiusBudget::default()
        },
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::AgentBlastRadiusViolation {
            disposition: ScopeViolationDisposition::Reverted,
            ..
        }
    ));
    assert!(!f.repo.root().join("f1.txt").exists());
    assert!(!f.repo.root().join("f2.txt").exists());

    // Now test interactive approval under the local device key via apply_blast_radius_decision.
    let agent2 = start_agent_run(&mut f, [0x67; 16], &["**".to_owned()]);
    fs::write(f.repo.root().join("approved1.txt"), "x\n").unwrap();
    fs::write(f.repo.root().join("approved2.txt"), "y\n").unwrap();
    let budget = BlastRadiusBudget {
        max_files: Some(1),
        ..BlastRadiusBudget::default()
    };
    let mut bridge = BridgeContext::default();
    let scan = wc::scan::scan_revision_with_store_and_context(
        &f.repo,
        &f.idx,
        &[],
        f.repo.store(),
        Some(&mut bridge),
    )
    .unwrap();
    let (new_view, _) = scan.changed.as_ref().expect("expected working copy diff");
    let measured = check_view_diff_blast_radius(&f.repo, &f.idx, new_view, budget)
        .unwrap()
        .expect("expected blast-radius breach");
    assert_eq!(measured.files, 2);

    let ks_dir = std::env::temp_dir().join(format!("ord-budget-ks-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ks_dir);
    let root = f.repo.root().to_path_buf();
    let ctx = RunContext::resolve(std::slice::from_ref(&root), None)
        .unwrap()
        .with_key_store_dir(&ks_dir);
    let before_ops = f.idx.ops().len();
    let outcome = apply_blast_radius_decision(
        &f.repo,
        &mut f.idx,
        &agent2,
        scan,
        measured,
        budget,
        ScopePromptDecision::ApproveWithDeviceKey,
        Some(&ctx),
        &mut bridge,
    )
    .unwrap();
    let _ = fs::remove_dir_all(&ks_dir);
    assert!(outcome.is_none(), "device approval should succeed");
    assert_eq!(f.idx.ops().len(), before_ops + 1);
    // Snapshot was signed by the local device key (no agent run attached).
    assert!(f.idx.ops().last().unwrap().run.is_none());
}

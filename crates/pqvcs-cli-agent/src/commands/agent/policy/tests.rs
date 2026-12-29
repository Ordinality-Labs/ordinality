//! Unit tests for active-run policy resolution and read-only `--check-path`
//! evaluation in `ord agent policy`.

use std::slice;

use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

use crate::commands::agent::scope::build_delegation_patterns;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::keys::{publish_delegation, AgentCredentials};
use crate::ops::test_support::{fixture, init};
use crate::prefs::{LayeredPreferences, ScopeViolationAction};
use crate::term::Presentation;

use super::active::{
    evaluate_active_paths, evaluate_static_paths, resolve_active_run_policy_from_record,
    PathCheckVerdict,
};
use super::{agent_policy, resolve_agent_policy, AgentPolicyArgs, CliPolicyOverrides};

fn sample_delegation(
    repository: &[u8],
    run: [u8; 16],
    workload: &[u8],
    scopes: &[String],
    deny_paths: &[String],
    not_before: u64,
    expiry: u64,
) -> DelegationRecord {
    let device = KeyPair::generate(Profile::Default).unwrap();
    let agent = KeyPair::generate(Profile::Default).unwrap();
    let patterns = build_delegation_patterns(scopes, deny_paths).unwrap();
    DelegationRecord {
        delegator: device.key_id(),
        agent_public_key: agent.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repository.to_vec(),
            patterns,
            actions: vec![ActionType::Land],
        }],
        not_before,
        expiry,
    }
}

#[test]
fn active_run_policy_extracts_live_scope_ttl_and_violation_policy() {
    let run = [0xab; 16];
    let repo_id = b"repo-id";
    let record = sample_delegation(
        repo_id,
        run,
        b"local:scoped-coder",
        &["src/**".to_owned(), "tests/**".to_owned()],
        &["src/secrets/**".to_owned()],
        1_000,
        61_000,
    );

    let active =
        resolve_active_run_policy_from_record(&run, &record, repo_id, 11_000, Some("keep"));
    assert_eq!(active.run_id, hex::encode(run));
    assert_eq!(active.workload, b"local:scoped-coder");
    assert_eq!(active.name, b"scoped-coder");
    assert_eq!(active.remaining_ttl_ms, 50_000);
    assert!(!active.expired);
    assert_eq!(active.on_scope_violation, ScopeViolationAction::Keep);
    assert_eq!(active.on_scope_violation_source, "active_run");
    assert_eq!(active.scope, vec![b"src/**".to_vec(), b"tests/**".to_vec()]);
    assert_eq!(active.deny_paths, vec![b"src/secrets/**".to_vec()]);

    let verdicts = evaluate_active_paths(
        &record,
        repo_id,
        11_000,
        &[
            "./src/lib.rs".to_owned(),
            "src/secrets/key.pem".to_owned(),
            "README.md".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(
        verdicts,
        vec![
            PathCheckVerdict {
                path: b"src/lib.rs".to_vec(),
                allowed: true,
                reason: "allowed",
            },
            PathCheckVerdict {
                path: b"src/secrets/key.pem".to_vec(),
                allowed: false,
                reason: "out_of_scope",
            },
            PathCheckVerdict {
                path: b"README.md".to_vec(),
                allowed: false,
                reason: "out_of_scope",
            },
        ]
    );
}

#[test]
fn expired_active_delegation_clamps_ttl_to_zero_and_denies_all_paths() {
    let run = [0xcd; 16];
    let repo_id = b"repo-id";
    let record = sample_delegation(
        repo_id,
        run,
        b"local:expired-bot",
        &["src/**".to_owned()],
        &[],
        1_000,
        5_000,
    );

    let active = resolve_active_run_policy_from_record(&run, &record, repo_id, 9_500, None);
    assert_eq!(active.remaining_ttl_ms, 0);
    assert!(active.expired);
    assert_eq!(active.on_scope_violation, ScopeViolationAction::Revert);
    assert_eq!(active.on_scope_violation_source, "default");

    let verdicts =
        evaluate_active_paths(&record, repo_id, 9_500, &["src/lib.rs".to_owned()]).unwrap();
    assert_eq!(
        verdicts,
        vec![PathCheckVerdict {
            path: b"src/lib.rs".to_vec(),
            allowed: false,
            reason: "delegation_expired",
        }]
    );
}

#[test]
fn static_policy_path_check_respects_allow_and_deny_rules() {
    let layered = LayeredPreferences::default();
    let policy = resolve_agent_policy(
        &layered,
        &CliPolicyOverrides {
            scope: &["crates/**".to_owned()],
            deny_path: &["crates/secret/**".to_owned()],
            ..CliPolicyOverrides::default()
        },
    )
    .unwrap();

    let verdicts = evaluate_static_paths(
        &policy,
        &[
            "crates/app/src/lib.rs".to_owned(),
            "crates/secret/token.txt".to_owned(),
            "docs/guide.md".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(
        verdicts,
        vec![
            PathCheckVerdict {
                path: b"crates/app/src/lib.rs".to_vec(),
                allowed: true,
                reason: "allowed",
            },
            PathCheckVerdict {
                path: b"crates/secret/token.txt".to_vec(),
                allowed: false,
                reason: "out_of_scope",
            },
            PathCheckVerdict {
                path: b"docs/guide.md".to_vec(),
                allowed: false,
                reason: "out_of_scope",
            },
        ]
    );
}

#[test]
fn invalid_check_path_returns_bad_agent_args() {
    let layered = LayeredPreferences::default();
    let policy = resolve_agent_policy(&layered, &CliPolicyOverrides::default()).unwrap();
    let err = evaluate_static_paths(&policy, &["../escape.txt".to_owned()]).unwrap_err();
    assert!(matches!(err, CliError::BadAgentArgs(_)), "{err:?}");
}

#[test]
fn active_run_policy_errors_on_invalid_run_env_or_missing_delegation() {
    let mut f = fixture();
    init(&mut f);

    let missing_run = [0xef; 16];
    let valid_run = [0x42; 16];
    let now = SystemClock.now();
    let agent_key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:live-check".to_vec(),
        agent_run: valid_run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: build_delegation_patterns(
                &["src/**".to_owned()],
                &["src/secret/**".to_owned()],
            )
            .unwrap(),
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(60_000),
    };
    let signed = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
    publish_delegation(&f.repo, &valid_run, &signed, f.device.key().public()).unwrap();

    // Release the fixture's exclusive repo write lock before read-only `agent_policy` runs.
    let root = f.repo.root().to_path_buf();
    let _keep_dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    let invalid_ctx = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_agent_credentials(AgentCredentials::from_str_pair("not-hex", "dummy-key"));
    let err = agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &invalid_ctx,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::AgentEnv(_)), "{err:?}");

    let missing_ctx = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_agent_credentials(AgentCredentials::from_str_pair(
            hex::encode(missing_run),
            "dummy-key",
        ));
    let err = agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &missing_ctx,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::UnknownRun(_)), "{err:?}");

    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let mut presentation = Presentation::plain();
    presentation.json = true;
    let capture = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(presentation)
        .with_output_buffers(stdout.clone(), stderr)
        .with_agent_credentials(AgentCredentials::from_str_pair(
            hex::encode(valid_run),
            "dummy-key",
        ));
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: vec!["src/main.rs".to_owned(), "src/secret/key.txt".to_owned()],
        },
        &capture,
    )
    .unwrap();
    let out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(out.contains("\"active_run\":true"), "{out}");
    assert!(
        out.contains(&format!("\"run_id\":\"{}\"", hex::encode(valid_run))),
        "{out}"
    );
    assert!(out.contains("\"expired\":false"), "{out}");
    assert!(
        out.contains("{\"path\":\"src/main.rs\",\"allowed\":true,\"reason\":\"allowed\"}"),
        "{out}"
    );
    assert!(
        out.contains(
            "{\"path\":\"src/secret/key.txt\",\"allowed\":false,\"reason\":\"out_of_scope\"}"
        ),
        "{out}"
    );
}

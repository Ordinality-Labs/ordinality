//! Unit tests for active-run policy resolution and read-only `--check-path`
//! evaluation in `ord agent policy`.

use std::slice;

use pqvcs_cli_engine::blast_radius::{BlastRadiusHeadroom, BlastRadiusMeasurement};
use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

use crate::commands::agent::scope::build_delegation_patterns;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::keys::{publish_delegation, AgentCredentials};
use crate::ops::test_support::{fixture, init};
use crate::prefs::{BlastRadiusBudget, LayeredPreferences, ScopeViolationAction};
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

    let active = resolve_active_run_policy_from_record(
        &run,
        &record,
        repo_id,
        11_000,
        Some("keep"),
        BlastRadiusBudget {
            max_files: Some(10),
            max_lines: Some(250),
            max_bytes: None,
        },
        BlastRadiusMeasurement {
            files: 2,
            lines: 40,
            bytes: 512,
        },
    );
    assert_eq!(active.max_files, Some(10));
    assert_eq!(active.max_files_source, "active_run");
    assert_eq!(active.max_lines, Some(250));
    assert_eq!(active.max_lines_source, "active_run");
    assert_eq!(active.max_bytes, None);
    assert_eq!(active.max_bytes_source, "default");
    assert_eq!(
        active.usage,
        BlastRadiusMeasurement {
            files: 2,
            lines: 40,
            bytes: 512,
        }
    );
    assert_eq!(
        active.headroom,
        BlastRadiusHeadroom {
            files: Some(8),
            lines: Some(210),
            bytes: None,
        }
    );
    assert!(!active.exceeded);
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

    let active = resolve_active_run_policy_from_record(
        &run,
        &record,
        repo_id,
        9_500,
        None,
        BlastRadiusBudget::default(),
        BlastRadiusMeasurement::default(),
    );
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

#[test]
fn check_args_rejects_zero_blast_radius_limits() {
    use crate::commands::agent::AgentArgs;

    for (max_files, max_lines, max_bytes) in [
        (Some(0), None, None),
        (None, Some(0), None),
        (None, None, Some(0)),
    ] {
        let mut args = AgentArgs::for_command(vec!["true".into()]);
        args.max_files = max_files;
        args.max_lines = max_lines;
        args.max_bytes = max_bytes;
        let err = super::check_args(&args).unwrap_err();
        assert!(matches!(err, CliError::BadAgentArgs(_)), "{err:?}");
    }

    let mut ok_args = AgentArgs::for_command(vec!["true".into()]);
    ok_args.max_files = Some(1);
    ok_args.max_lines = Some(10);
    ok_args.max_bytes = Some(1024);
    super::check_args(&ok_args).unwrap();
}

#[test]
fn blast_radius_budget_precedence_layers_correctly() {
    use crate::prefs::Preferences;

    // 1. Default: all unbounded.
    let empty = LayeredPreferences::default();
    let p_default = resolve_agent_policy(&empty, &CliPolicyOverrides::default()).unwrap();
    assert_eq!(p_default.max_files, None);
    assert_eq!(p_default.max_files_source.label(), "default");
    assert_eq!(p_default.max_lines, None);
    assert_eq!(p_default.max_lines_source.label(), "default");
    assert_eq!(p_default.max_bytes, None);
    assert_eq!(p_default.max_bytes_source.label(), "default");

    // 2. Global < local < global profile < local profile < CLI.
    let global = Preferences::parse(
        b"agent.default_max_files = 50\n\
          agent.default_max_lines = 5000\n\
          agent.default_max_bytes = 500000\n\
          agent.profile.ci.max_files = 20\n\
          agent.profile.ci.max_lines = 2000\n",
    )
    .unwrap();
    let local = Preferences::parse(
        b"agent.default_max_files = 30\n\
          agent.default_max_bytes = 300000\n\
          agent.profile.ci.max_files = 10\n",
    )
    .unwrap();
    let layered = LayeredPreferences::from_layers(global, local);

    // Without profile: local beats global, global beats default.
    let p_no_profile = resolve_agent_policy(&layered, &CliPolicyOverrides::default()).unwrap();
    assert_eq!(p_no_profile.max_files, Some(30));
    assert_eq!(p_no_profile.max_files_source.label(), "local");
    assert_eq!(p_no_profile.max_lines, Some(5000));
    assert_eq!(p_no_profile.max_lines_source.label(), "global");
    assert_eq!(p_no_profile.max_bytes, Some(300_000));
    assert_eq!(p_no_profile.max_bytes_source.label(), "local");

    // With profile "ci": local profile > global profile > local > global.
    let p_profile = resolve_agent_policy(
        &layered,
        &CliPolicyOverrides {
            profile: Some("ci"),
            ..CliPolicyOverrides::default()
        },
    )
    .unwrap();
    assert_eq!(p_profile.max_files, Some(10));
    assert_eq!(p_profile.max_files_source.label(), "profile:ci (local)");
    assert_eq!(p_profile.max_lines, Some(2000));
    assert_eq!(p_profile.max_lines_source.label(), "profile:ci (global)");
    assert_eq!(p_profile.max_bytes, Some(300_000));
    assert_eq!(p_profile.max_bytes_source.label(), "local");

    // Partial CLI override: overrides only max_lines while keeping profile/local values for others.
    let p_cli = resolve_agent_policy(
        &layered,
        &CliPolicyOverrides {
            profile: Some("ci"),
            max_lines: Some(42),
            ..CliPolicyOverrides::default()
        },
    )
    .unwrap();
    assert_eq!(p_cli.max_files, Some(10));
    assert_eq!(p_cli.max_files_source.label(), "profile:ci (local)");
    assert_eq!(p_cli.max_lines, Some(42));
    assert_eq!(p_cli.max_lines_source.label(), "cli");
    assert_eq!(p_cli.max_bytes, Some(300_000));
    assert_eq!(p_cli.max_bytes_source.label(), "local");
}

#[test]
fn static_and_active_agent_policy_render_blast_radius_text_and_json() {
    use crate::commands::agent::metadata::{write_run_metadata, RunMetadata};

    let mut f = fixture();
    init(&mut f);
    let valid_run = [0x77; 16];
    let now = SystemClock.now();
    let agent_key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:budget-bot".to_vec(),
        agent_run: valid_run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: build_delegation_patterns(&["**".to_owned()], &[]).unwrap(),
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(60_000),
    };
    let signed = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
    publish_delegation(&f.repo, &valid_run, &signed, f.device.key().public()).unwrap();
    write_run_metadata(
        &f.repo,
        &valid_run,
        &RunMetadata {
            max_files: Some(4),
            max_lines: Some(150),
            max_bytes: Some(8_192),
            ..RunMetadata::default()
        },
    )
    .unwrap();

    // Write local prefs for static policy output check.
    std::fs::write(
        f.repo.dir().join("preferences"),
        "agent.default_max_files = 7\nagent.default_max_bytes = 2048\n",
    )
    .unwrap();

    let root = f.repo.root().to_path_buf();
    let _keep_dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    // Static text output.
    let stdout = OutputBuffer::new();
    let ctx_text = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), OutputBuffer::new());
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx_text,
    )
    .unwrap();
    let text = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(text.contains("max_files:  7  (local)"), "{text}");
    assert!(
        text.contains("max_lines:  (unbounded)  (default)"),
        "{text}"
    );
    assert!(text.contains("max_bytes:  2048  (local)"), "{text}");

    // Static JSON output.
    let mut json_pres = Presentation::plain();
    json_pres.json = true;
    let stdout = OutputBuffer::new();
    let ctx_json = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(json_pres)
        .with_output_buffers(stdout.clone(), OutputBuffer::new());
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx_json,
    )
    .unwrap();
    let json_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(json_out.contains("\"max_files\":7"), "{json_out}");
    assert!(
        json_out.contains("\"max_files_source\":\"local\""),
        "{json_out}"
    );
    assert!(json_out.contains("\"max_lines\":null"), "{json_out}");
    assert!(
        json_out.contains("\"max_lines_source\":\"default\""),
        "{json_out}"
    );
    assert!(json_out.contains("\"max_bytes\":2048"), "{json_out}");
    assert!(
        json_out.contains("\"max_bytes_source\":\"local\""),
        "{json_out}"
    );

    // Active-run JSON output (falls back to run metadata when env vars unset).
    let mut active_json_pres = Presentation::plain();
    active_json_pres.json = true;
    let stdout = OutputBuffer::new();
    let ctx_active = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(active_json_pres)
        .with_output_buffers(stdout.clone(), OutputBuffer::new())
        .with_agent_credentials(AgentCredentials::from_str_pair(
            hex::encode(valid_run),
            "dummy-key",
        ));
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx_active,
    )
    .unwrap();
    let active_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(active_out.contains("\"active_run\":true"), "{active_out}");
    assert!(active_out.contains("\"max_files\":4"), "{active_out}");
    assert!(
        active_out.contains("\"max_files_source\":\"active_run\""),
        "{active_out}"
    );
    assert!(active_out.contains("\"max_lines\":150"), "{active_out}");
    assert!(
        active_out.contains("\"max_lines_source\":\"active_run\""),
        "{active_out}"
    );
    assert!(active_out.contains("\"max_bytes\":8192"), "{active_out}");
    assert!(
        active_out.contains("\"max_bytes_source\":\"active_run\""),
        "{active_out}"
    );
    assert!(
        active_out.contains("\"usage\":{\"files\":0,\"lines\":0,\"bytes\":0}"),
        "{active_out}"
    );
    assert!(
        active_out.contains("\"headroom\":{\"files\":4,\"lines\":150,\"bytes\":8192}"),
        "{active_out}"
    );
    assert!(active_out.contains("\"exceeded\":false"), "{active_out}");

    // Modify working-copy files to exceed max_files=4 and verify live usage,
    // zero saturating headroom, and exceeded=true in both JSON and text output.
    for idx in 1..=5 {
        std::fs::write(root.join(format!("mod_{idx}.txt")), "line1\nline2\n").unwrap();
    }

    let stdout = OutputBuffer::new();
    let ctx_active_dirty_json = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(active_json_pres)
        .with_output_buffers(stdout.clone(), OutputBuffer::new())
        .with_agent_credentials(AgentCredentials::from_str_pair(
            hex::encode(valid_run),
            "dummy-key",
        ));
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx_active_dirty_json,
    )
    .unwrap();
    let dirty_json = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        dirty_json.contains("\"usage\":{\"files\":5,\"lines\":10,\"bytes\":"),
        "{dirty_json}"
    );
    assert!(
        dirty_json.contains("\"headroom\":{\"files\":0,\"lines\":140,\"bytes\":"),
        "{dirty_json}"
    );
    assert!(dirty_json.contains("\"exceeded\":true"), "{dirty_json}");

    let stdout = OutputBuffer::new();
    let ctx_active_dirty_text = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), OutputBuffer::new())
        .with_agent_credentials(AgentCredentials::from_str_pair(
            hex::encode(valid_run),
            "dummy-key",
        ));
    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx_active_dirty_text,
    )
    .unwrap();
    let dirty_text = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        dirty_text.contains("usage:      5 files, 10 lines, ") && dirty_text.contains("(EXCEEDED)"),
        "{dirty_text}"
    );
    assert!(
        dirty_text.contains("headroom:   files=0, lines=140, bytes="),
        "{dirty_text}"
    );
    assert!(dirty_text.contains("exceeded:   true"), "{dirty_text}");
}

#[test]
fn agent_policy_reuses_cached_layered_preferences_from_run_context() {
    let f = fixture();
    let repo_dir = f.repo.dir().to_path_buf();
    let root = f.repo.root().to_path_buf();
    let _keep_dir = f._dir;
    drop(f.idx);
    drop(f.repo);

    let local_prefs_path = crate::prefs::local_preferences_path(&repo_dir);
    std::fs::write(&local_prefs_path, "agent.default_max_files = 7\n").unwrap();

    let stdout = OutputBuffer::new();
    let ctx = RunContext::resolve(slice::from_ref(&root), None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), OutputBuffer::new());

    // Populate RunContext caches just like CLI startup does.
    let discovered = ctx.discover_repo_dir().unwrap();
    assert_eq!(discovered.as_deref(), Some(repo_dir.as_path()));
    let _ = ctx.layered_preferences(discovered.as_deref()).unwrap();

    // Mutate disk preferences after caching; agent_policy must reuse the
    // cached LayeredPreferences without re-reading disk.
    std::fs::write(&local_prefs_path, "agent.default_max_files = 99\n").unwrap();

    agent_policy(
        &AgentPolicyArgs {
            profile: None,
            check_path: Vec::new(),
        },
        &ctx,
    )
    .unwrap();
    let output = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(
        output.contains("max_files:  7  (local)"),
        "expected cached max_files = 7, got:\n{output}"
    );
    assert!(
        !output.contains("max_files:  99"),
        "agent_policy should not reload disk preferences when RunContext has them cached:\n{output}"
    );
}

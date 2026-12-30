use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const SUBPROCESS_PATTERNS: &[&str] = &["ord_command(", ".command(", ".command_in(", ".run("];
const ORD_HARNESS_NEW_PATTERNS: &[&str] = &["OrdHarness::new("];
const PYTHON3_PATTERNS: &[&str] = &["Command::new(\"python3\")"];

/// Explicit allowlist of `cli_core_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
const CORE_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_auto_pack_counter.rs",
        "`ord agent -- ...` child run for bulk save `preserve_loose` warrant verification",
    ),
    (
        "cli_daily_vcs.rs",
        "`ord agent -- ...` child runs (calls process::exit / inherits child stdio)",
    ),
    (
        "cli_doctor_lock.rs",
        "cross-process OS flock contention test (`doctor --fix` against held lock)",
    ),
    (
        "cli_ergonomics.rs",
        "single end-to-end binary smoke test (`ord completions bash`)",
    ),
    (
        "cli_hooks.rs",
        "inherited hook stdout/stderr capture and `ord agent -- ...` child runs",
    ),
    (
        "cli_hosted.rs",
        "piped child process with kill timeout for FIFO/symlink non-hanging check",
    ),
    (
        "cli_json_early_errors.rs",
        "binary vs in-process parity checks for early `--json` error envelopes",
    ),
    (
        "cli_lock_timeout.rs",
        "cross-process OS flock contention test (`--lock-timeout`)",
    ),
    (
        "cli_preferences.rs",
        "`ord agent -- ...` child runs for policy, scope, and deny-path enforcement",
    ),
    (
        "cli_presentation.rs",
        "OS BrokenPipe (SIGPIPE) and pager subprocess handling",
    ),
    (
        "cli_workspace.rs",
        "concurrent `ord agent -- ...` child processes across separate workspaces",
    ),
];

/// Explicit allowlist of `cli_workflow_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
const WORKFLOW_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_agent_inspect.rs",
        "`ord agent -- ...` child runs for run inspection and metadata",
    ),
    (
        "cli_apply.rs",
        "`ord agent -- ...` delegation scope and `--no-verify` refusal checks",
    ),
    (
        "cli_fix.rs",
        "`ord fix` formatter workflow suite (pending dedicated in-process migration)",
    ),
    (
        "cli_interactive_workflows.rs",
        "`ord rebase -i` `$EDITOR` child invocations and dynamic completion binary checks",
    ),
    (
        "cli_pr.rs",
        "PR suite subprocess checks (pending dedicated PR-suite migration)",
    ),
    (
        "cli_pr_threads_and_checks.rs",
        "PR thread actions and CI checks subprocess suite (pending dedicated PR-suite migration)",
    ),
    (
        "cli_rebase_resume_and_guards.rs",
        "`ord rebase -i` `$EDITOR` child invocations and active-rebase guard tests",
    ),
    (
        "cli_rehearse.rs",
        "single binary `--help` smoke check (`ord rehearse --help`)",
    ),
    (
        "cli_reshape.rs",
        "`ord agent -- ...` delegation scope enforcement checks",
    ),
    (
        "cli_resolve.rs",
        "external merge `--tool` subprocess invocation checks",
    ),
];

/// Explicit allowlist of `cli_core_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
const CORE_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_bundle.rs",
        "tests cross-device bundle trust/untrusted verification with independent device keystores",
    ),
    (
        "cli_bundle_v2.rs",
        "tests cross-device bundle v2 trust, tag signer revocation, and multi-ref import with independent device keystores",
    ),
    (
        "cli_doctor_keystore.rs",
        "mutates/corrupts device keystore directory to verify `doctor` checks",
    ),
    (
        "cli_doctor_lock.rs",
        "linked-worktree git lock test requiring isolated harness directory",
    ),
    (
        "cli_init.rs",
        "verifies `ord init` device key creation and keystore-inside-wc guardrails",
    ),
    (
        "cli_key.rs",
        "mutates device/trust keystores during key export, trust, rotate, and revoke tests",
    ),
    (
        "cli_key_prefix.rs",
        "mutates device/trust keystores during key prefix label, trust, untrust, and revoke tests",
    ),
    (
        "cli_recovery_bugreport.rs",
        "verifies `ORD_KEY_DIR` redaction in bugreport output",
    ),
    (
        "cli_save_amend_replay.rs",
        "mid-stack `ord save --amend` replay tests with isolated harness directory",
    ),
    (
        "cli_status.rs",
        "crash-recovery test with isolated repository and key directory",
    ),
    (
        "cli_usage.rs",
        "no-repo usage test with fresh isolated harness directory",
    ),
];

/// Explicit allowlist of `cli_workflow_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
const WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_evolog_op.rs",
        "evolog/op history tests with isolated harness directory",
    ),
    (
        "cli_integrate.rs",
        "interactive merge TTY abort test with isolated harness directory",
    ),
    (
        "cli_pr_trust.rs",
        "tests `ord pr check` signer trust-gating with an isolated device keystore",
    ),
    (
        "cli_rebase_resume_and_guards.rs",
        "interactive rebase resume/guard tests with isolated harness directory",
    ),
    (
        "cli_rebase_splice_interactive.rs",
        "interactive rebase tests with isolated harness directory",
    ),
    (
        "cli_rehearse.rs",
        "shallow rehearsal inventory test with isolated harness directory",
    ),
];

/// Explicit allowlist of module files permitted to spawn `python3` directly
/// (empty: PTY tests must use `unix_pty::run_ord_in_pty*`).
const PYTHON3_ALLOWLIST: &[(&str, &str)] = &[];

fn find_pattern_hits(source: &str, patterns: &[&'static str]) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or(line);
        for &pattern in patterns {
            if code.contains(pattern) {
                hits.push((idx + 1, pattern));
            }
        }
    }
    hits
}

fn check_sources_for_patterns(
    suite_name: &str,
    rule_name: &str,
    allowlist_name: &str,
    guidance: &str,
    sources: &BTreeMap<String, String>,
    patterns: &[&'static str],
    allowlist: &[(&str, &str)],
) -> Result<(), String> {
    let allowed: BTreeSet<&str> = allowlist.iter().map(|(file, _)| *file).collect();
    let mut violations = Vec::new();
    let mut files_with_hits = BTreeSet::new();

    for (rel_path, content) in sources {
        let hits = find_pattern_hits(content, patterns);
        if hits.is_empty() {
            continue;
        }
        files_with_hits.insert(rel_path.as_str());
        if !allowed.contains(rel_path.as_str()) {
            for (line, pattern) in hits {
                violations.push(format!("{rel_path}:{line}: forbidden `{pattern}`"));
            }
        }
    }

    let mut stale = Vec::new();
    for &(file, _) in allowlist {
        if !files_with_hits.contains(file) {
            stale.push(file.to_owned());
        }
    }

    if violations.is_empty() && stale.is_empty() {
        return Ok(());
    }

    let mut msg = String::new();
    if !violations.is_empty() {
        msg.push_str(&format!(
            "Unallowlisted {rule_name} calls in {suite_name}:\n"
        ));
        for v in &violations {
            msg.push_str("  - ");
            msg.push_str(v);
            msg.push('\n');
        }
        msg.push_str(guidance);
        msg.push('\n');
    }
    if !stale.is_empty() {
        msg.push_str(&format!(
            "Stale {allowlist_name} entries with no remaining {rule_name} calls:\n"
        ));
        for s in &stale {
            msg.push_str("  - ");
            msg.push_str(s);
            msg.push('\n');
        }
    }
    Err(msg)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn discover_suite_sources(integration_dir: &Path, entry_file: &str) -> BTreeMap<String, String> {
    let entry = fs::read_to_string(integration_dir.join(entry_file))
        .unwrap_or_else(|e| panic!("read {entry_file}: {e}"));
    let mut files = Vec::new();
    for line in entry.lines() {
        let trimmed = line.split("//").next().unwrap_or(line).trim();
        if let Some(rest) = trimmed.strip_prefix("mod ")
            && let Some(mod_name) = rest.strip_suffix(';')
        {
            let mod_name = mod_name.trim();
            if mod_name == "common_tests" {
                continue;
            }
            let rs_file = integration_dir.join(format!("{mod_name}.rs"));
            if rs_file.is_file() {
                files.push(rs_file);
            }
            let mod_dir = integration_dir.join(mod_name);
            if mod_dir.is_dir() {
                collect_rs_files(&mod_dir, &mut files);
            }
        }
    }
    let mut sources = BTreeMap::new();
    for file in files {
        let rel = file
            .strip_prefix(integration_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content =
            fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        sources.insert(rel, content);
    }
    sources
}

#[test]
fn cli_core_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "cli_core_integration.rs");
    assert!(
        sources.len() >= 30,
        "expected at least 30 cli_core_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "cli_core_integration",
        "subprocess helper",
        "CORE_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process` / `run_in_process_in` / `run_in_process_with_stdin`, or add a justified entry to CORE_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        CORE_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn cli_workflow_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "cli_workflow_integration.rs");
    assert!(
        sources.len() >= 30,
        "expected at least 30 cli_workflow_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "cli_workflow_integration",
        "subprocess helper",
        "WORKFLOW_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process` / `run_in_process_in` / `run_in_process_with_stdin`, or add a justified entry to WORKFLOW_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        WORKFLOW_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn ord_harness_new_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let core_sources = discover_suite_sources(&integration_dir, "cli_core_integration.rs");
    if let Err(err) = check_sources_for_patterns(
        "cli_core_integration",
        "OrdHarness::new",
        "CORE_ORD_HARNESS_NEW_ALLOWLIST",
        "Use `OrdHarness::shared`, or add a justified entry to CORE_ORD_HARNESS_NEW_ALLOWLIST.",
        &core_sources,
        ORD_HARNESS_NEW_PATTERNS,
        CORE_ORD_HARNESS_NEW_ALLOWLIST,
    ) {
        panic!("{err}");
    }

    let workflow_sources = discover_suite_sources(&integration_dir, "cli_workflow_integration.rs");
    if let Err(err) = check_sources_for_patterns(
        "cli_workflow_integration",
        "OrdHarness::new",
        "WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST",
        "Use `OrdHarness::shared`, or add a justified entry to WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST.",
        &workflow_sources,
        ORD_HARNESS_NEW_PATTERNS,
        WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn python3_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    for (suite_name, entry_file) in [
        ("cli_core_integration", "cli_core_integration.rs"),
        ("cli_workflow_integration", "cli_workflow_integration.rs"),
    ] {
        let sources = discover_suite_sources(&integration_dir, entry_file);
        if let Err(err) = check_sources_for_patterns(
            suite_name,
            "python3 subprocess",
            "PYTHON3_ALLOWLIST",
            "Use native `unix_pty::run_ord_in_pty` / `unix_pty::run_ord_in_pty_with_env` instead of spawning `python3`.",
            &sources,
            PYTHON3_PATTERNS,
            PYTHON3_ALLOWLIST,
        ) {
            panic!("{err}");
        }
    }
}

#[test]
fn guardrail_rejects_unallowlisted_subprocess_calls() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "cli_clean.rs".to_owned(),
        "// ord.run([\"status\"])\nlet out = ord.run_in_process([\"status\"]);\n".to_owned(),
    );
    sources.insert(
        "cli_bad_run.rs".to_owned(),
        "let out = ord.run([\"status\"]);\n".to_owned(),
    );
    sources.insert(
        "cli_bad_cmd.rs".to_owned(),
        "let mut cmd = ord_command(&ord, &[\"status\"]);\n".to_owned(),
    );
    sources.insert(
        "cli_allowed.rs".to_owned(),
        "let mut cmd = ord.command_in(dir, [\"status\"]);\n".to_owned(),
    );

    let err = check_sources_for_patterns(
        "cli_core_integration",
        "subprocess helper",
        "CORE_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process`.",
        &sources,
        SUBPROCESS_PATTERNS,
        &[("cli_allowed.rs", "justified process test")],
    )
    .expect_err("expected unallowlisted subprocess calls to fail guardrail");
    assert!(err.contains("cli_bad_run.rs:1: forbidden `.run(`"), "{err}");
    assert!(
        err.contains("cli_bad_cmd.rs:1: forbidden `ord_command(`"),
        "{err}"
    );
    assert!(!err.contains("cli_clean.rs"), "{err}");
    assert!(!err.contains("cli_allowed.rs"), "{err}");
}

#[test]
fn guardrail_rejects_unallowlisted_ord_harness_new_python3_and_stale_entries() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "cli_ok.rs".to_owned(),
        "let ord = OrdHarness::shared(\"ok\");\n".to_owned(),
    );
    sources.insert(
        "cli_bad_new.rs".to_owned(),
        "let ord = OrdHarness::new(\"bad\");\n".to_owned(),
    );
    sources.insert(
        "cli_bad_py.rs".to_owned(),
        "let mut cmd = Command::new(\"python3\");\n".to_owned(),
    );

    let new_err = check_sources_for_patterns(
        "cli_workflow_integration",
        "OrdHarness::new",
        "WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST",
        "Use `OrdHarness::shared`.",
        &sources,
        ORD_HARNESS_NEW_PATTERNS,
        &[("cli_stale.rs", "migrated away")],
    )
    .expect_err("expected OrdHarness::new and stale entry to fail");
    assert!(
        new_err.contains("cli_bad_new.rs:1: forbidden `OrdHarness::new(`"),
        "{new_err}"
    );
    assert!(new_err.contains("OrdHarness::shared"), "{new_err}");
    assert!(new_err.contains("cli_stale.rs"), "{new_err}");

    let py_err = check_sources_for_patterns(
        "cli_core_integration",
        "python3 subprocess",
        "PYTHON3_ALLOWLIST",
        "Use `unix_pty`.",
        &sources,
        PYTHON3_PATTERNS,
        &[],
    )
    .expect_err("expected Command::new(\"python3\") to fail");
    assert!(
        py_err.contains("cli_bad_py.rs:1: forbidden `Command::new(\"python3\")`"),
        "{py_err}"
    );
    assert!(py_err.contains("unix_pty"), "{py_err}");
}

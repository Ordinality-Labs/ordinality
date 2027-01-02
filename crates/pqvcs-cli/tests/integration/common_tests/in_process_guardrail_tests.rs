use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const SUBPROCESS_PATTERNS: &[&str] = &[
    "ord_command(",
    "ord_ok(",
    ".command(",
    ".command_in(",
    ".run(",
];
const ORD_HARNESS_NEW_PATTERNS: &[&str] = &["OrdHarness::new("];
const PROCESS_LOCAL_REPO_TEMPLATE_PATTERNS: &[&str] =
    &["RepoTemplate::new(", "RepoTemplate::sharing_keys("];
const PYTHON3_PATTERNS: &[&str] = &["Command::new(\"python3\")"];

mod allowlists;

use allowlists::{
    BACKEND_ORD_HARNESS_NEW_ALLOWLIST, BACKEND_REPO_TEMPLATE_ALLOWLIST,
    BACKEND_SUBPROCESS_ALLOWLIST, CORE_ORD_HARNESS_NEW_ALLOWLIST, CORE_REPO_TEMPLATE_ALLOWLIST,
    CORE_SUBPROCESS_ALLOWLIST, FAULT_SUBPROCESS_ALLOWLIST, GIT_ORD_HARNESS_NEW_ALLOWLIST,
    GIT_REPO_TEMPLATE_ALLOWLIST, GIT_SUBPROCESS_ALLOWLIST, PYTHON3_ALLOWLIST,
    VERIFY_PROP_ORD_HARNESS_NEW_ALLOWLIST, VERIFY_PROP_REPO_TEMPLATE_ALLOWLIST,
    VERIFY_PROP_SUBPROCESS_ALLOWLIST, WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST,
    WORKFLOW_REPO_TEMPLATE_ALLOWLIST, WORKFLOW_SUBPROCESS_ALLOWLIST,
};

fn trailing_identifier(text: &str) -> &str {
    let trimmed = text.trim_end();
    let start = trimmed
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    &trimmed[start..]
}

fn is_ord_receiver(ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let lower = ident.to_ascii_lowercase();
    lower.contains("ord") || lower.contains("harness")
}

fn has_ord_run_call(lines: &[&str], idx: usize) -> bool {
    let code = lines[idx].split("//").next().unwrap_or(lines[idx]);
    for (pos, _) in code.match_indices(".run(") {
        let prefix = code[..pos].trim_end();
        let ident = if prefix.is_empty() {
            lines[..idx]
                .iter()
                .rev()
                .map(|line| line.split("//").next().unwrap_or(line).trim_end())
                .find(|line| !line.is_empty())
                .map(trailing_identifier)
                .unwrap_or("")
        } else {
            trailing_identifier(prefix)
        };
        if is_ord_receiver(ident) {
            return true;
        }
    }
    false
}

fn find_pattern_hits(source: &str, patterns: &[&'static str]) -> Vec<(usize, &'static str)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut hits = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or(line);
        for &pattern in patterns {
            if pattern == ".run(" {
                if has_ord_run_call(&lines, idx) {
                    hits.push((idx + 1, pattern));
                }
            } else if code.contains(pattern) {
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

const CORE_ENTRY_FILES: &[&str] = &["cli_core_integration.rs", "cli_core_ops_integration.rs"];
const WORKFLOW_ENTRY_FILES: &[&str] = &[
    "cli_workflow_integration.rs",
    "cli_workflow_ops_integration.rs",
];
const SHARED_HELPER_MODS: &[&str] = &["in_process_runner", "m9_schema", "unix_pty"];

fn discover_suites_sources(
    integration_dir: &Path,
    entry_files: &[&str],
) -> BTreeMap<String, String> {
    let mut seen_mods = BTreeSet::new();
    let mut sources = BTreeMap::new();
    for &entry_file in entry_files {
        let entry = fs::read_to_string(integration_dir.join(entry_file))
            .unwrap_or_else(|e| panic!("read {entry_file}: {e}"));
        for line in entry.lines() {
            let trimmed = line.split("//").next().unwrap_or(line).trim();
            if let Some(rest) = trimmed.strip_prefix("mod ")
                && let Some(mod_name) = rest.strip_suffix(';')
            {
                let mod_name = mod_name.trim();
                if mod_name == "common_tests" || SHARED_HELPER_MODS.contains(&mod_name) {
                    continue;
                }
                assert!(
                    seen_mods.insert(mod_name.to_owned()),
                    "duplicate test module `{mod_name}` declared across {entry_files:?}"
                );
            }
        }
        sources.extend(discover_suite_sources(integration_dir, entry_file));
    }
    sources
}

#[test]
fn cli_core_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suites_sources(&integration_dir, CORE_ENTRY_FILES);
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
    let sources = discover_suites_sources(&integration_dir, WORKFLOW_ENTRY_FILES);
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
fn cli_verify_prop_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "cli_verify_prop_integration.rs");
    assert!(
        sources.len() >= 25,
        "expected at least 25 cli_verify_prop_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "cli_verify_prop_integration",
        "subprocess helper",
        "VERIFY_PROP_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process` / `run_in_process_in` / `run_ord_in_process`, or add a justified entry to VERIFY_PROP_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        VERIFY_PROP_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn cli_git_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "cli_git_integration.rs");
    assert!(
        sources.len() >= 30,
        "expected at least 30 cli_git_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "cli_git_integration",
        "subprocess helper",
        "GIT_SUBPROCESS_ALLOWLIST",
        "Use `run_ord_in_process` / `ok_ord_in_process` / `GitProbe::ok_in_process`, or add a justified entry to GIT_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        GIT_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn backend_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "backend_integration.rs");
    assert!(
        sources.len() >= 10,
        "expected at least 10 backend_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "backend_integration",
        "subprocess helper",
        "BACKEND_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process` / `run_in_process_in` / `run_in_process_with_env`, or add a justified entry to BACKEND_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        BACKEND_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn fault_integration_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let sources = discover_suite_sources(&integration_dir, "fault_integration.rs");
    assert!(
        sources.len() >= 3,
        "expected at least 3 fault_integration module files, found {}",
        sources.len()
    );
    if let Err(err) = check_sources_for_patterns(
        "fault_integration",
        "subprocess helper",
        "FAULT_SUBPROCESS_ALLOWLIST",
        "Use `run_in_process` / `run_ord_in_process`, or add a justified entry to FAULT_SUBPROCESS_ALLOWLIST.",
        &sources,
        SUBPROCESS_PATTERNS,
        FAULT_SUBPROCESS_ALLOWLIST,
    ) {
        panic!("{err}");
    }
}

#[test]
fn ord_harness_new_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    for (suite_name, entry_files, allowlist_name, allowlist) in [
        (
            "cli_core_integration",
            CORE_ENTRY_FILES,
            "CORE_ORD_HARNESS_NEW_ALLOWLIST",
            CORE_ORD_HARNESS_NEW_ALLOWLIST,
        ),
        (
            "cli_workflow_integration",
            WORKFLOW_ENTRY_FILES,
            "WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST",
            WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST,
        ),
        (
            "cli_git_integration",
            &["cli_git_integration.rs"][..],
            "GIT_ORD_HARNESS_NEW_ALLOWLIST",
            GIT_ORD_HARNESS_NEW_ALLOWLIST,
        ),
        (
            "cli_verify_prop_integration",
            &["cli_verify_prop_integration.rs"][..],
            "VERIFY_PROP_ORD_HARNESS_NEW_ALLOWLIST",
            VERIFY_PROP_ORD_HARNESS_NEW_ALLOWLIST,
        ),
        (
            "backend_integration",
            &["backend_integration.rs"][..],
            "BACKEND_ORD_HARNESS_NEW_ALLOWLIST",
            BACKEND_ORD_HARNESS_NEW_ALLOWLIST,
        ),
    ] {
        let sources = discover_suites_sources(&integration_dir, entry_files);
        let guidance =
            format!("Use `OrdHarness::shared`, or add a justified entry to {allowlist_name}.");
        if let Err(err) = check_sources_for_patterns(
            suite_name,
            "OrdHarness::new",
            allowlist_name,
            &guidance,
            &sources,
            ORD_HARNESS_NEW_PATTERNS,
            allowlist,
        ) {
            panic!("{err}");
        }
    }
}

#[test]
fn process_local_repo_template_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    for (suite_name, entry_files, allowlist_name, allowlist) in [
        (
            "cli_core_integration",
            CORE_ENTRY_FILES,
            "CORE_REPO_TEMPLATE_ALLOWLIST",
            CORE_REPO_TEMPLATE_ALLOWLIST,
        ),
        (
            "cli_workflow_integration",
            WORKFLOW_ENTRY_FILES,
            "WORKFLOW_REPO_TEMPLATE_ALLOWLIST",
            WORKFLOW_REPO_TEMPLATE_ALLOWLIST,
        ),
        (
            "cli_git_integration",
            &["cli_git_integration.rs"][..],
            "GIT_REPO_TEMPLATE_ALLOWLIST",
            GIT_REPO_TEMPLATE_ALLOWLIST,
        ),
        (
            "cli_verify_prop_integration",
            &["cli_verify_prop_integration.rs"][..],
            "VERIFY_PROP_REPO_TEMPLATE_ALLOWLIST",
            VERIFY_PROP_REPO_TEMPLATE_ALLOWLIST,
        ),
        (
            "backend_integration",
            &["backend_integration.rs"][..],
            "BACKEND_REPO_TEMPLATE_ALLOWLIST",
            BACKEND_REPO_TEMPLATE_ALLOWLIST,
        ),
    ] {
        let sources = discover_suites_sources(&integration_dir, entry_files);
        let guidance = format!(
            "Use `RepoTemplate::cached` / `RepoTemplate::cached_with_metadata` / `colocated_with_save_repo`, or add a justified entry to {allowlist_name}."
        );
        if let Err(err) = check_sources_for_patterns(
            suite_name,
            "process-local RepoTemplate",
            allowlist_name,
            &guidance,
            &sources,
            PROCESS_LOCAL_REPO_TEMPLATE_PATTERNS,
            allowlist,
        ) {
            panic!("{err}");
        }
    }
}

#[test]
fn python3_subprocess_calls_are_explicitly_allowlisted() {
    let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    for (suite_name, entry_file) in [
        ("cli_core_integration", "cli_core_integration.rs"),
        ("cli_core_ops_integration", "cli_core_ops_integration.rs"),
        ("cli_workflow_integration", "cli_workflow_integration.rs"),
        (
            "cli_workflow_ops_integration",
            "cli_workflow_ops_integration.rs",
        ),
        (
            "cli_verify_prop_integration",
            "cli_verify_prop_integration.rs",
        ),
        ("cli_git_integration", "cli_git_integration.rs"),
        ("backend_integration", "backend_integration.rs"),
        ("fault_integration", "fault_integration.rs"),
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

#[test]
fn guardrail_rejects_unallowlisted_process_local_repo_templates_and_stale_entries() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "cli_cached.rs".to_owned(),
        "let tpl = RepoTemplate::cached(\"ok-key\", |_| {});\n".to_owned(),
    );
    sources.insert(
        "cli_bad_new.rs".to_owned(),
        "let tpl = RepoTemplate::new(\"bad\", |_| {});\n".to_owned(),
    );
    sources.insert(
        "cli_bad_shared.rs".to_owned(),
        "let tpl = RepoTemplate::sharing_keys(\"bad\", shared_keys(), |_| {});\n".to_owned(),
    );

    let err = check_sources_for_patterns(
        "cli_git_integration",
        "process-local RepoTemplate",
        "GIT_REPO_TEMPLATE_ALLOWLIST",
        "Use `RepoTemplate::cached` or `colocated_with_save_repo`.",
        &sources,
        PROCESS_LOCAL_REPO_TEMPLATE_PATTERNS,
        &[("cli_stale.rs", "migrated to cached")],
    )
    .expect_err("expected process-local RepoTemplate calls and stale entry to fail");
    assert!(
        err.contains("cli_bad_new.rs:1: forbidden `RepoTemplate::new(`"),
        "{err}"
    );
    assert!(
        err.contains("cli_bad_shared.rs:1: forbidden `RepoTemplate::sharing_keys(`"),
        "{err}"
    );
    assert!(err.contains("RepoTemplate::cached"), "{err}");
    assert!(err.contains("colocated_with_save_repo"), "{err}");
    assert!(err.contains("cli_stale.rs"), "{err}");
    assert!(!err.contains("cli_cached.rs"), "{err}");
}

#[test]
fn guardrail_rejects_ord_ok_and_ignores_non_ord_run_calls() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "prop_clean.rs".to_owned(),
        "runner\n    .run(&case_input(), |case| Ok(()));\nlet out = git.run(&[], b\"\");\nlet r = command.run(&ord);\n".to_owned(),
    );
    sources.insert(
        "cli_bad_ord_ok.rs".to_owned(),
        "ord_ok(&ord, &[\"verify\"]);\n".to_owned(),
    );
    sources.insert(
        "cli_bad_multiline_ord_run.rs".to_owned(),
        "ord\n    .run([\"status\"]);\n".to_owned(),
    );

    let err = check_sources_for_patterns(
        "cli_git_integration",
        "subprocess helper",
        "GIT_SUBPROCESS_ALLOWLIST",
        "Use `run_ord_in_process`.",
        &sources,
        SUBPROCESS_PATTERNS,
        &[],
    )
    .expect_err("expected ord_ok and multiline ord.run to fail guardrail");
    assert!(
        err.contains("cli_bad_ord_ok.rs:1: forbidden `ord_ok(`"),
        "{err}"
    );
    assert!(
        err.contains("cli_bad_multiline_ord_run.rs:2: forbidden `.run(`"),
        "{err}"
    );
    assert!(!err.contains("prop_clean.rs"), "{err}");
}

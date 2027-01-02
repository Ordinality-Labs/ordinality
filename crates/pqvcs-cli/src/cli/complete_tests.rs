use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::path::Path;

use clap::Command as ClapCommand;
use clap_complete::engine::{complete as engine_complete, ArgValueCompleter, CompletionCandidate};
use clap_complete::env::{Bash, EnvCompleter, Fish, Powershell, Zsh};
use pqvcs_cli_test_support::lib_fixture::EnvGuard;
use pqvcs_cli_test_support::TestDir as TempDir;

use super::build_cli_command;
use super::complete::{
    build_completion_command, build_shallow_completion_command, classify_completion_scope,
    complete_branches_in_dir, complete_config_keys, complete_revisions_in_dir,
    complete_runs_in_dir, complete_tags_in_dir, complete_templates_in_dir,
    complete_workspaces_in_dir, CompletionScope, REVSET_FUNCTION_COMPLETIONS,
};
use super::dispatch::{HelpLevel, NestedChild, StageOneMatch, TopCommand};
use crate::run_in_process;

fn assert_has_completer(cmd: &ClapCommand, path: &[&str], arg_id: &str) {
    let mut current = cmd;
    for &segment in path {
        current = current
            .find_subcommand(segment)
            .unwrap_or_else(|| panic!("subcommand `{segment}` missing in {path:?}"));
    }
    let arg = current
        .get_arguments()
        .find(|a| a.get_id() == arg_id)
        .unwrap_or_else(|| panic!("arg `{arg_id}` missing in {path:?}"));
    assert!(
        arg.get::<ArgValueCompleter>().is_some(),
        "expected ArgValueCompleter on {path:?} arg `{arg_id}`"
    );
}

fn cand_values(cands: &[CompletionCandidate]) -> Vec<String> {
    cands
        .iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect()
}

fn run_ok(dir: &Path, args: &[&str]) -> String {
    let out = run_in_process(dir, args);
    assert_eq!(
        out.exit_code,
        0,
        "ord {args:?} failed (exit {}):\nstdout: {}\nstderr: {}",
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn build_cli_command_attaches_all_required_completers() {
    let cmd = build_cli_command();
    assert_has_completer(&cmd, &["switch"], "target");
    assert_has_completer(&cmd, &["switch"], "revision");
    assert_has_completer(&cmd, &["branch", "delete"], "name");
    assert_has_completer(&cmd, &["branch", "set"], "name");
    assert_has_completer(&cmd, &["branch", "set"], "revision");
    assert_has_completer(&cmd, &["branch", "create"], "revision");
    assert_has_completer(&cmd, &["tag", "delete"], "name");
    assert_has_completer(&cmd, &["tag", "set"], "name");
    assert_has_completer(&cmd, &["tag", "set"], "revision");
    assert_has_completer(&cmd, &["show"], "revision");
    assert_has_completer(&cmd, &["log"], "revision");
    assert_has_completer(&cmd, &["log"], "template");
    assert_has_completer(&cmd, &["diff"], "revision");
    assert_has_completer(&cmd, &["diff"], "from");
    assert_has_completer(&cmd, &["diff"], "to");
    assert_has_completer(&cmd, &["evolog"], "revision");
    assert_has_completer(&cmd, &["describe"], "revision");
    assert_has_completer(&cmd, &["rebase"], "revision");
    assert_has_completer(&cmd, &["rebase"], "source");
    assert_has_completer(&cmd, &["rebase"], "branch");
    assert_has_completer(&cmd, &["rebase"], "destination");
    assert_has_completer(&cmd, &["rebase"], "insert_after");
    assert_has_completer(&cmd, &["rebase"], "insert_before");
    assert_has_completer(&cmd, &["rebase"], "base");
    assert_has_completer(&cmd, &["merge"], "revisions");
    assert_has_completer(&cmd, &["squash"], "revision");
    assert_has_completer(&cmd, &["squash"], "from");
    assert_has_completer(&cmd, &["squash"], "into");
    assert_has_completer(&cmd, &["split"], "revision");
    assert_has_completer(&cmd, &["abandon"], "revisions");
    assert_has_completer(&cmd, &["cherry-pick"], "revisions");
    assert_has_completer(&cmd, &["duplicate"], "revisions");
    assert_has_completer(&cmd, &["duplicate"], "destination");
    assert_has_completer(&cmd, &["undo"], "run");
    assert_has_completer(&cmd, &["undo"], "revision");
    assert_has_completer(&cmd, &["agent", "show"], "run");
    assert_has_completer(&cmd, &["agent", "diff"], "run");
    assert_has_completer(&cmd, &["workspace", "add"], "revision");
    assert_has_completer(&cmd, &["workspace", "forget"], "name");
    assert_has_completer(&cmd, &["config", "get"], "key");
    assert_has_completer(&cmd, &["config", "set"], "key");
    assert_has_completer(&cmd, &["config", "unset"], "key");
    cmd.debug_assert();
}

#[test]
fn config_key_completer_returns_pref_and_storage_keys_with_help() {
    let log_keys = complete_config_keys(OsStr::new("log."));
    let values = cand_values(&log_keys);
    assert!(values.contains(&"log.default_revset".to_owned()));
    assert!(values.contains(&"log.template".to_owned()));
    for candidate in &log_keys {
        assert!(candidate.get_help().is_some());
    }

    let storage_keys = complete_config_keys(OsStr::new("max_new"));
    assert_eq!(storage_keys.len(), 1);
    assert_eq!(storage_keys[0].get_value(), OsStr::new("max_new_file_size"));
    assert!(storage_keys[0].get_help().is_some());

    let readonly_keys = complete_config_keys(OsStr::new("hash"));
    assert_eq!(readonly_keys.len(), 1);
    assert_eq!(readonly_keys[0].get_value(), OsStr::new("hash"));
    assert!(readonly_keys[0]
        .get_help()
        .is_some_and(|h| h.to_string().contains("read-only")));
}

#[test]
fn repo_completers_return_empty_outside_repository_without_mutating() {
    let dir = TempDir::new("complete-outside-repo");
    let config_dir = TempDir::new("complete-outside-config");
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", config_dir.path());
    let expected_funcs: Vec<String> = REVSET_FUNCTION_COMPLETIONS
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .collect();
    assert!(complete_branches_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_tags_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert_eq!(
        cand_values(&complete_revisions_in_dir(dir.path(), OsStr::new(""))),
        expected_funcs
    );
    assert!(complete_runs_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_workspaces_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    let mut cmd = build_cli_command();
    for (words, index, is_rev) in [
        (&["ord", "diff", "-r", ""][..], 3usize, true),
        (&["ord", "evolog", "-r", ""][..], 3, true),
        (&["ord", "describe", "-r", ""][..], 3, true),
        (&["ord", "rebase", "-d", ""][..], 3, true),
        (&["ord", "merge", ""][..], 2, true),
        (&["ord", "squash", "-r", ""][..], 3, true),
        (&["ord", "split", "-r", ""][..], 3, true),
        (&["ord", "abandon", ""][..], 2, true),
        (&["ord", "cherry-pick", ""][..], 2, true),
        (&["ord", "duplicate", ""][..], 2, true),
        (&["ord", "undo", "--run", ""][..], 3, false),
        (&["ord", "agent", "show", ""][..], 3, false),
    ] {
        let cands = engine_complete(&mut cmd, os_vec(words), index, Some(dir.path())).unwrap();
        let non_flags: Vec<String> = cand_values(&cands)
            .into_iter()
            .filter(|v| !v.starts_with('-'))
            .collect();
        let expected = if is_rev { &expected_funcs[..] } else { &[] };
        assert_eq!(non_flags, expected, "unexpected candidates for {words:?}");
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn repo_completers_return_live_branches_tags_revisions_and_workspaces() {
    let dir = TempDir::new("complete-live-repo");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let repo_dir = dir.path().join("repo");
    let ws_dir = dir.path().join("secondary-ws");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("XDG_CONFIG_HOME", home_dir.join(".config"));

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("hello.txt"), b"hello world\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "initial commit"]);
    run_ok(&repo_dir, &["branch", "create", "feature/dynamic"]);
    run_ok(&repo_dir, &["tag", "set", "v1.0.0"]);
    run_ok(
        &repo_dir,
        &[
            "workspace",
            "add",
            ws_dir.to_str().unwrap(),
            "--name",
            "review-ws",
        ],
    );

    // Branches
    let branches = complete_branches_in_dir(&repo_dir, OsStr::new("feat"));
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].get_value(), OsStr::new("feature/dynamic"));
    assert!(branches[0]
        .get_help()
        .is_some_and(|h| h.to_string().contains("initial commit")));

    // Tags
    let tags = complete_tags_in_dir(&repo_dir, OsStr::new("v1"));
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].get_value(), OsStr::new("v1.0.0"));
    assert!(tags[0]
        .get_help()
        .is_some_and(|h| h.to_string().contains("tag")));

    // Revisions: @, branch, tag:<name>, change prefix
    let all_revs = complete_revisions_in_dir(&repo_dir, OsStr::new(""));
    let rev_values = cand_values(&all_revs);
    assert!(rev_values.contains(&"@".to_owned()));
    assert!(rev_values.contains(&"@-".to_owned()));
    assert!(rev_values.contains(&"feature/dynamic".to_owned()));
    assert!(rev_values.contains(&"tag:v1.0.0".to_owned()));
    assert!(
        rev_values
            .iter()
            .any(|v| v.len() == 8 && v.bytes().all(|b| (b'k'..=b'z').contains(&b))),
        "expected an 8-letter ChangeId prefix in {rev_values:?}"
    );
    assert!(
        rev_values
            .iter()
            .any(|v| v.len() == 12 && v.bytes().all(|b| b.is_ascii_hexdigit())),
        "expected a 12-char hex revision prefix in {rev_values:?}"
    );

    // `tag:` prefix filtering in revisions
    let tag_revs = complete_revisions_in_dir(&repo_dir, OsStr::new("tag:"));
    assert_eq!(tag_revs.len(), 1);
    assert_eq!(tag_revs[0].get_value(), OsStr::new("tag:v1.0.0"));

    // Workspaces
    let workspaces = complete_workspaces_in_dir(&repo_dir, OsStr::new("rev"));
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0].get_value(), OsStr::new("review-ws"));
    assert!(workspaces[0]
        .get_help()
        .is_some_and(|h| h.to_string().contains("workspace")));

    // Active exclusive write lock omits repo-view items without blocking.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    assert!(complete_branches_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_tags_in_dir(&repo_dir, OsStr::new("")).is_empty());
    let locked_revs = complete_revisions_in_dir(&repo_dir, OsStr::new(""));
    assert!(locked_revs.iter().all(|c| c.get_value() != OsStr::new("@")));
    assert!(locked_revs
        .iter()
        .any(|c| c.get_value() == OsStr::new("trunk()")));
    assert!(complete_runs_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_workspaces_in_dir(&repo_dir, OsStr::new("")).is_empty());
    drop(lock_file);

    // Missing lock file returns empty cleanly without recreating `.ord/lock`.
    fs::remove_file(&lock_path).unwrap();
    assert!(complete_branches_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!lock_path.exists());
}

#[test]
fn template_completer_suggests_presets_and_layered_aliases() {
    let dir = TempDir::new("complete-log-templates");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let outside_dir = dir.path().join("outside");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);

    // Outside a repository, built-in presets are still suggested without mutating.
    let outside = complete_templates_in_dir(&outside_dir, OsStr::new(""));
    let outside_vals = cand_values(&outside);
    assert!(outside_vals.contains(&"oneline".to_owned()));
    assert!(outside_vals.contains(&"compact".to_owned()));
    assert!(outside_vals.contains(&"detailed".to_owned()));
    assert!(outside_vals.contains(&"full".to_owned()));
    assert_eq!(fs::read_dir(&outside_dir).unwrap().count(), 0);

    // Inside a repository with global and local template aliases.
    run_ok(&repo_dir, &["init", "--no-git"]);
    for (scope, key, val) in [
        (
            "--global",
            "template-alias.team",
            "{change_id_short} {desc}",
        ),
        ("--global", "template-alias.shared", "oneline"),
        ("--local", "template-alias.shared", "detailed"),
    ] {
        run_ok(&repo_dir, &["config", "set", scope, key, val]);
    }

    let all = complete_templates_in_dir(&repo_dir, OsStr::new(""));
    let shared = all
        .iter()
        .find(|c| c.get_value() == OsStr::new("shared"))
        .expect("expected 'shared' template alias candidate");
    assert!(shared
        .get_help()
        .is_some_and(|h| h.to_string().contains("detailed")));

    let filtered = complete_templates_in_dir(&repo_dir, OsStr::new("on"));
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].get_value(), OsStr::new("oneline"));
    assert!(filtered[0]
        .get_help()
        .is_some_and(|h| h.to_string().contains("preset:")));

    let alias_filtered = complete_templates_in_dir(&repo_dir, OsStr::new("te"));
    assert_eq!(alias_filtered.len(), 1);
    assert_eq!(alias_filtered[0].get_value(), OsStr::new("team"));
}

fn os_vec(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1 + count_subcommands(sub))
        .sum()
}

fn raw_complete_args(words: &[&str]) -> Vec<OsString> {
    let mut raw = Vec::with_capacity(words.len() + 2);
    raw.push(OsString::from("ord"));
    raw.push(OsString::from("--"));
    raw.extend(words.iter().map(OsString::from));
    raw
}

fn normalize_candidates(cands: &[CompletionCandidate]) -> Vec<(String, Option<String>, bool)> {
    cands
        .iter()
        .map(|c| {
            (
                c.get_value().to_string_lossy().into_owned(),
                c.get_help().map(ToString::to_string),
                c.is_hide_set(),
            )
        })
        .collect()
}

fn cached_scoped_command(
    cache: &mut Vec<(CompletionScope, ClapCommand)>,
    scope: CompletionScope,
) -> &mut ClapCommand {
    if let Some(pos) = cache
        .iter()
        .position(|(cached_scope, _)| *cached_scope == scope)
    {
        return &mut cache[pos].1;
    }
    cache.push((scope, build_completion_command(scope)));
    &mut cache.last_mut().expect("just pushed").1
}

fn assert_completion_matches_full(
    full_cmd: &mut ClapCommand,
    scoped_cache: &mut Vec<(CompletionScope, ClapCommand)>,
    words: &[&str],
    index: usize,
    cwd: Option<&Path>,
    check_shell_formatting: bool,
) {
    if check_shell_formatting {
        assert_eq!(
            index + 1,
            words.len(),
            "shell formatting check requires end-of-line cursor for words={words:?}, index={index}"
        );
    }

    let raw = raw_complete_args(words);
    let idx_str = OsString::from(index.to_string());
    let word_os = os_vec(words);
    let mut seen_pairs: Vec<(usize, CompletionScope)> = Vec::new();

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let effective_index = if matches!(shell, "fish" | "powershell") {
            if index + 1 != words.len() {
                continue;
            }
            words.len().saturating_sub(1)
        } else {
            index
        };

        let scope = classify_completion_scope(&raw, OsStr::new(shell), Some(&idx_str));
        let scoped_cmd = cached_scoped_command(scoped_cache, scope);

        if !seen_pairs.contains(&(effective_index, scope)) {
            seen_pairs.push((effective_index, scope));
            let expected = engine_complete(full_cmd, word_os.clone(), effective_index, cwd).ok();
            let actual = engine_complete(scoped_cmd, word_os.clone(), effective_index, cwd).ok();
            assert_eq!(
                actual.as_deref().map(normalize_candidates),
                expected.as_deref().map(normalize_candidates),
                "engine_complete mismatch for shell={shell}, words={words:?}, index={effective_index}, scope={scope:?}"
            );
        }

        // Verify shell-formatted output directly for Fish and PowerShell
        // (which do not depend on process-global _CLAP_COMPLETE_INDEX) on
        // representative scenarios covering every scope variant and completer.
        if check_shell_formatting && shell == "fish" {
            let mut exp_buf = Vec::new();
            let mut act_buf = Vec::new();
            let _ = Fish.write_complete(full_cmd, word_os.clone(), cwd, &mut exp_buf);
            let _ = Fish.write_complete(scoped_cmd, word_os.clone(), cwd, &mut act_buf);
            assert_eq!(
                String::from_utf8_lossy(&act_buf),
                String::from_utf8_lossy(&exp_buf),
                "fish output mismatch for words={words:?}, scope={scope:?}"
            );
        } else if check_shell_formatting && shell == "powershell" {
            let mut exp_buf = Vec::new();
            let mut act_buf = Vec::new();
            let _ = Powershell.write_complete(full_cmd, word_os.clone(), cwd, &mut exp_buf);
            let _ = Powershell.write_complete(scoped_cmd, word_os.clone(), cwd, &mut act_buf);
            assert_eq!(
                String::from_utf8_lossy(&act_buf),
                String::from_utf8_lossy(&exp_buf),
                "powershell output mismatch for words={words:?}, scope={scope:?}"
            );
        }
    }
}

#[test]
fn classify_completion_scope_handles_shells_cursor_indices_and_fallbacks() {
    // Registration mode (no `--`, or empty words after `--`)
    assert_eq!(
        classify_completion_scope(&os_vec(&["ord"]), OsStr::new("bash"), None),
        CompletionScope::Registration
    );
    assert_eq!(
        classify_completion_scope(&os_vec(&["ord", "--"]), OsStr::new("fish"), None),
        CompletionScope::Registration
    );

    // Top-level & global flags -> ShallowRoot
    for (words, idx) in [
        (&["ord", ""][..], 1usize),
        (&["ord", "sw"], 1),
        (&["ord", "--json", ""], 2),
        (&["ord", "-C", ".", ""], 3),
        (&["ord", "--color", ""], 2),
        (&["ord", "--time", ""], 2),
        (&["ord", "--color=a"], 1),
    ] {
        let raw = raw_complete_args(words);
        let idx_str = OsString::from(idx.to_string());
        for shell in ["bash", "zsh", "fish", "powershell"] {
            assert_eq!(
                classify_completion_scope(&raw, OsStr::new(shell), Some(&idx_str)),
                CompletionScope::ShallowRoot,
                "expected ShallowRoot for shell={shell}, words={words:?}, idx={idx}"
            );
        }
    }

    // `ord help <subcommand>` -> ShallowRootHelp
    for (words, idx) in [
        (&["ord", "help", ""][..], 2usize),
        (&["ord", "help", "br"], 2),
        (&["ord", "help", "help", ""], 3),
        (&["ord", "help", "--color", ""], 3),
    ] {
        let raw = raw_complete_args(words);
        let idx_str = OsString::from(idx.to_string());
        for shell in ["bash", "zsh", "fish", "powershell"] {
            assert_eq!(
                classify_completion_scope(&raw, OsStr::new(shell), Some(&idx_str)),
                CompletionScope::ShallowRootHelp,
                "expected ShallowRootHelp for shell={shell}, words={words:?}, idx={idx}"
            );
        }
    }

    // Mid-line cursor in bash/zsh ignores tokens at and after cursor
    let mid_top = raw_complete_args(&["ord", "sw", "main"]);
    assert_eq!(
        classify_completion_scope(&mid_top, OsStr::new("bash"), Some(OsStr::new("1"))),
        CompletionScope::ShallowRoot
    );
    let mid_nested = raw_complete_args(&["ord", "branch", "del", "main"]);
    assert_eq!(
        classify_completion_scope(&mid_nested, OsStr::new("zsh"), Some(OsStr::new("2"))),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Branch,
            None,
            HelpLevel::None
        ))
    );

    // Scoped leaf, alias, group, nested child, and help targets
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "switch", ""]),
            OsStr::new("fish"),
            None
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Switch,
            None,
            HelpLevel::None
        ))
    );
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "checkout", ""]),
            OsStr::new("bash"),
            Some(OsStr::new("2"))
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Switch,
            None,
            HelpLevel::None
        ))
    );
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "bookmark", "delete", ""]),
            OsStr::new("zsh"),
            Some(OsStr::new("3"))
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Branch,
            Some(NestedChild::BranchDelete),
            HelpLevel::None
        ))
    );
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "config", "get", ""]),
            OsStr::new("powershell"),
            None
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Config,
            Some(NestedChild::ConfigGet),
            HelpLevel::None
        ))
    );
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "help", "branch", ""]),
            OsStr::new("fish"),
            None
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Branch,
            None,
            HelpLevel::Root
        ))
    );
    assert_eq!(
        classify_completion_scope(
            &raw_complete_args(&["ord", "branch", "help", "delete", ""]),
            OsStr::new("fish"),
            None
        ),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Branch,
            Some(NestedChild::BranchDelete),
            HelpLevel::Group
        ))
    );

    // Unrecognized leading tokens and unknown leading flags -> ShallowRoot
    for (words, idx) in [
        (&["ord", "unknown", ""][..], 2usize),
        (&["ord", "no-such-cmd", ""], 2),
        (&["ord", "--unknown", ""], 2),
        (&["ord", "--json", "--unknown", ""], 3),
    ] {
        let raw = raw_complete_args(words);
        let idx_str = OsString::from(idx.to_string());
        for shell in ["bash", "zsh", "fish", "powershell"] {
            assert_eq!(
                classify_completion_scope(&raw, OsStr::new(shell), Some(&idx_str)),
                CompletionScope::ShallowRoot,
                "expected ShallowRoot for shell={shell}, words={words:?}, idx={idx}"
            );
        }
    }

    // Visible alias under `ord help` -> ShallowRootHelp; subcommand-named global
    // flag values -> Scoped when unambiguous.
    for (words, expected) in [
        (
            &["ord", "help", "bookmark", ""][..],
            CompletionScope::ShallowRootHelp,
        ),
        (
            &["ord", "-C", "status", ""],
            CompletionScope::Scoped(StageOneMatch::new(
                TopCommand::Status,
                None,
                HelpLevel::None,
            )),
        ),
        (
            &["ord", "-C", "branch", ""],
            CompletionScope::Scoped(StageOneMatch::new(
                TopCommand::Branch,
                None,
                HelpLevel::None,
            )),
        ),
    ] {
        assert_eq!(
            classify_completion_scope(&raw_complete_args(words), OsStr::new("fish"), None),
            expected,
            "unexpected scope for words={words:?}"
        );
    }

    // Fallbacks
    for words in [
        &["ord", "--", "status", ""][..],
        &["ord", "--unknown", "status", ""],
        &["ord", "help", "bookmark", "branch", ""],
    ] {
        let raw = raw_complete_args(words);
        assert_eq!(
            classify_completion_scope(&raw, OsStr::new("fish"), None),
            CompletionScope::FullFallback,
            "expected FullFallback for words={words:?}"
        );
    }
}

#[test]
fn scoped_completion_does_not_construct_unrelated_subcommand_trees() {
    // Shallow root: lightweight top-level stubs plus 1 `help` stub, zero
    // nested subcommands, zero subcommand-specific arguments, and zero global
    // arguments cloned onto leaf stubs after `.build()`.
    let mut shallow = build_shallow_completion_command(false);
    assert_eq!(shallow.get_subcommands().count(), TopCommand::ALL.len() + 1);
    assert_eq!(count_subcommands(&shallow), TopCommand::ALL.len() + 1);
    for sub in shallow.get_subcommands() {
        assert_eq!(
            sub.get_subcommands().count(),
            0,
            "shallow stub `{}` must not materialize nested subcommands",
            sub.get_name()
        );
        assert_eq!(
            sub.get_arguments().count(),
            0,
            "shallow stub `{}` must not materialize subcommand arguments",
            sub.get_name()
        );
    }
    shallow.build();
    let global_arg_ids = [
        "change_dir",
        "repository",
        "color",
        "no_pager",
        "time",
        "json",
        "non_interactive",
        "lock_timeout",
        "quiet",
        "verbose",
    ];
    for sub in shallow.get_subcommands() {
        assert_eq!(
            sub.get_arguments().filter(|a| a.is_global_set()).count(),
            0,
            "shallow stub `{}` must not receive cloned global args after build()",
            sub.get_name()
        );
        assert!(
            sub.get_arguments()
                .all(|a| !global_arg_ids.contains(&a.get_id().as_str())),
            "shallow stub `{}` must not contain GlobalArgs after build()",
            sub.get_name()
        );
    }

    // Shallow root for `ord help <subcommand>`: explicit `help` subcommand with
    // canonical leaf stubs, no automatic help subtree expansion, and zero
    // global arguments cloned onto any leaf stub after `.build()`.
    let mut shallow_help = build_shallow_completion_command(true);
    assert_eq!(shallow_help.get_subcommands().count(), 1);
    assert_eq!(count_subcommands(&shallow_help), TopCommand::ALL.len() + 2);
    shallow_help.build();
    assert_eq!(count_subcommands(&shallow_help), TopCommand::ALL.len() + 2);
    let help_sub = shallow_help
        .find_subcommand("help")
        .expect("explicit help subcommand must exist");
    for leaf in help_sub.get_subcommands() {
        assert_eq!(
            leaf.get_arguments().filter(|a| a.is_global_set()).count(),
            0,
            "help leaf stub `{}` must not receive cloned global args after build()",
            leaf.get_name()
        );
        assert_eq!(
            leaf.get_arguments().count(),
            0,
            "help leaf stub `{}` must not have any args after build()",
            leaf.get_name()
        );
    }

    // FullFallback uses completion builder without categorized help strings.
    let fallback_cmd = build_completion_command(CompletionScope::FullFallback);
    assert!(fallback_cmd.get_before_help().is_none());
    assert!(fallback_cmd.get_before_long_help().is_none());

    // Scoped leaf subcommand (`switch`, `show`) constructs only 1 subcommand.
    for top_name in ["switch", "show", "log"] {
        let scope = classify_completion_scope(
            &raw_complete_args(&["ord", top_name, ""]),
            OsStr::new("fish"),
            None,
        );
        let cmd = build_completion_command(scope);
        assert_eq!(
            count_subcommands(&cmd),
            1,
            "scoped leaf `{top_name}` should construct only 1 subcommand"
        );
        assert!(cmd.find_subcommand("git").is_none());
        assert!(cmd.find_subcommand("config").is_none());
    }

    // Scoped nested subcommand constructs only 2 subcommands (group + child).
    for (group, child) in [
        ("config", "get"),
        ("branch", "delete"),
        ("tag", "delete"),
        ("workspace", "forget"),
        ("stash", "show"),
        ("shelve", "drop"),
    ] {
        let scope = classify_completion_scope(
            &raw_complete_args(&["ord", group, child, ""]),
            OsStr::new("fish"),
            None,
        );
        let cmd = build_completion_command(scope);
        assert_eq!(
            count_subcommands(&cmd),
            2,
            "scoped nested `{group} {child}` should construct only 2 subcommands"
        );
        assert!(cmd.find_subcommand("switch").is_none());
    }

    // Scoped group completion (`branch <TAB>`) constructs only that group,
    // without the other 50 top-level subcommands.
    let branch_scope = classify_completion_scope(
        &raw_complete_args(&["ord", "branch", ""]),
        OsStr::new("fish"),
        None,
    );
    let branch_cmd = build_completion_command(branch_scope);
    assert_eq!(branch_cmd.get_subcommands().count(), 1);
    assert!(branch_cmd.find_subcommand("branch").is_some());
    assert!(branch_cmd.find_subcommand("switch").is_none());
    assert!(branch_cmd.find_subcommand("git").is_none());
}

#[test]
fn registration_output_matches_full_cli_across_shells() {
    let full = build_cli_command();
    let reg = build_completion_command(CompletionScope::Registration);
    let shells: [&dyn EnvCompleter; 4] = [&Bash, &Zsh, &Fish, &Powershell];
    for shell in shells {
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        shell
            .write_registration("COMPLETE", full.get_name(), "ord", "ord", &mut expected)
            .unwrap();
        shell
            .write_registration("COMPLETE", reg.get_name(), "ord", "ord", &mut actual)
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&expected),
            "registration mismatch for shell={}",
            shell.name()
        );
    }
}

#[test]
fn differential_scoped_completion_matches_full_cli_across_all_scenarios() {
    let dir = TempDir::new("complete-diff-all");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let repo_dir = dir.path().join("repo");
    let ws_dir = dir.path().join("secondary-ws");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("XDG_CONFIG_HOME", home_dir.join(".config"));

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("hello.txt"), b"hello world\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "differential completion test"]);
    run_ok(&repo_dir, &["branch", "create", "feature/scoped"]);
    run_ok(&repo_dir, &["tag", "set", "v1.2.3"]);
    run_ok(
        &repo_dir,
        &[
            "workspace",
            "add",
            ws_dir.to_str().unwrap(),
            "--name",
            "ws-scoped",
        ],
    );

    let mut full_cmd = build_cli_command();
    let mut scoped_cache: Vec<(CompletionScope, ClapCommand)> = Vec::new();
    let cwd = Some(repo_dir.as_path());

    // (words, cursor_index, check_shell_formatting)
    // `check_shell_formatting = true` selects representative end-of-line cases
    // covering every non-Registration CompletionScope variant (ShallowRoot,
    // ShallowRootHelp, Scoped leaf/group/nested/root-help/group-help,
    // FullFallback) and every dynamic completer path (branches, tags,
    // revisions, workspaces, config keys, stashes).
    let cases: &[(&[&str], usize, bool)] = &[
        // Top-level commands and prefixes
        (&["ord", ""], 1, true),
        (&["ord", "sw"], 1, false),
        (&["ord", "--json", ""], 2, false),
        (&["ord", "-C", ".", ""], 3, false),
        (&["ord", "--color=never", "st"], 2, false),
        // Global flags and global flag values
        (&["ord", "-"], 1, false),
        (&["ord", "--"], 1, false),
        (&["ord", "--co"], 1, false),
        (&["ord", "--color", ""], 2, false),
        (&["ord", "--color", "a"], 2, false),
        (&["ord", "--color=a"], 1, false),
        (&["ord", "--time", ""], 2, false),
        (&["ord", "--json", "--color", ""], 3, false),
        (&["ord", "-C", ""], 2, false),
        // Visible aliases
        (&["ord", "book"], 1, false),
        (&["ord", "checkout", ""], 2, false),
        (&["ord", "checkout", "fe"], 2, false),
        (&["ord", "bookmark", ""], 2, false),
        (&["ord", "bookmark", "delete", ""], 3, false),
        (&["ord", "pick", ""], 2, false),
        (&["ord", "pick", "--"], 2, false),
        // Nested subcommands
        (&["ord", "branch", ""], 2, true),
        (&["ord", "branch", "del"], 2, false),
        (&["ord", "branch", "--all", ""], 3, false),
        (&["ord", "git", ""], 2, false),
        (&["ord", "git", "lfs", ""], 3, false),
        (&["ord", "config", ""], 2, false),
        // Help subcommands
        (&["ord", "help", ""], 2, true),
        (&["ord", "help", "br"], 2, false),
        (&["ord", "help", "branch", ""], 3, true),
        (&["ord", "help", "branch", "del"], 3, false),
        (&["ord", "help", "branch", "delete", ""], 4, false),
        (&["ord", "help", "help", ""], 3, false),
        (&["ord", "help", "help", "--"], 3, false),
        (&["ord", "help", "bookmark", ""], 3, true),
        (&["ord", "help", "--color", ""], 3, false),
        (&["ord", "help", "--"], 2, false),
        (&["ord", "help", "-"], 2, false),
        (&["ord", "help", "--unknown", ""], 3, false),
        (&["ord", "branch", "help", ""], 3, false),
        (&["ord", "branch", "help", "del"], 3, false),
        (&["ord", "branch", "help", "delete", ""], 4, true),
        // All 9 dynamic completer subcommands
        (&["ord", "switch", ""], 2, true),
        (&["ord", "switch", "fe"], 2, false),
        (
            &["ord", "switch", "--create", "new-br", "--revision", ""],
            5,
            false,
        ),
        (&["ord", "branch", "delete", ""], 3, true),
        (&["ord", "branch", "set", "fe"], 3, false),
        (
            &["ord", "branch", "create", "new-br", "--revision", ""],
            5,
            false,
        ),
        (&["ord", "tag", "delete", ""], 3, true),
        (&["ord", "tag", "set", "v1"], 3, false),
        (&["ord", "show", ""], 2, true),
        (&["ord", "show", "tag:"], 2, false),
        (&["ord", "log", ""], 2, false),
        (&["ord", "diff", "-r", ""], 3, false),
        (&["ord", "diff", "--from", ""], 3, false),
        (&["ord", "diff", "--to", ""], 3, false),
        (&["ord", "evolog", "-r", ""], 3, false),
        (&["ord", "describe", "-r", ""], 3, false),
        (&["ord", "rebase", "-d", ""], 3, false),
        (&["ord", "merge", ""], 2, false),
        (&["ord", "squash", "-r", ""], 3, false),
        (&["ord", "split", "-r", ""], 3, false),
        (&["ord", "abandon", ""], 2, false),
        (&["ord", "cherry-pick", ""], 2, false),
        (&["ord", "duplicate", ""], 2, false),
        (&["ord", "undo", "--run", ""], 3, true),
        (&["ord", "agent", "show", ""], 3, false),
        (&["ord", "workspace", "forget", ""], 3, true),
        (
            &["ord", "workspace", "add", "/tmp/ws", "--revision", ""],
            5,
            false,
        ),
        (&["ord", "config", "get", "log."], 3, true),
        (&["ord", "config", "set", "log."], 3, false),
        (&["ord", "config", "unset", "log."], 3, false),
        (&["ord", "stash", "show", ""], 3, true),
        (&["ord", "stash", "apply", ""], 3, false),
        (&["ord", "stash", "pop", ""], 3, false),
        (&["ord", "stash", "drop", ""], 3, false),
        (&["ord", "shelve", "show", ""], 3, false),
        (&["ord", "shelve", "apply", ""], 3, false),
        (&["ord", "shelve", "pop", ""], 3, false),
        (&["ord", "shelve", "drop", ""], 3, false),
        // Mid-line cursor positions (bash/zsh)
        (&["ord", "sw", "main"], 1, false),
        (&["ord", "branch", "del", "main"], 2, false),
        // Narrowed fallbacks & edge cases
        (&["ord", "unknown", ""], 2, false),
        (&["ord", "nonexistent", ""], 2, true),
        (&["ord", "--unknown", ""], 2, true),
        (&["ord", "--unknown", "status", ""], 3, false),
        (&["ord", "--", "status", ""], 3, true),
        (&["ord", "-C", "status", ""], 3, true),
        (&["ord", "-C", "branch", ""], 3, false),
        (&["ord", "-C", "help", ""], 3, false),
    ];

    for &(words, index, check_shell_formatting) in cases {
        assert_completion_matches_full(
            &mut full_cmd,
            &mut scoped_cache,
            words,
            index,
            cwd,
            check_shell_formatting,
        );
    }
}

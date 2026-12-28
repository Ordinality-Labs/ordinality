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
    complete_runs_in_dir, complete_tags_in_dir, complete_workspaces_in_dir, CompletionScope,
};
use super::dispatch::{HelpLevel, NestedChild, StageOneMatch, TopCommand};
use crate::run_in_process;

fn assert_has_completer(path: &[&str], arg_id: &str) {
    let cmd = build_cli_command();
    let mut current = &cmd;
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
    build_cli_command().debug_assert();
    assert_has_completer(&["switch"], "target");
    assert_has_completer(&["switch"], "revision");
    assert_has_completer(&["branch", "delete"], "name");
    assert_has_completer(&["branch", "set"], "name");
    assert_has_completer(&["branch", "set"], "revision");
    assert_has_completer(&["branch", "create"], "revision");
    assert_has_completer(&["tag", "delete"], "name");
    assert_has_completer(&["tag", "set"], "name");
    assert_has_completer(&["tag", "set"], "revision");
    assert_has_completer(&["show"], "revision");
    assert_has_completer(&["log"], "revision");
    assert_has_completer(&["diff"], "revision");
    assert_has_completer(&["diff"], "from");
    assert_has_completer(&["diff"], "to");
    assert_has_completer(&["evolog"], "revision");
    assert_has_completer(&["describe"], "revision");
    assert_has_completer(&["rebase"], "revision");
    assert_has_completer(&["rebase"], "source");
    assert_has_completer(&["rebase"], "branch");
    assert_has_completer(&["rebase"], "destination");
    assert_has_completer(&["rebase"], "insert_after");
    assert_has_completer(&["rebase"], "insert_before");
    assert_has_completer(&["rebase"], "base");
    assert_has_completer(&["merge"], "revisions");
    assert_has_completer(&["squash"], "revision");
    assert_has_completer(&["squash"], "from");
    assert_has_completer(&["squash"], "into");
    assert_has_completer(&["split"], "revision");
    assert_has_completer(&["abandon"], "revisions");
    assert_has_completer(&["cherry-pick"], "revisions");
    assert_has_completer(&["duplicate"], "revisions");
    assert_has_completer(&["duplicate"], "destination");
    assert_has_completer(&["undo"], "run");
    assert_has_completer(&["undo"], "revision");
    assert_has_completer(&["agent", "show"], "run");
    assert_has_completer(&["agent", "diff"], "run");
    assert_has_completer(&["workspace", "add"], "revision");
    assert_has_completer(&["workspace", "forget"], "name");
    assert_has_completer(&["config", "get"], "key");
    assert_has_completer(&["config", "set"], "key");
    assert_has_completer(&["config", "unset"], "key");
}

#[test]
fn config_key_completer_returns_pref_and_storage_keys_with_help() {
    let log_keys = complete_config_keys(OsStr::new("log."));
    let values: Vec<String> = log_keys
        .iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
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
    assert!(complete_branches_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_tags_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_revisions_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_runs_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert!(complete_workspaces_in_dir(dir.path(), OsStr::new("")).is_empty());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    // Invoking dynamic completion engine outside a repository returns cleanly
    // with no repo candidates for every newly wired command.
    let mut cmd = build_cli_command();
    for (words, index) in [
        (&["ord", "diff", "-r", ""][..], 3usize),
        (&["ord", "evolog", "-r", ""][..], 3),
        (&["ord", "describe", "-r", ""][..], 3),
        (&["ord", "rebase", "-d", ""][..], 3),
        (&["ord", "merge", ""][..], 2),
        (&["ord", "squash", "-r", ""][..], 3),
        (&["ord", "split", "-r", ""][..], 3),
        (&["ord", "abandon", ""][..], 2),
        (&["ord", "cherry-pick", ""][..], 2),
        (&["ord", "duplicate", ""][..], 2),
        (&["ord", "undo", "--run", ""][..], 3),
        (&["ord", "agent", "show", ""][..], 3),
    ] {
        let cands = engine_complete(&mut cmd, os_vec(words), index, Some(dir.path())).unwrap();
        let non_flag_cands: Vec<String> = cands
            .iter()
            .map(|c| c.get_value().to_string_lossy().into_owned())
            .filter(|v| !v.starts_with('-'))
            .collect();
        assert!(
            non_flag_cands.is_empty(),
            "expected no repo completion candidates outside repo for {words:?}, got {non_flag_cands:?}"
        );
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
    let rev_values: Vec<String> = all_revs
        .iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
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

    // Active exclusive write lock causes immediate empty return without blocking.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    assert!(complete_branches_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_tags_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_revisions_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_runs_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_workspaces_in_dir(&repo_dir, OsStr::new("")).is_empty());
    drop(lock_file);

    // Missing lock file returns empty cleanly without recreating `.ord/lock`.
    fs::remove_file(&lock_path).unwrap();
    assert!(complete_branches_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!lock_path.exists());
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

fn assert_completion_matches_full(
    full_cmd: &mut ClapCommand,
    words: &[&str],
    index: usize,
    cwd: Option<&Path>,
) {
    let raw = raw_complete_args(words);
    let idx_str = OsString::from(index.to_string());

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
        let mut scoped_cmd = build_completion_command(scope);
        let word_os = os_vec(words);

        let expected = engine_complete(full_cmd, word_os.clone(), effective_index, cwd).ok();
        let actual = engine_complete(&mut scoped_cmd, word_os.clone(), effective_index, cwd).ok();
        assert_eq!(
            actual.as_deref().map(normalize_candidates),
            expected.as_deref().map(normalize_candidates),
            "engine_complete mismatch for shell={shell}, words={words:?}, index={effective_index}, scope={scope:?}"
        );

        // Also verify shell-formatted output directly for Fish and PowerShell
        // (which do not depend on process-global _CLAP_COMPLETE_INDEX).
        if shell == "fish" {
            let mut exp_buf = Vec::new();
            let mut act_buf = Vec::new();
            let _ = Fish.write_complete(full_cmd, word_os.clone(), cwd, &mut exp_buf);
            let _ = Fish.write_complete(&mut scoped_cmd, word_os, cwd, &mut act_buf);
            assert_eq!(
                String::from_utf8_lossy(&act_buf),
                String::from_utf8_lossy(&exp_buf),
                "fish output mismatch for words={words:?}, scope={scope:?}"
            );
        } else if shell == "powershell" {
            let mut exp_buf = Vec::new();
            let mut act_buf = Vec::new();
            let _ = Powershell.write_complete(full_cmd, word_os.clone(), cwd, &mut exp_buf);
            let _ = Powershell.write_complete(&mut scoped_cmd, word_os, cwd, &mut act_buf);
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

    // Fallbacks
    for words in [
        &["ord", "no-such-cmd", ""][..],
        &["ord", "--", "status", ""],
        &["ord", "-C", "status", ""],
        &["ord", "help", "bookmark", ""],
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
    // Shallow root: 51 lightweight top-level stubs plus 1 `help` stub, zero
    // nested subcommands, zero subcommand-specific arguments.
    let shallow = build_shallow_completion_command(false);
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

    // Shallow root for `ord help <subcommand>`: 51 lightweight top-level stubs
    // before `.build()` with zero nested subcommands or subcommand arguments.
    let shallow_help = build_shallow_completion_command(true);
    assert_eq!(
        shallow_help.get_subcommands().count(),
        TopCommand::ALL.len()
    );
    assert_eq!(count_subcommands(&shallow_help), TopCommand::ALL.len());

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
    let cwd = Some(repo_dir.as_path());

    let cases: &[(&[&str], usize)] = &[
        // Top-level commands and prefixes
        (&["ord", ""], 1),
        (&["ord", "sw"], 1),
        (&["ord", "--json", ""], 2),
        (&["ord", "-C", ".", ""], 3),
        (&["ord", "--color=never", "st"], 2),
        // Global flags and global flag values
        (&["ord", "-"], 1),
        (&["ord", "--"], 1),
        (&["ord", "--co"], 1),
        (&["ord", "--color", ""], 2),
        (&["ord", "--color", "a"], 2),
        (&["ord", "--color=a"], 1),
        (&["ord", "--time", ""], 2),
        (&["ord", "--json", "--color", ""], 3),
        (&["ord", "-C", ""], 2),
        // Visible aliases
        (&["ord", "book"], 1),
        (&["ord", "checkout", ""], 2),
        (&["ord", "checkout", "fe"], 2),
        (&["ord", "bookmark", ""], 2),
        (&["ord", "bookmark", "delete", ""], 3),
        (&["ord", "pick", ""], 2),
        (&["ord", "pick", "--"], 2),
        // Nested subcommands
        (&["ord", "branch", ""], 2),
        (&["ord", "branch", "del"], 2),
        (&["ord", "branch", "--all", ""], 3),
        (&["ord", "git", ""], 2),
        (&["ord", "git", "lfs", ""], 3),
        (&["ord", "config", ""], 2),
        // Help subcommands
        (&["ord", "help", ""], 2),
        (&["ord", "help", "br"], 2),
        (&["ord", "help", "branch", ""], 3),
        (&["ord", "help", "branch", "del"], 3),
        (&["ord", "help", "branch", "delete", ""], 4),
        (&["ord", "help", "help", ""], 3),
        (&["ord", "help", "bookmark", ""], 3),
        (&["ord", "help", "--color", ""], 3),
        (&["ord", "branch", "help", ""], 3),
        (&["ord", "branch", "help", "del"], 3),
        (&["ord", "branch", "help", "delete", ""], 4),
        // All 9 dynamic completer subcommands
        (&["ord", "switch", ""], 2),
        (&["ord", "switch", "fe"], 2),
        (
            &["ord", "switch", "--create", "new-br", "--revision", ""],
            5,
        ),
        (&["ord", "branch", "delete", ""], 3),
        (&["ord", "branch", "set", "fe"], 3),
        (&["ord", "branch", "create", "new-br", "--revision", ""], 5),
        (&["ord", "tag", "delete", ""], 3),
        (&["ord", "tag", "set", "v1"], 3),
        (&["ord", "show", ""], 2),
        (&["ord", "show", "tag:"], 2),
        (&["ord", "log", ""], 2),
        (&["ord", "diff", "-r", ""], 3),
        (&["ord", "diff", "--from", ""], 3),
        (&["ord", "diff", "--to", ""], 3),
        (&["ord", "evolog", "-r", ""], 3),
        (&["ord", "describe", "-r", ""], 3),
        (&["ord", "rebase", "-d", ""], 3),
        (&["ord", "merge", ""], 2),
        (&["ord", "squash", "-r", ""], 3),
        (&["ord", "split", "-r", ""], 3),
        (&["ord", "abandon", ""], 2),
        (&["ord", "cherry-pick", ""], 2),
        (&["ord", "duplicate", ""], 2),
        (&["ord", "undo", "--run", ""], 3),
        (&["ord", "agent", "show", ""], 3),
        (&["ord", "workspace", "forget", ""], 3),
        (&["ord", "workspace", "add", "/tmp/ws", "--revision", ""], 5),
        (&["ord", "config", "get", "log."], 3),
        (&["ord", "config", "set", "log."], 3),
        (&["ord", "config", "unset", "log."], 3),
        (&["ord", "stash", "show", ""], 3),
        (&["ord", "stash", "apply", ""], 3),
        (&["ord", "stash", "pop", ""], 3),
        (&["ord", "stash", "drop", ""], 3),
        (&["ord", "shelve", "show", ""], 3),
        (&["ord", "shelve", "apply", ""], 3),
        (&["ord", "shelve", "pop", ""], 3),
        (&["ord", "shelve", "drop", ""], 3),
        // Mid-line cursor positions (bash/zsh)
        (&["ord", "sw", "main"], 1),
        (&["ord", "branch", "del", "main"], 2),
        // Fallbacks
        (&["ord", "nonexistent", ""], 2),
        (&["ord", "--", "status", ""], 3),
        (&["ord", "-C", "status", ""], 3),
    ];

    for &(words, index) in cases {
        assert_completion_matches_full(&mut full_cmd, words, index, cwd);
    }
}

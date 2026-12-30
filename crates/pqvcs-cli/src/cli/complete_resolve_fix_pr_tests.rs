use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::Path;

use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_test_support::lib_fixture::EnvGuard;
use pqvcs_cli_test_support::TestDir as TempDir;

use super::complete::{complete_conflict_paths_in_dir, complete_fix_tools_in_dir};
use crate::run_in_process;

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

fn complete_fish_in_process(dir: &Path, words: &[&str]) -> Vec<(String, Option<String>)> {
    let mut env = EnvGuard::new();
    env.set("COMPLETE", "fish");
    let mut args: Vec<&str> = Vec::with_capacity(words.len() + 1);
    args.push("--");
    args.extend_from_slice(words);
    let out = run_in_process(dir, &args);
    assert_eq!(
        out.exit_code,
        0,
        "completion for {words:?} failed (exit {}):\nstderr: {}",
        out.exit_code,
        String::from_utf8_lossy(&out.stderr),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| match line.split_once('\t') {
            Some((val, help)) => (val.to_owned(), Some(help.to_owned())),
            None => (line.to_owned(), None),
        })
        .collect()
}

fn create_conflicted_repo(repo_dir: &Path) {
    run_ok(repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("shared.txt"), b"base line\n").unwrap();
    fs::write(repo_dir.join("clean.txt"), b"clean file\n").unwrap();
    run_ok(repo_dir, &["save", "-m", "base commit"]);
    run_ok(repo_dir, &["branch", "create", "branch-a"]);
    run_ok(repo_dir, &["branch", "create", "branch-b"]);
    run_ok(repo_dir, &["tag", "set", "v2.0.0"]);

    run_ok(repo_dir, &["switch", "branch-a"]);
    fs::write(repo_dir.join("shared.txt"), b"branch-a line\n").unwrap();
    run_ok(repo_dir, &["save", "-m", "branch-a edit"]);

    run_ok(repo_dir, &["switch", "branch-b"]);
    fs::write(repo_dir.join("shared.txt"), b"branch-b line\n").unwrap();
    run_ok(repo_dir, &["save", "-m", "branch-b edit"]);

    run_ok(repo_dir, &["switch", "branch-a"]);
    run_ok(repo_dir, &["merge", "branch-b"]);
}

#[test]
fn in_process_completion_returns_live_resolve_fix_pr_and_tag_candidates() {
    let dir = TempDir::new("complete-resolve-fix-pr-tag");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove(AGENT_RUN_VAR);

    create_conflicted_repo(&repo_dir);

    run_ok(
        &repo_dir,
        &["config", "set", "--global", "fix.tool.alpha.command", "cat"],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "fix.tool.alpha.patterns",
            "*.txt",
        ],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "fix.tool.beta.command", "fmt"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "fix.tool.beta.patterns", "*.rs"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "fix.tool.gamma.command", "noop"],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "fix.tool.gamma.patterns",
            "*.md",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "fix.tool.gamma.enabled",
            "false",
        ],
    );

    // 1. `ord resolve` positional paths complete only conflicted working-copy paths.
    for words in [
        &["ord", "resolve", "--show", ""][..],
        &["ord", "resolve", "--take", "ours", ""][..],
        &["ord", "resolve", "--mark-resolved", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands
                .iter()
                .any(|(v, h)| v == "shared.txt" && h.as_deref() == Some("conflicted path")),
            "expected conflicted path `shared.txt` for {words:?}, got {cands:?}"
        );
        assert!(
            !cands.iter().any(|(v, _)| v == "clean.txt"),
            "did not expect non-conflicted `clean.txt` for {words:?}, got {cands:?}"
        );
    }

    // 2. `ord fix` revisions and configured formatter tools.
    for words in [&["ord", "fix", "-s", ""][..], &["ord", "fix", "-r", ""][..]] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "@")
                && cands.iter().any(|(v, _)| v == "branch-a")
                && cands.iter().any(|(v, _)| v == "tag:v2.0.0"),
            "expected revision candidates for {words:?}, got {cands:?}"
        );
    }
    let fix_tools = complete_fish_in_process(&repo_dir, &["ord", "fix", "--tool", ""]);
    let tool_names: Vec<&str> = fix_tools.iter().map(|(v, _)| v.as_str()).collect();
    assert_eq!(tool_names, vec!["alpha", "beta", "gamma"]);
    assert!(fix_tools
        .iter()
        .any(|(v, h)| v == "alpha" && h.as_deref().is_some_and(|s| s.contains("cat"))));
    assert!(fix_tools
        .iter()
        .any(|(v, h)| v == "beta" && h.as_deref().is_some_and(|s| s.contains("fmt"))));
    assert!(fix_tools
        .iter()
        .any(|(v, h)| v == "gamma" && h.as_deref().is_some_and(|s| s.contains("disabled"))));

    // 3. `ord pr` branch and revision completions across all eight subcommands.
    for words in [
        &["ord", "pr", "check", "--head", ""][..],
        &["ord", "pr", "check", "--base", ""][..],
        &["ord", "pr", "list", "--head", ""][..],
        &["ord", "pr", "list", "--base", ""][..],
        &["ord", "pr", "create", "--head", ""][..],
        &["ord", "pr", "create", "--base", ""][..],
        &["ord", "pr", "merge", "--stack", "--base", ""][..],
        &["ord", "pr", "merge", "--stack", "--upto", ""][..],
        &["ord", "pr", "checks", "--stack", "--base", ""][..],
        &["ord", "pr", "edit", "--base", ""][..],
        &["ord", "pr", "status", "--stack", "--base", ""][..],
        &["ord", "pr", "sync", "--base", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "branch-a")
                && cands.iter().any(|(v, _)| v == "branch-b"),
            "expected local branch candidates for {words:?}, got {cands:?}"
        );
    }
    for words in [
        &["ord", "pr", "check", "--against", ""][..],
        &["ord", "pr", "check", "--compare", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "@")
                && cands.iter().any(|(v, _)| v == "branch-a")
                && cands.iter().any(|(v, _)| v == "tag:v2.0.0"),
            "expected revision candidates for {words:?}, got {cands:?}"
        );
    }

    // 4. `ord tag show` and `ord tag verify` complete local tags.
    for words in [
        &["ord", "tag", "show", ""][..],
        &["ord", "tag", "verify", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "v2.0.0"),
            "expected tag candidate `v2.0.0` for {words:?}, got {cands:?}"
        );
    }
}

#[test]
fn conflict_paths_and_fix_tools_completers_respect_lock_contention_and_outside_repo() {
    let dir = TempDir::new("complete-conflict-fix-lock");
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
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove(AGENT_RUN_VAR);

    create_conflicted_repo(&repo_dir);
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "fix.tool.globalfmt.command",
            "cat",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "fix.tool.globalfmt.patterns",
            "*.txt",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "fix.tool.localfmt.command",
            "fmt",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "fix.tool.localfmt.patterns",
            "*.rs",
        ],
    );

    // Outside a repository: conflict paths empty, global fix tools still returned, no files created.
    assert!(complete_conflict_paths_in_dir(&outside_dir, OsStr::new("")).is_empty());
    let outside_tools: Vec<String> = complete_fix_tools_in_dir(&outside_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(outside_tools, vec!["globalfmt".to_owned()]);
    assert_eq!(fs::read_dir(&outside_dir).unwrap().count(), 0);

    // Unlocked repo: conflict path and both global+local fix tools returned.
    let conflicts: Vec<String> = complete_conflict_paths_in_dir(&repo_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(conflicts, vec!["shared.txt".to_owned()]);
    let all_tools: Vec<String> = complete_fix_tools_in_dir(&repo_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        all_tools,
        vec!["globalfmt".to_owned(), "localfmt".to_owned()]
    );

    // Exclusive lock on `.ord/lock` -> conflict paths empty, fix tools fall back to global only.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    assert!(complete_conflict_paths_in_dir(&repo_dir, OsStr::new("")).is_empty());
    let locked_tools: Vec<String> = complete_fix_tools_in_dir(&repo_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(locked_tools, vec!["globalfmt".to_owned()]);
    drop(lock_file);

    // Missing `.ord/lock` -> conflict paths empty, fix tools fall back to global, `.ord/lock` not recreated.
    fs::remove_file(&lock_path).unwrap();
    assert!(complete_conflict_paths_in_dir(&repo_dir, OsStr::new("")).is_empty());
    let unlocked_missing_tools: Vec<String> = complete_fix_tools_in_dir(&repo_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(unlocked_missing_tools, vec!["globalfmt".to_owned()]);
    assert!(!lock_path.exists());
}

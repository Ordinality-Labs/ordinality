use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::path::Path;

use clap::{Command as ClapCommand, CommandFactory};
use clap_complete::engine::ArgValueCompleter;
use pqvcs_cli_agent::commands::agent::{encode_checkpoints, CheckpointEntry};
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};
use pqvcs_cli_test_support::lib_fixture::EnvGuard;
use pqvcs_cli_test_support::TestDir as TempDir;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;

use super::complete::{
    build_completion_command, classify_completion_scope, complete_checkpoints_in_dir,
    complete_op_ranges_in_dir, complete_op_types, complete_ops_in_dir, complete_runs_in_dir,
};
use super::{build_cli_command, Cli};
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

fn write_test_checkpoints(
    repo_dir: &Path,
    run_hex: &str,
    entries: &[(&str, Option<&str>, u64, &ObjectId, &ObjectId)],
) {
    let entries: Vec<CheckpointEntry> = entries
        .iter()
        .map(
            |&(name, message, created_at, op_id, view_id)| CheckpointEntry {
                name: name.to_owned(),
                message: message.map(str::to_owned),
                created_at,
                op_id: op_id.clone(),
                view_id: view_id.clone(),
            },
        )
        .collect();
    let bytes = encode_checkpoints(&entries).unwrap();
    let run_dir = repo_dir.join(".ord").join("runs").join(run_hex);
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(run_dir.join("checkpoints"), &bytes).unwrap();
}

fn run_noop_agent(repo_dir: &Path) {
    #[cfg(windows)]
    run_ok(repo_dir, &["agent", "--", "cmd", "/C", "exit", "0"]);
    #[cfg(not(windows))]
    run_ok(repo_dir, &["agent", "--", "true"]);
}

#[test]
fn all_expanded_completers_are_attached_in_full_and_scoped_trees() {
    let full = build_cli_command();
    let expected: &[(&[&str], &str)] = &[
        (&["undo"], "op"),
        (&["log"], "op_type"),
        (&["op", "log"], "op_type"),
        (&["op", "show"], "op"),
        (&["op", "diff"], "from"),
        (&["op", "diff"], "to"),
        (&["op", "restore"], "op"),
        (&["op", "abandon"], "range"),
        (&["agent", "watch"], "runs"),
        (&["agent", "review"], "run"),
        (&["agent", "close"], "run"),
        (&["agent", "compare"], "runs"),
        (&["agent", "promote"], "run"),
        (&["agent", "promote"], "discard"),
        (&["agent", "rollback"], "run"),
        (&["agent", "rollback"], "name"),
        (&["agent", "checkpoint", "list"], "run"),
        (&["agent", "checkpoint", "show"], "run"),
        (&["agent", "checkpoint", "show"], "name"),
        (&["agent", "checkpoint", "diff"], "run"),
        (&["agent", "checkpoint", "diff"], "from"),
        (&["agent", "checkpoint", "diff"], "to"),
        (&["blame"], "revision"),
        (&["blame"], "ignore_revs"),
        (&["file", "annotate"], "revision"),
        (&["file", "annotate"], "ignore_revs"),
        (&["file", "show"], "revision"),
        (&["file", "list"], "revision"),
        (&["file", "search"], "revision"),
        (&["restore"], "from"),
        (&["resolve"], "revision"),
        (&["resolve"], "paths"),
        (&["fix"], "source"),
        (&["fix"], "revset"),
        (&["fix"], "tool"),
        (&["tag", "show"], "name"),
        (&["tag", "verify"], "name"),
        (&["branch", "rename"], "first"),
        (&["branch", "track"], "branch"),
        (&["branch", "untrack"], "branch"),
        (&["pr", "check"], "head"),
        (&["pr", "check"], "base"),
        (&["pr", "check"], "against"),
        (&["pr", "check"], "compare"),
        (&["pr", "list"], "head"),
        (&["pr", "list"], "base"),
        (&["pr", "create"], "head"),
        (&["pr", "create"], "base"),
        (&["pr", "merge"], "base"),
        (&["pr", "merge"], "upto"),
        (&["pr", "checks"], "base"),
        (&["pr", "edit"], "base"),
        (&["pr", "status"], "base"),
        (&["pr", "sync"], "base"),
        (&["range-diff"], "revision"),
        (&["range-diff"], "specs"),
        (&["bisect", "start"], "bad"),
        (&["bisect", "start"], "good"),
        (&["bisect", "good"], "revision"),
        (&["bisect", "bad"], "revision"),
        (&["bisect", "skip"], "revisions"),
        (&["absorb"], "from"),
        (&["absorb"], "into"),
        (&["save"], "fixup"),
        (&["save"], "squash"),
        (&["provenance"], "revset"),
        (&["who"], "revision"),
        (&["archive"], "rev"),
        (&["workspace", "root"], "name"),
        (&["workspace", "rename"], "old_name"),
        (&["workspace", "remove"], "name"),
        (&["rehearse", "inventory"], "candidates"),
        (&["rehearse", "pairs"], "candidates"),
        (&["rehearse", "pairs"], "base"),
        (&["rehearse", "plan"], "candidates"),
        (&["rehearse", "plan"], "base"),
        (&["rehearse", "package"], "candidate"),
        (&["rehearse", "package"], "base"),
    ];

    for &(path, arg_id) in expected {
        assert_has_completer(&full, path, arg_id);

        let mut raw = vec![
            OsString::from("ord"),
            OsString::from("--"),
            OsString::from("ord"),
        ];
        raw.extend(path.iter().map(OsString::from));
        raw.push(OsString::new());
        let scope = classify_completion_scope(&raw, OsStr::new("fish"), None);
        let scoped = build_completion_command(scope);
        assert_has_completer(&scoped, path, arg_id);
    }
    assert_has_completer(&full, &["op", "log"], "op_type");
    full.debug_assert();
}

#[test]
fn op_type_completer_offers_canonical_types_for_op_log_and_log() {
    let dir = TempDir::new("complete-op-types");

    // Direct completer works outside a repository and normalizes separators.
    let all: Vec<String> = complete_op_types(OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert!(all.contains(&"save".to_owned()), "{all:?}");
    assert!(all.contains(&"rebase".to_owned()), "{all:?}");
    assert!(all.contains(&"op restore".to_owned()), "{all:?}");
    assert!(all.contains(&"run start".to_owned()), "{all:?}");

    let filtered: Vec<String> = complete_op_types(OsStr::new("op-"))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert_eq!(filtered, vec!["op restore".to_owned()]);

    // In-process fish completion for `ord op log --op-type` and `ord log --ops --op-type`.
    let op_log_cands =
        complete_fish_in_process(dir.path(), &["ord", "op", "log", "--op-type", "re"]);
    let op_log_vals: Vec<&str> = op_log_cands.iter().map(|(v, _)| v.as_str()).collect();
    assert!(op_log_vals.contains(&"rebase"), "{op_log_vals:?}");
    assert!(op_log_vals.contains(&"restore"), "{op_log_vals:?}");
    assert!(op_log_vals.contains(&"rescue"), "{op_log_vals:?}");

    let log_cands =
        complete_fish_in_process(dir.path(), &["ord", "log", "--ops", "--op-type", "sa"]);
    let log_vals: Vec<&str> = log_cands.iter().map(|(v, _)| v.as_str()).collect();
    assert!(log_vals.contains(&"save"), "{log_vals:?}");
}

#[test]
fn in_process_completion_returns_live_ops_runs_checkpoints_revisions_and_workspaces() {
    let dir = TempDir::new("complete-expanded-live");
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
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove(AGENT_RUN_VAR);

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("hello.txt"), b"hello world\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "initial commit"]);
    run_ok(&repo_dir, &["branch", "create", "feature/complete"]);
    run_ok(&repo_dir, &["tag", "set", "v2.0.0"]);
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

    // Record two real agent runs and attach distinct local checkpoints.
    run_noop_agent(&repo_dir);
    run_noop_agent(&repo_dir);

    let (repo, lock_status) = Repo::open_read_only_nonblocking(&repo_dir).unwrap();
    assert_eq!(lock_status, LockProbeStatus::Available);
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let run_starts: Vec<_> = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
        .collect();
    assert_eq!(run_starts.len(), 2, "expected two recorded agent runs");
    let run1_hex = hex::encode(run_starts[0].run.as_deref().unwrap());
    let run2_hex = hex::encode(run_starts[1].run.as_deref().unwrap());
    let run1_prefix = run1_hex[..8].to_owned();
    let run2_prefix = run2_hex[..8].to_owned();
    let latest_op_prefix = hex::encode(idx.ops().last().unwrap().op_id.digest())[..12].to_owned();

    write_test_checkpoints(
        &repo_dir,
        &run1_hex,
        &[(
            "cp-first-run",
            Some("before edit"),
            1_700_000_000_000,
            &run_starts[0].op_id,
            &run_starts[0].output_view,
        )],
    );
    write_test_checkpoints(
        &repo_dir,
        &run2_hex,
        &[(
            "cp-second-run",
            Some("after tests"),
            1_700_000_005_000,
            &run_starts[1].op_id,
            &run_starts[1].output_view,
        )],
    );
    drop(idx);
    drop(repo);

    // 1. Operation-ID completer via in-process completion engine.
    for words in [
        &["ord", "op", "show", ""][..],
        &["ord", "op", "diff", "--from", ""][..],
        &["ord", "op", "diff", "--from", "@", "--to", ""][..],
        &["ord", "op", "restore", ""][..],
        &["ord", "op", "abandon", ""][..],
        &["ord", "undo", "--op", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, h)| v == "@" && h.is_some()),
            "expected `@` candidate with help for {words:?}, got {cands:?}"
        );
        assert!(
            cands
                .iter()
                .any(|(v, h)| v == &latest_op_prefix && h.as_deref().is_some_and(|s| !s.is_empty())),
            "expected latest Op_ID prefix `{latest_op_prefix}` with op type help for {words:?}, got {cands:?}"
        );
    }

    // 1b. `ord op abandon` preserves `..` and `..=` range prefixes.
    for prefix in ["..", "..="] {
        let cands = complete_fish_in_process(&repo_dir, &["ord", "op", "abandon", prefix]);
        let expected_at = format!("{prefix}@");
        let expected_op = format!("{prefix}{latest_op_prefix}");
        assert!(
            cands.iter().any(|(v, h)| v == &expected_at && h.is_some()),
            "expected `{expected_at}` for `op abandon {prefix}`, got {cands:?}"
        );
        assert!(
            cands.iter().any(|(v, h)| v == &expected_op && h.is_some()),
            "expected `{expected_op}` for `op abandon {prefix}`, got {cands:?}"
        );

        let partial = format!("{prefix}{}", &latest_op_prefix[..4]);
        let partial_cands =
            complete_fish_in_process(&repo_dir, &["ord", "op", "abandon", &partial]);
        assert!(
            partial_cands.iter().any(|(v, _)| v == &expected_op),
            "expected `{expected_op}` for `op abandon {partial}`, got {partial_cands:?}"
        );
    }

    // 1c. `ord branch rename` completes local branch names for `first`.
    let rename_cands = complete_fish_in_process(&repo_dir, &["ord", "branch", "rename", "fe"]);
    assert!(
        rename_cands
            .iter()
            .any(|(v, h)| v == "feature/complete" && h.is_some()),
        "expected `feature/complete` for `branch rename fe`, got {rename_cands:?}"
    );

    // 2. Agent run completer across all newly wired agent subcommands.
    for words in [
        &["ord", "agent", "watch", ""][..],
        &["ord", "agent", "review", ""][..],
        &["ord", "agent", "close", ""][..],
        &["ord", "agent", "checkpoint", "list", "--run", ""][..],
        &["ord", "agent", "rollback", "--run", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == &run1_prefix)
                && cands.iter().any(|(v, _)| v == &run2_prefix),
            "expected run prefixes `{run1_prefix}` and `{run2_prefix}` for {words:?}, got {cands:?}"
        );
    }

    // 3. Agent rollback checkpoint completion: falls back to deduplicated recent runs when
    // ORD_AGENT_RUN is unset, and narrows to the active run when ORD_AGENT_RUN is set.
    let rollback_cands = complete_fish_in_process(&repo_dir, &["ord", "agent", "rollback", ""]);
    assert!(
        rollback_cands.iter().any(|(v, h)| {
            v == "cp-first-run" && h.as_deref().is_some_and(|s| s.contains("before edit"))
        }),
        "expected `cp-first-run` candidate, got {rollback_cands:?}"
    );
    assert!(
        rollback_cands.iter().any(|(v, h)| {
            v == "cp-second-run" && h.as_deref().is_some_and(|s| s.contains("after tests"))
        }),
        "expected `cp-second-run` candidate, got {rollback_cands:?}"
    );

    {
        let mut active_env = EnvGuard::new();
        active_env.set(AGENT_RUN_VAR, &run1_hex);
        let active_cands =
            complete_fish_in_process(&repo_dir, &["ord", "agent", "rollback", "cp-"]);
        let names: Vec<&str> = active_cands.iter().map(|(v, _)| v.as_str()).collect();
        assert_eq!(
            names,
            vec!["cp-first-run"],
            "active ORD_AGENT_RUN should scope checkpoint completion to that run"
        );
    }

    // 4. Revision completion across all newly wired commands.
    for words in [
        &["ord", "blame", "-r", ""][..],
        &["ord", "blame", "--ignore-rev", ""][..],
        &["ord", "file", "annotate", "-r", ""][..],
        &["ord", "file", "annotate", "--ignore-rev", ""][..],
        &["ord", "file", "show", "-r", ""][..],
        &["ord", "file", "list", "-r", ""][..],
        &["ord", "file", "search", "-r", ""][..],
        &["ord", "restore", "--from", ""][..],
        &["ord", "resolve", "-r", ""][..],
        &["ord", "range-diff", "-r", ""][..],
        &["ord", "range-diff", ""][..],
        &["ord", "bisect", "start", "--good", ""][..],
        &["ord", "bisect", "start", "--bad", ""][..],
        &["ord", "bisect", "good", ""][..],
        &["ord", "bisect", "bad", ""][..],
        &["ord", "bisect", "skip", ""][..],
        &["ord", "absorb", "--from", ""][..],
        &["ord", "absorb", "--into", ""][..],
        &["ord", "save", "--fixup", ""][..],
        &["ord", "save", "--squash", ""][..],
        &["ord", "provenance", ""][..],
        &["ord", "who", "-r", ""][..],
        &["ord", "rehearse", "inventory", "--candidate", ""][..],
        &["ord", "rehearse", "pairs", "--base", ""][..],
        &["ord", "rehearse", "pairs", "--candidate", ""][..],
        &["ord", "rehearse", "plan", "--base", ""][..],
        &["ord", "rehearse", "plan", "--candidate", ""][..],
        &["ord", "rehearse", "package", "--base", ""][..],
        &["ord", "rehearse", "package", "--candidate", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "@")
                && cands.iter().any(|(v, _)| v == "feature/complete")
                && cands.iter().any(|(v, _)| v == "tag:v2.0.0"),
            "expected live revision candidates for {words:?}, got {cands:?}"
        );
    }

    // 5. Workspace completion across root, rename, and remove.
    for words in [
        &["ord", "workspace", "root", ""][..],
        &["ord", "workspace", "rename", ""][..],
        &["ord", "workspace", "remove", ""][..],
    ] {
        let cands = complete_fish_in_process(&repo_dir, words);
        assert!(
            cands.iter().any(|(v, _)| v == "review-ws"),
            "expected workspace candidate `review-ws` for {words:?}, got {cands:?}"
        );
    }
}

#[test]
fn ops_and_checkpoints_completers_respect_lock_contention_and_outside_repo() {
    let outside = TempDir::new("complete-ops-cp-outside");
    assert!(complete_ops_in_dir(outside.path(), OsStr::new("")).is_empty());
    assert!(complete_op_ranges_in_dir(outside.path(), OsStr::new("..")).is_empty());
    assert!(complete_op_ranges_in_dir(outside.path(), OsStr::new("..=")).is_empty());
    assert!(complete_checkpoints_in_dir(outside.path(), OsStr::new("")).is_empty());
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);

    let dir = TempDir::new("complete-ops-cp-lock");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("XDG_CONFIG_HOME", home_dir.join(".config"));
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove(AGENT_RUN_VAR);

    run_ok(&repo_dir, &["init", "--no-git"]);
    run_noop_agent(&repo_dir);

    let (repo, lock_status) = Repo::open_read_only_nonblocking(&repo_dir).unwrap();
    assert_eq!(lock_status, LockProbeStatus::Available);
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let run_start = idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let run_hex = hex::encode(run_start.run.as_deref().unwrap());
    write_test_checkpoints(
        &repo_dir,
        &run_hex,
        &[(
            "cp-lock-test",
            Some("checkpoint note"),
            1_700_000_000_000,
            &run_start.op_id,
            &run_start.output_view,
        )],
    );
    drop(idx);
    drop(repo);

    // Sanity check: unlocked repo yields candidates.
    assert!(!complete_ops_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!complete_checkpoints_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!complete_runs_in_dir(&repo_dir, OsStr::new("")).is_empty());

    // Exclusive lock on `.ord/lock` -> immediate empty return without blocking.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    assert!(complete_ops_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_op_ranges_in_dir(&repo_dir, OsStr::new("..")).is_empty());
    assert!(complete_op_ranges_in_dir(&repo_dir, OsStr::new("..=")).is_empty());
    assert!(complete_checkpoints_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_runs_in_dir(&repo_dir, OsStr::new("")).is_empty());
    drop(lock_file);

    // Missing `.ord/lock` -> empty return without recreating `.ord/lock`.
    fs::remove_file(&lock_path).unwrap();
    assert!(complete_ops_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(complete_checkpoints_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!lock_path.exists());
}

/// Explicit allowlist of CLI arguments with domain value names (`REV`, `REVSET`,
/// `OLD_REVSET`, `BRANCH`, `OP`, `OP1`, `OP2`, or `--run` `PREFIX`) that
/// intentionally do not have an `ArgValueCompleter` attached yet.
const UNWIRED_DOMAIN_ARG_ALLOWLIST: &[(&str, &str)] = &[
    ("bundle create", "revset"),
    ("bundle import", "revision"),
    ("clone", "branch"),
    ("git clone", "branch"),
    ("git pull", "branch"),
    ("pull", "branch"),
];

fn is_audited_domain_arg(arg: &clap::Arg) -> Option<&'static str> {
    let value_names = arg.get_value_names()?;
    for name in value_names {
        let label = name.as_str();
        if matches!(
            label,
            "REV" | "REVSET" | "OLD_REVSET" | "BRANCH" | "OP" | "OP1" | "OP2"
        ) {
            return match label {
                "REV" => Some("REV"),
                "REVSET" => Some("REVSET"),
                "OLD_REVSET" => Some("OLD_REVSET"),
                "BRANCH" => Some("BRANCH"),
                "OP" => Some("OP"),
                "OP1" => Some("OP1"),
                "OP2" => Some("OP2"),
                _ => None,
            };
        }
        if label == "PREFIX" && (arg.get_long() == Some("run") || arg.get_id() == "run") {
            return Some("PREFIX");
        }
    }
    None
}

fn collect_domain_args(
    cmd: &ClapCommand,
    path: &mut Vec<String>,
    missing: &mut Vec<(String, String, &'static str)>,
    seen_allowlisted: &mut BTreeSet<(String, String)>,
    stale_allowlisted: &mut Vec<(String, String)>,
) {
    let allowlist: BTreeSet<(&str, &str)> = UNWIRED_DOMAIN_ARG_ALLOWLIST.iter().copied().collect();
    if !path.is_empty() {
        let cmd_path = path.join(" ");
        for arg in cmd.get_arguments() {
            if arg.is_global_set() {
                continue;
            }
            let Some(domain) = is_audited_domain_arg(arg) else {
                continue;
            };
            let arg_id = arg.get_id().as_str();
            let has_completer = arg.get::<ArgValueCompleter>().is_some();
            let is_allowlisted = allowlist.contains(&(cmd_path.as_str(), arg_id));
            if is_allowlisted {
                seen_allowlisted.insert((cmd_path.clone(), arg_id.to_owned()));
                if has_completer {
                    stale_allowlisted.push((cmd_path.clone(), arg_id.to_owned()));
                }
            } else if !has_completer {
                missing.push((cmd_path.clone(), arg_id.to_owned(), domain));
            }
        }
    }
    for sub in cmd.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        path.push(sub.get_name().to_owned());
        collect_domain_args(sub, path, missing, seen_allowlisted, stale_allowlisted);
        path.pop();
    }
}

fn audit_cli_completer_coverage(
    cmd: &ClapCommand,
) -> (Vec<(String, String, &'static str)>, Vec<String>) {
    let mut path = Vec::new();
    let mut missing = Vec::new();
    let mut seen_allowlisted = BTreeSet::new();
    let mut stale_allowlisted = Vec::new();
    collect_domain_args(
        cmd,
        &mut path,
        &mut missing,
        &mut seen_allowlisted,
        &mut stale_allowlisted,
    );

    let mut allowlist_errors = Vec::new();
    for (cmd_path, arg_id) in stale_allowlisted {
        allowlist_errors.push(format!(
            "allowlisted `{cmd_path}` arg `{arg_id}` now has a completer; remove it from UNWIRED_DOMAIN_ARG_ALLOWLIST"
        ));
    }
    for &(cmd_path, arg_id) in UNWIRED_DOMAIN_ARG_ALLOWLIST {
        if !seen_allowlisted.contains(&(cmd_path.to_owned(), arg_id.to_owned())) {
            allowlist_errors.push(format!(
                "allowlist entry (`{cmd_path}`, `{arg_id}`) did not match any audited domain argument"
            ));
        }
    }
    (missing, allowlist_errors)
}

#[test]
fn cli_domain_arguments_completer_coverage_audit() {
    let cmd = build_cli_command();
    let (missing, allowlist_errors) = audit_cli_completer_coverage(&cmd);
    assert!(
        missing.is_empty(),
        "domain CLI arguments missing ArgValueCompleter (wire in attach_completers or add to UNWIRED_DOMAIN_ARG_ALLOWLIST): {missing:?}"
    );
    assert!(
        allowlist_errors.is_empty(),
        "stale UNWIRED_DOMAIN_ARG_ALLOWLIST entries: {allowlist_errors:?}"
    );
}

#[test]
fn cli_coverage_audit_detects_missing_completer_binding() {
    // Without `attach_completers`, every covered command's domain args are flagged.
    let raw = Cli::command();
    let (missing_raw, _) = audit_cli_completer_coverage(&raw);
    assert!(
        missing_raw
            .iter()
            .any(|(cmd_path, arg_id, domain)| cmd_path == "op show"
                && arg_id == "op"
                && *domain == "OP"),
        "expected audit to report unwired `op show` arg `op`, got {missing_raw:?}"
    );
    assert!(
        missing_raw
            .iter()
            .any(|(cmd_path, arg_id, domain)| cmd_path == "agent rollback"
                && arg_id == "run"
                && *domain == "PREFIX"),
        "expected audit to report unwired `agent rollback` arg `run`, got {missing_raw:?}"
    );

    // Removing a single completer binding from an otherwise-covered `build_cli_command()`
    // causes the audit to report only that uncovered argument.
    let stripped = build_cli_command().mut_subcommands(|sub| {
        if sub.get_name() == "provenance" {
            sub.mut_args(|arg| {
                if arg.get_id() == "revset" {
                    clap::Arg::new("revset").value_name("REVSET")
                } else {
                    arg
                }
            })
        } else {
            sub
        }
    });
    let (missing_one, allowlist_errors) = audit_cli_completer_coverage(&stripped);
    assert!(allowlist_errors.is_empty());
    assert_eq!(
        missing_one,
        vec![("provenance".to_owned(), "revset".to_owned(), "REVSET")]
    );
}

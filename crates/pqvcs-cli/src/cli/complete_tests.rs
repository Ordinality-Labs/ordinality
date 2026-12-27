use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::Path;

use clap_complete::engine::ArgValueCompleter;
use pqvcs_cli_test_support::lib_fixture::EnvGuard;
use pqvcs_cli_test_support::TestDir as TempDir;

use super::build_cli_command;
use super::complete::{
    complete_branches_in_dir, complete_config_keys, complete_revisions_in_dir,
    complete_tags_in_dir, complete_workspaces_in_dir,
};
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
    assert!(complete_workspaces_in_dir(dir.path(), OsStr::new("")).is_empty());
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
    assert!(complete_workspaces_in_dir(&repo_dir, OsStr::new("")).is_empty());
    drop(lock_file);

    // Missing lock file returns empty cleanly without recreating `.ord/lock`.
    fs::remove_file(&lock_path).unwrap();
    assert!(complete_branches_in_dir(&repo_dir, OsStr::new("")).is_empty());
    assert!(!lock_path.exists());
}

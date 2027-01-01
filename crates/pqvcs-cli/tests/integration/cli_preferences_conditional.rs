//! CLI integration tests for conditional preference scopes
//! (`[when.path "..."]`, `[when.remote "..."]`) and per-scope `key.dir`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::process::Command;

use pqvcs_cli_test_support::{binary, stderr, stdout, OrdHarness, TestDir};

#[test]
fn cli_config_crud_for_when_path_and_when_remote_outside_repo_and_json() {
    let ord = OrdHarness::shared("prefs-cond-crud");
    let outside = TestDir::new("prefs-cond-outside");

    // Set inside a [when.path] block outside any repository.
    let set_path = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "set",
            "--when-path",
            "~/work/",
            "user.name",
            "Work Alice",
        ],
    );
    assert_eq!(set_path.status.code(), Some(0), "{}", stderr(&set_path));
    assert_eq!(stdout(&set_path), "user.name = Work Alice\n");

    // Set inside a [when.remote] block with --json.
    let set_remote = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "set",
            "--when-remote",
            "git@github.com:acme/*",
            "user.email",
            "alice@acme.example",
            "--json",
        ],
    );
    assert_eq!(set_remote.status.code(), Some(0), "{}", stderr(&set_remote));
    assert_eq!(
        stdout(&set_remote),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config set\",\"ok\":true,\"data\":{\"key\":\"user.email\",\"value\":\"alice@acme.example\",\"mutable\":true,\"scope\":\"conditional\",\"when_remote\":\"git@github.com:acme/*\"}}\n"
    );

    // Get scoped key with --when-path --json.
    let get_path = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "get",
            "--when-path",
            "~/work/",
            "user.name",
            "--json",
        ],
    );
    assert_eq!(get_path.status.code(), Some(0), "{}", stderr(&get_path));
    assert_eq!(
        stdout(&get_path),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"user.name\",\"value\":\"Work Alice\",\"mutable\":true,\"scope\":\"conditional\",\"when_path\":\"~/work/\"}}\n"
    );

    // List scoped block in human and JSON modes.
    let list_path =
        ord.run_in_process_in(outside.path(), ["config", "list", "--when-path", "~/work/"]);
    assert_eq!(list_path.status.code(), Some(0), "{}", stderr(&list_path));
    assert_eq!(stdout(&list_path), "user.name = Work Alice\n");

    let list_remote_json = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "list",
            "--when-remote",
            "git@github.com:acme/*",
            "--json",
        ],
    );
    assert_eq!(
        list_remote_json.status.code(),
        Some(0),
        "{}",
        stderr(&list_remote_json)
    );
    assert!(
        stdout(&list_remote_json).contains(
            "{\"key\":\"user.email\",\"value\":\"alice@acme.example\",\"mutable\":true,\"scope\":\"conditional\",\"when_remote\":\"git@github.com:acme/*\"}"
        ),
        "unexpected list json: {}",
        stdout(&list_remote_json)
    );

    // Unset from conditional block.
    let unset_path = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "unset",
            "--when-path",
            "~/work/",
            "user.name",
            "--json",
        ],
    );
    assert_eq!(unset_path.status.code(), Some(0), "{}", stderr(&unset_path));
    assert_eq!(
        stdout(&unset_path),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config unset\",\"ok\":true,\"data\":{\"key\":\"user.name\",\"value\":null,\"mutable\":true,\"scope\":\"conditional\",\"when_path\":\"~/work/\"}}\n"
    );

    // Storage config keys are rejected in conditional scope.
    let bad_storage = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "set",
            "--when-path",
            "~/work/",
            "max_new_file_size",
            "1024",
        ],
    );
    assert_ne!(bad_storage.status.code(), Some(0));

    // --local conflicts with --when-path and --when-remote.
    let bad_conflict = ord.run_in_process_in(
        outside.path(),
        [
            "config",
            "set",
            "--local",
            "--when-path",
            "~/work/",
            "user.name",
            "Nope",
        ],
    );
    assert_ne!(bad_conflict.status.code(), Some(0));
}

#[test]
fn end_to_end_when_path_inherits_identity_deny_paths_and_key_dir_without_local_prefs() {
    let root = TestDir::new("prefs-cond-e2e");
    let home = root.path().join("home");
    let cfg_home = root.path().join("cfg");
    let work_repo = home.join("work").join("repo-a");
    let workshop_repo = home.join("workshop").join("repo-b");
    let work_keys = home.join("work-keys");
    let default_keys = home.join("default-keys");

    for dir in [&work_repo, &workshop_repo, &cfg_home] {
        fs::create_dir_all(dir).unwrap();
    }

    fs::write(
        cfg_home.join("preferences"),
        concat!(
            "user.name = Personal Alice\n",
            "user.email = alice@personal.example\n",
            "agent.deny_paths = .env\n",
            "key.dir = ~/default-keys\n",
            "\n",
            "[when.path \"~/work/\"]\n",
            "user.name = Work Alice\n",
            "user.email = alice@work.example\n",
            "agent.deny_paths = secrets/**\n",
            "key.dir = ~/work-keys\n",
        ),
    )
    .unwrap();

    let run_ord = |cwd: &std::path::Path, args: &[&str]| {
        Command::new(binary())
            .current_dir(cwd)
            .args(args)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("ORD_CONFIG_HOME", &cfg_home)
            .env_remove("ORD_KEY_DIR")
            .env_remove("PQVCS_KEY_DIR")
            .output()
            .unwrap()
    };

    // Init repo inside ~/work/repo-a WITHOUT ORD_KEY_DIR or local preferences:
    // key.dir from [when.path "~/work/"] should create/use ~/work-keys!
    let init_work = run_ord(&work_repo, &["init"]);
    assert_eq!(init_work.status.code(), Some(0), "{}", stderr(&init_work));
    assert!(
        work_keys.is_dir(),
        "expected conditional key.dir ~/work-keys to be created during ord init"
    );
    assert!(
        !default_keys.exists(),
        "global key.dir ~/default-keys should not have been used for ~/work/repo-a"
    );
    assert!(
        !work_repo.join(".ord").join("preferences").exists(),
        "no local preferences file should be needed"
    );

    // Conditional provenance reported in config get --json.
    let get_name = run_ord(&work_repo, &["config", "get", "user.name", "--json"]);
    assert_eq!(get_name.status.code(), Some(0), "{}", stderr(&get_name));
    assert_eq!(
        stdout(&get_name),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"user.name\",\"value\":\"Work Alice\",\"mutable\":true,\"scope\":\"conditional\",\"when_path\":\"~/work/\"}}\n"
    );

    // Conditional provenance reported in config list human output.
    let list_human = run_ord(&work_repo, &["config", "list"]);
    assert_eq!(list_human.status.code(), Some(0), "{}", stderr(&list_human));
    assert!(
        stdout(&list_human).contains("user.name = Work Alice [when.path \"~/work/\"]"),
        "expected conditional provenance in config list:\n{}",
        stdout(&list_human)
    );

    // Additive deny_paths merges global + conditional.
    let get_deny = run_ord(&work_repo, &["config", "get", "agent.deny_paths"]);
    assert_eq!(get_deny.status.code(), Some(0), "{}", stderr(&get_deny));
    assert_eq!(stdout(&get_deny), ".env,secrets/**\n");

    // Sibling directory ~/workshop/repo-b does NOT match ~/work/ and uses global prefs + default-keys.
    let init_workshop = run_ord(&workshop_repo, &["init"]);
    assert_eq!(
        init_workshop.status.code(),
        Some(0),
        "{}",
        stderr(&init_workshop)
    );
    assert!(default_keys.is_dir());
    let get_workshop_name = run_ord(&workshop_repo, &["config", "get", "user.name", "--json"]);
    assert_eq!(
        get_workshop_name.status.code(),
        Some(0),
        "{}",
        stderr(&get_workshop_name)
    );
    assert_eq!(
        stdout(&get_workshop_name),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"user.name\",\"value\":\"Personal Alice\",\"mutable\":true,\"scope\":\"global\"}}\n"
    );
}

#[test]
fn end_to_end_when_remote_matches_colocated_git_config_and_local_rejects_when() {
    let ord = OrdHarness::shared("prefs-cond-remote");
    let repo = ord.work();

    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Create a .git/config with an acme remote URL (no git binary needed).
    let git_dir = repo.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:acme/backend.git\n",
    )
    .unwrap();

    let set_global = ord.run_in_process([
        "config",
        "set",
        "--global",
        "user.email",
        "default@example.com",
    ]);
    assert_eq!(set_global.status.code(), Some(0), "{}", stderr(&set_global));

    let set_remote = ord.run_in_process([
        "config",
        "set",
        "--when-remote",
        "git@github.com:acme/*",
        "user.email",
        "acme-bot@acme.example",
    ]);
    assert_eq!(set_remote.status.code(), Some(0), "{}", stderr(&set_remote));

    // Remove any local user.email seeded from host git config during `ord init`.
    let unset_local = ord.run_in_process(["config", "unset", "--local", "user.email"]);
    assert_eq!(
        unset_local.status.code(),
        Some(0),
        "{}",
        stderr(&unset_local)
    );

    let get_email = ord.run_in_process(["config", "get", "user.email", "--json"]);
    assert_eq!(get_email.status.code(), Some(0), "{}", stderr(&get_email));
    assert_eq!(
        stdout(&get_email),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"user.email\",\"value\":\"acme-bot@acme.example\",\"mutable\":true,\"scope\":\"conditional\",\"when_remote\":\"git@github.com:acme/*\"}}\n"
    );

    // Repository-local .ord/preferences MUST reject [when.*] sections.
    fs::write(
        repo.join(".ord").join("preferences"),
        "[when.path \"/tmp\"]\nuser.name = Bad Local\n",
    )
    .unwrap();
    let bad_local = ord.run_in_process(["config", "list", "--local"]);
    assert_ne!(bad_local.status.code(), Some(0));
    assert!(
        stderr(&bad_local)
            .contains("conditional [when.*] sections are only allowed in global prefs"),
        "unexpected stderr: {}",
        stderr(&bad_local)
    );
}

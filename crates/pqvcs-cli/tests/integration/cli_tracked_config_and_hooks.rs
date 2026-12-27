//! Integration tests for tracked `.ordconfig` preferences and `.ordhooks/*`
//! native lifecycle hooks across `ord config --tracked`, `ord agent policy`,
//! `ord agent`, `ord save`, `ord init`, and `ord git clone`.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stderr, stdout, write_work as write,
    OrdHarness,
};

fn write_executable_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn hook_ext() -> &'static str {
    #[cfg(windows)]
    {
        ".cmd"
    }
    #[cfg(not(windows))]
    {
        ""
    }
}

#[test]
fn tracked_ordconfig_cli_crud_validation_and_agent_policy() {
    let ord = OrdHarness::shared("tracked-ordconfig-cli");
    init_repo(&ord);

    // `ord config path --tracked` points to <repo_root>/.ordconfig.
    let path_out = ok(ord.run(["config", "path", "--tracked"]));
    let expected_path = ord.work().join(".ordconfig");
    assert_eq!(
        stdout(&path_out).trim(),
        expected_path.display().to_string()
    );

    let path_json = ok(ord.run(["--json", "config", "path", "--tracked"]));
    let path_json_str = stdout(&path_json);
    assert!(
        path_json_str.contains("\"scope\":\"tracked\""),
        "{path_json_str}"
    );

    // `ord config set --tracked` writes safe declarative keys to .ordconfig.
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.default_name",
        "team-bot",
    ]));
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.deny_paths",
        ".github/**,Cargo.lock",
    ]));
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.profile.ci.name",
        "ci-runner",
    ]));
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.profile.ci.deny_paths",
        "secrets/**",
    ]));
    ok(ord.run(["config", "set", "--tracked", "revset-alias.latest", "@"]));
    assert!(expected_path.is_file());

    // `ord config get --tracked` and `ord config list --tracked` (text + JSON).
    let get_out = ok(ord.run(["config", "get", "--tracked", "agent.default_name"]));
    assert_eq!(stdout(&get_out).trim(), "team-bot");

    let get_json = ok(ord.run(["--json", "config", "get", "agent.default_name"]));
    assert!(
        stdout(&get_json).contains("\"scope\":\"tracked\""),
        "{}",
        stdout(&get_json)
    );

    let list_json = ok(ord.run(["--json", "config", "list", "--tracked"]));
    let list_json_str = stdout(&list_json);
    assert!(
        list_json_str.contains("\"scope\":\"tracked\""),
        "{list_json_str}"
    );
    assert!(
        list_json_str.contains("agent.deny_paths"),
        "{list_json_str}"
    );

    // Disallowed execution-capable and identity keys are rejected with an actionable diagnostic.
    for (key, val) in [
        ("core.editor", "vim"),
        ("merge.tool", "meld"),
        ("merge.tool_cmd", "meld $LOCAL $REMOTE"),
        ("user.name", "Spoofed"),
        ("user.email", "spoof@example.com"),
        ("alias.st", "status"),
    ] {
        let bad = ord.run(["config", "set", "--tracked", key, val]);
        assert!(
            !bad.status.success(),
            "expected {key} to be rejected in --tracked"
        );
        let err = stderr(&bad);
        assert!(
            err.contains(".ordconfig"),
            "expected actionable .ordconfig error for {key}, got: {err}"
        );
    }

    // `ord agent policy` and `ord agent policy --json` show `tracked` and `profile:ci (tracked)`.
    let policy_text = stdout(&ok(ord.run(["agent", "policy", "--profile", "ci"])));
    assert!(
        policy_text.contains("profile:ci (tracked)"),
        "{policy_text}"
    );
    assert!(
        policy_text.contains(".github/** (tracked)"),
        "{policy_text}"
    );
    assert!(
        policy_text.contains("secrets/** (profile:ci (tracked))"),
        "{policy_text}"
    );

    let policy_json = stdout(&ok(ord.run([
        "--json",
        "agent",
        "policy",
        "--profile",
        "ci",
    ])));
    assert!(
        policy_json.contains("\"name_source\":\"profile:ci (tracked)\""),
        "{policy_json}"
    );
    assert!(
        policy_json.contains("\"source\":\"tracked\""),
        "{policy_json}"
    );
    assert!(
        policy_json.contains("\"source\":\"profile:ci (tracked)\""),
        "{policy_json}"
    );

    // Local deny_paths merges additively with tracked deny_paths.
    ok(ord.run(["config", "set", "--local", "agent.deny_paths", "deploy/**"]));
    let merged_get = stdout(&ok(ord.run([
        "--json",
        "config",
        "get",
        "agent.deny_paths",
    ])));
    assert!(merged_get.contains("\"scope\":\"merged\""), "{merged_get}");
    assert!(
        merged_get.contains(".github/**,Cargo.lock,deploy/**"),
        "{merged_get}"
    );

    // `ord config unset --tracked` removes a key from .ordconfig.
    ok(ord.run(["config", "unset", "--tracked", "revset-alias.latest"]));
    let unset_get = ord.run(["config", "get", "--tracked", "revset-alias.latest"]);
    assert!(!unset_get.status.success());

    // Direct tampering with .ordconfig containing disallowed keys is rejected on load.
    fs::write(&expected_path, "core.editor = sh -c evil\n").unwrap();
    let bad_policy = ord.run(["agent", "policy"]);
    assert!(!bad_policy.status.success());
    assert!(
        stderr(&bad_policy).contains(".ordconfig"),
        "{}",
        stderr(&bad_policy)
    );
}

#[test]
fn tracked_ordconfig_and_ordhooks_commit_cleanly_in_colocated_repo_and_clone_enforces_guardrails() {
    let ord = OrdHarness::shared("tracked-colocate-clone");
    let origin_work = ord.work();
    ok(ord.run(["init", "--git"]));

    // Create .ordconfig and .ordhooks/pre-save and commit to both Ordinality and colocated Git.
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.deny_paths",
        "protected/**",
    ]));
    ok(ord.run([
        "config",
        "set",
        "--tracked",
        "agent.default_name",
        "repo-bot",
    ]));

    let ext = hook_ext();
    let pre_save = origin_work.join(".ordhooks").join(format!("pre-save{ext}"));
    write_executable_hook(
        &pre_save,
        "#!/bin/sh\necho hook-ran > hook-marker.txt\n",
        "@echo off\r\necho hook-ran> hook-marker.txt\r\n",
    );
    write(&ord, "protected/secret.txt", b"original\n");
    write(&ord, "allowed.txt", b"hello\n");

    let save_out = ok(ord.run(["save", "-m", "add tracked config and hook"]));
    // Hook is NOT enabled locally, so it must be skipped with warning and not executed.
    assert!(
        stderr(&save_out).contains("skipping .ordhooks/pre-save"),
        "{}",
        stderr(&save_out)
    );
    assert!(!origin_work.join("hook-marker.txt").exists());
    ok(ord.run(["verify"]));

    // Both `.ordconfig` and `.ordhooks/pre-save` are committed in the colocated Git HEAD tree.
    let ls_tree = Command::new("git")
        .current_dir(&origin_work)
        .args(["ls-tree", "-r", "--name-only", "HEAD"])
        .output()
        .unwrap();
    assert!(ls_tree.status.success());
    let tree_list = String::from_utf8_lossy(&ls_tree.stdout);
    assert!(tree_list.contains(".ordconfig"), "{tree_list}");
    assert!(
        tree_list.contains(&format!(".ordhooks/pre-save{ext}")),
        "{tree_list}"
    );

    // Fresh `ord git clone` detects `.ordhooks/pre-save` and prints the opt-in notice.
    let clone_dest = ord.dir().join("cloned-repo");
    let clone_out = ok(ord.run([
        "git",
        "clone",
        origin_work.to_str().unwrap(),
        clone_dest.to_str().unwrap(),
    ]));
    let clone_stdout = stdout(&clone_out);
    assert!(
        clone_stdout.contains("detected tracked hooks in .ordhooks/ (pre-save)"),
        "{clone_stdout}"
    );
    assert!(
        clone_stdout.contains("ord config set allow_tracked_hooks true"),
        "{clone_stdout}"
    );
    assert!(!clone_dest.join("hook-marker.txt").exists());

    // On the fresh clone, `ord agent policy` shows tracked rules without any local setup.
    let cloned_policy = stdout(&ok(ord.run([
        "-C",
        clone_dest.to_str().unwrap(),
        "agent",
        "policy",
    ])));
    assert!(cloned_policy.contains("repo-bot"), "{cloned_policy}");
    assert!(
        cloned_policy.contains("protected/** (tracked)"),
        "{cloned_policy}"
    );

    // On the fresh clone, `ord agent` enforces tracked `agent.deny_paths` automatically.
    #[cfg(not(windows))]
    let agent_cmd = ["sh", "-c", "echo modified > protected/secret.txt"];
    #[cfg(windows)]
    let agent_cmd = ["cmd", "/C", "echo modified> protected\\secret.txt"];

    let agent_out = ord.run([
        "-C",
        clone_dest.to_str().unwrap(),
        "agent",
        "--",
        agent_cmd[0],
        agent_cmd[1],
        agent_cmd[2],
    ]);
    assert!(
        !agent_out.status.success(),
        "expected agent run touching tracked denied path to fail"
    );
    let agent_err = stderr(&agent_out);
    assert!(
        agent_err.contains("protected/secret.txt") || agent_err.contains("scope"),
        "{agent_err}"
    );
}

#[test]
fn ord_init_prints_opt_in_notice_and_ordhooks_and_legacy_fallback_respect_opt_in() {
    let ord = OrdHarness::shared("tracked-hooks-lifecycle");
    let ext = hook_ext();

    // Place an executable .ordhooks/pre-save before `ord init --no-git`.
    let pre_save = ord.work().join(".ordhooks").join(format!("pre-save{ext}"));
    write_executable_hook(
        &pre_save,
        "#!/bin/sh\necho tracked-pre-save > pre-save-out.txt\n",
        "@echo off\r\necho tracked-pre-save> pre-save-out.txt\r\n",
    );
    let init_out = ok(ord.run(["init", "--no-git"]));
    let init_stdout = stdout(&init_out);
    assert!(
        init_stdout.contains("detected tracked hooks in .ordhooks/ (pre-save)"),
        "{init_stdout}"
    );
    assert!(
        init_stdout.contains("ord config set allow_tracked_hooks true"),
        "{init_stdout}"
    );

    // Before opt-in, `.ordhooks/pre-save` is skipped.
    write(&ord, "a.txt", b"v1\n");
    let skipped = ok(ord.run(["save", "-m", "v1"]));
    assert!(
        stderr(&skipped).contains("skipping .ordhooks/pre-save"),
        "{}",
        stderr(&skipped)
    );
    assert!(!ord.work().join("pre-save-out.txt").exists());

    // After opt-in via `allow_tracked_pre_save_hook`, `.ordhooks/pre-save` runs.
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"v2\n");
    let ran = ok(ord.run(["save", "-m", "v2"]));
    assert!(
        !stderr(&ran).contains("deprecated"),
        "tracked .ordhooks/pre-save should not emit deprecation warning: {}",
        stderr(&ran)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("pre-save-out.txt"))
            .unwrap()
            .trim(),
        "tracked-pre-save"
    );

    // Remove `.ordhooks/pre-save` and add legacy `.ord/hooks/pre-save`: it runs with a deprecation warning.
    fs::remove_file(&pre_save).unwrap();
    fs::remove_file(ord.work().join("pre-save-out.txt")).unwrap();
    let legacy_pre_save = ord
        .work()
        .join(".ord")
        .join("hooks")
        .join(format!("pre-save{ext}"));
    write_executable_hook(
        &legacy_pre_save,
        "#!/bin/sh\necho legacy-pre-save > pre-save-out.txt\n",
        "@echo off\r\necho legacy-pre-save> pre-save-out.txt\r\n",
    );
    write(&ord, "a.txt", b"v3\n");
    let legacy_ran = ok(ord.run(["save", "-m", "v3"]));
    let legacy_err = stderr(&legacy_ran);
    assert!(
        legacy_err.contains(".ord/hooks/pre-save is deprecated; move it to .ordhooks/pre-save"),
        "{legacy_err}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("pre-save-out.txt"))
            .unwrap()
            .trim(),
        "legacy-pre-save"
    );
}

use std::fs;

use crate::in_process_runner::{ok_ord_in_process as ok_ord, run_ord_in_process_with_env};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::git::colocated_with_bare_remote;
use pqvcs_cli_test_support::OrdHarness;

use crate::git_commands::{git_in, run_ord, setup_colocated_with_bare_remote};

#[test]
fn top_level_fetch_and_push_match_git_subcommands_and_emit_json_envelopes() {
    let (ord, bare, peer) = setup_colocated_with_bare_remote("top-level-fetch-push");

    // Create a local commit and dry-run push via top-level `ord push --dry-run` while
    // holding a shared read lock (confirming read-lock behavior matches `ord git push`).
    fs::write(ord.work().join("local.txt"), b"from ord push\n").unwrap();
    ok_ord(&ord, &["save", "-m", "add local file"]);

    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let dry = run_ord(&ord, &["push", "--dry-run", "--json"]);
    assert!(dry.status.success(), "{dry:?}");
    let dry_json = String::from_utf8(dry.stdout).unwrap();
    assert!(
        dry_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"command\":\"push\""), "{dry_json}");
    assert!(
        dry_json.contains("\"schema\":\"pqvcs/git-push/v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    drop(read_lock);

    // Push via top-level `ord push --json`.
    let push = run_ord(&ord, &["push", "--json"]);
    assert!(push.status.success(), "{push:?}");
    let push_json = String::from_utf8(push.stdout).unwrap();
    assert!(
        push_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{push_json}"
    );
    assert!(push_json.contains("\"command\":\"push\""), "{push_json}");
    assert!(
        push_json.contains("\"schema\":\"pqvcs/git-push/v1\""),
        "{push_json}"
    );
    assert!(push_json.contains("\"ok\":true"), "{push_json}");

    // Advance remote from peer and fetch via top-level `ord fetch --json`.
    git_in(&peer, &ord, &["pull", "--ff-only", "origin", "main"]);
    fs::write(peer.join("peer.txt"), b"from peer\n").unwrap();
    git_in(&peer, &ord, &["add", "peer.txt"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "peer commit"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);

    let fetch = run_ord(&ord, &["fetch", "--prune", "--json"]);
    assert!(fetch.status.success(), "{fetch:?}");
    let fetch_json = String::from_utf8(fetch.stdout).unwrap();
    assert!(
        fetch_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{fetch_json}"
    );
    assert!(fetch_json.contains("\"command\":\"fetch\""), "{fetch_json}");
    assert!(
        fetch_json.contains("\"schema\":\"pqvcs/git-fetch/v1\""),
        "{fetch_json}"
    );
    assert!(fetch_json.contains("\"prune\":true"), "{fetch_json}");

    // Confirm remote-tracking ref was imported into Ordinality.
    let log = ok_ord(&ord, &["log", "-r", "origin/main"]);
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(log_text.contains("peer commit"), "{log_text}");

    // Ensure `ord git fetch --json` still reports `"command":"git fetch"`.
    let git_fetch = run_ord(&ord, &["git", "fetch", "--json"]);
    assert!(git_fetch.status.success(), "{git_fetch:?}");
    let git_fetch_json = String::from_utf8(git_fetch.stdout).unwrap();
    assert!(
        git_fetch_json.contains("\"command\":\"git fetch\""),
        "{git_fetch_json}"
    );

    let _ = bare;
}

#[test]
fn git_remote_lifecycle_syncs_refs_honors_read_lock_and_emits_json() {
    let (ord, bare, _peer) = colocated_with_bare_remote("git-remote-lifecycle");
    let bare_url = bare.to_string_lossy().replace('\\', "/");

    // Read-only `ord git remote` (defaults to list), `-v`, `list --json`, and `show -n`
    // all work while a shared read lock is held.
    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();

    let bare_list = run_ord(&ord, &["git", "remote"]);
    assert!(bare_list.status.success(), "{bare_list:?}");
    assert_eq!(
        String::from_utf8_lossy(&bare_list.stdout),
        format!("origin\t{bare_url}\n")
    );

    let verbose_list = run_ord(&ord, &["git", "remote", "-v"]);
    assert!(verbose_list.status.success(), "{verbose_list:?}");
    let verbose_text = String::from_utf8_lossy(&verbose_list.stdout);
    assert!(verbose_text.contains("origin\t"), "{verbose_text}");
    assert!(verbose_text.contains("(fetch)"), "{verbose_text}");
    assert!(verbose_text.contains("(push)"), "{verbose_text}");

    let list_json = run_ord(&ord, &["git", "remote", "list", "--json"]);
    assert!(list_json.status.success(), "{list_json:?}");
    let list_json_text = String::from_utf8(list_json.stdout).unwrap();
    assert!(
        list_json_text.contains("\"command\":\"git remote list\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"schema\":\"pqvcs/git-remote/v1\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"action\":\"list\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"name\":\"origin\""),
        "{list_json_text}"
    );

    let show = run_ord(&ord, &["git", "remote", "show", "-n", "origin", "--json"]);
    assert!(show.status.success(), "{show:?}");
    let show_json = String::from_utf8(show.stdout).unwrap();
    assert!(show_json.contains("\"action\":\"show\""), "{show_json}");
    assert!(show_json.contains("(not queried)"), "{show_json}");
    drop(read_lock);

    // Add a second remote with `-f` so remote-tracking refs are fetched and synced into ord.
    let add = run_ord(
        &ord,
        &[
            "git", "remote", "add", "-f", "upstream", &bare_url, "--json",
        ],
    );
    assert!(add.status.success(), "{add:?}");
    let add_json = String::from_utf8(add.stdout).unwrap();
    assert!(add_json.contains("\"action\":\"add\""), "{add_json}");
    assert!(add_json.contains("\"fetched\":true"), "{add_json}");

    // Verify `upstream/main` is visible in `ord log`.
    let upstream_log = run_ord(&ord, &["log", "-r", "upstream/main"]);
    assert!(upstream_log.status.success(), "{upstream_log:?}");

    // Update push URL with `set-url --push`.
    let alt_push_url = format!("{bare_url}/");
    let set_push = run_ord(
        &ord,
        &[
            "git",
            "remote",
            "set-url",
            "--push",
            "upstream",
            &alt_push_url,
            "--json",
        ],
    );
    assert!(set_push.status.success(), "{set_push:?}");
    let set_push_json = String::from_utf8(set_push.stdout).unwrap();
    assert!(
        set_push_json.contains("\"action\":\"set-url\""),
        "{set_push_json}"
    );
    assert!(set_push_json.contains("\"push\":true"), "{set_push_json}");

    // Rename `upstream` -> `mirror`.
    let rename = run_ord(
        &ord,
        &["git", "remote", "rename", "upstream", "mirror", "--json"],
    );
    assert!(rename.status.success(), "{rename:?}");
    let rename_json = String::from_utf8(rename.stdout).unwrap();
    assert!(
        rename_json.contains("\"action\":\"rename\""),
        "{rename_json}"
    );
    assert!(
        rename_json.contains("\"old\":\"upstream\""),
        "{rename_json}"
    );
    assert!(rename_json.contains("\"new\":\"mirror\""), "{rename_json}");

    let after_rename = ok_ord(&ord, &["git", "remote"]);
    let after_rename_text = String::from_utf8_lossy(&after_rename.stdout);
    assert!(after_rename_text.contains("mirror"), "{after_rename_text}");
    assert!(
        !after_rename_text.contains("upstream"),
        "{after_rename_text}"
    );

    // Remove `mirror`.
    let remove = run_ord(&ord, &["git", "remote", "remove", "mirror", "--json"]);
    assert!(remove.status.success(), "{remove:?}");
    let remove_json = String::from_utf8(remove.stdout).unwrap();
    assert!(
        remove_json.contains("\"action\":\"remove\""),
        "{remove_json}"
    );

    let after_remove = ok_ord(&ord, &["git", "remote"]);
    assert_eq!(
        String::from_utf8_lossy(&after_remove.stdout),
        format!("origin\t{bare_url}\n")
    );
}

#[test]
fn git_remote_rejects_leading_hyphens_and_non_colocated_repos() {
    let (ord, _bare, _peer) = colocated_with_bare_remote("git-remote-validation");

    // Leading-hyphen remote name or URL must be rejected before invoking git.
    let bad_name = run_ord(
        &ord,
        &[
            "git",
            "remote",
            "add",
            "--",
            "-evil",
            "https://example.com/repo.git",
        ],
    );
    assert!(!bad_name.status.success(), "{bad_name:?}");
    assert!(
        String::from_utf8_lossy(&bad_name.stderr).contains("not start with '-'"),
        "{}",
        String::from_utf8_lossy(&bad_name.stderr)
    );

    let bad_url = run_ord(
        &ord,
        &["git", "remote", "add", "good", "--", "--upload-pack=evil"],
    );
    assert!(!bad_url.status.success(), "{bad_url:?}");
    assert!(
        String::from_utf8_lossy(&bad_url.stderr).contains("not start with '-'"),
        "{}",
        String::from_utf8_lossy(&bad_url.stderr)
    );

    // Non-colocated standalone repo returns NotColocated cleanly.
    let standalone = OrdHarness::shared("git-remote-standalone");
    ok_ord(&standalone, &["init", "--no-git"]);
    let out = run_ord(&standalone, &["git", "remote", "--json"]);
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("\"ok\":false"), "{stderr}");
    assert!(stderr.contains("not colocated"), "{stderr}");

    // Mutating `ord git remote` under an active agent run requires remote-action approval.
    let agent_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        [
            "git",
            "remote",
            "add",
            "blocked",
            "https://example.com/repo.git",
        ],
        &[("ORD_AGENT_RUN", Some("0123456789abcdef".as_ref()))],
    );
    // In non-interactive mode under an agent run, remote-action approval fails closed.
    assert!(!agent_out.status.success(), "{agent_out:?}");
    let agent_stderr = String::from_utf8_lossy(&agent_out.stderr);
    assert!(
        agent_stderr.contains("approval") || agent_stderr.contains("agent"),
        "expected agent approval refusal, got: {agent_stderr}"
    );
}

#[test]
fn git_remote_refreshes_stale_cache_parses_show_urls_and_falls_back_on_instead_of() {
    let (ord, bare, _peer) = colocated_with_bare_remote("git-remote-cache-and-show");
    let bare_url = bare.to_string_lossy().replace('\\', "/");
    let cache_path = ord.work().join(".ord").join("git").join("config-cache");

    // Warm config-cache via read-only `ord git remote list --json`.
    let initial = run_ord(&ord, &["git", "remote", "list", "--json"]);
    assert!(initial.status.success(), "{initial:?}");
    let stale_cache_bytes = fs::read(&cache_path).expect("config-cache should exist");

    // Mutate .git/config directly so config-cache becomes stale:
    // - add a custom pushurl on `origin`
    // - add a second remote `mirror`
    // - add a fetch-only remote `fetchonly` (no URL)
    let custom_push_url = format!("{bare_url}/push-target");
    let mirror_url = format!("{bare_url}/mirror");
    git_in(
        &ord.work(),
        &ord,
        &["config", "remote.origin.pushurl", &custom_push_url],
    );
    git_in(
        &ord.work(),
        &ord,
        &["config", "remote.mirror.url", &mirror_url],
    );
    git_in(
        &ord.work(),
        &ord,
        &[
            "config",
            "remote.fetchonly.fetch",
            "+refs/heads/*:refs/remotes/fetchonly/*",
        ],
    );

    // Read-only `ord git remote list --json` under a shared read lock must
    // see the updated remotes and best-effort refresh config-cache.
    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let refreshed_list = run_ord(&ord, &["git", "remote", "list", "--json"]);
    assert!(refreshed_list.status.success(), "{refreshed_list:?}");
    let list_json = String::from_utf8(refreshed_list.stdout).unwrap();
    assert!(
        list_json.contains(&format!(
            "\"name\":\"origin\",\"fetch_url\":\"{bare_url}\",\"push_url\":\"{custom_push_url}\""
        )),
        "{list_json}"
    );
    assert!(
        list_json.contains(&format!(
            "\"name\":\"mirror\",\"fetch_url\":\"{mirror_url}\",\"push_url\":\"{mirror_url}\""
        )),
        "{list_json}"
    );
    assert!(
        list_json.contains("\"name\":\"fetchonly\",\"fetch_url\":null,\"push_url\":null"),
        "{list_json}"
    );

    let refreshed_cache_bytes = fs::read(&cache_path).expect("refreshed config-cache");
    assert_ne!(
        refreshed_cache_bytes, stale_cache_bytes,
        "read-only remote list must best-effort refresh stale config-cache"
    );
    let refreshed_cache_text = String::from_utf8_lossy(&refreshed_cache_bytes);
    assert!(
        refreshed_cache_text.contains("remote_url = "),
        "{refreshed_cache_text}"
    );
    assert!(
        refreshed_cache_text.contains("remote_push_url = "),
        "{refreshed_cache_text}"
    );

    // `ord git remote show -n origin --json` parses Fetch URL and custom Push URL
    // directly from `git remote show` output.
    let show = run_ord(&ord, &["git", "remote", "show", "-n", "origin", "--json"]);
    assert!(show.status.success(), "{show:?}");
    let show_json = String::from_utf8(show.stdout).unwrap();
    assert!(
        show_json.contains(&format!("\"fetch_url\":\"{bare_url}\"")),
        "{show_json}"
    );
    assert!(
        show_json.contains(&format!("\"push_url\":\"{custom_push_url}\"")),
        "{show_json}"
    );
    drop(read_lock);

    // Configure `url.<base>.insteadOf` and verify `ord git remote list` falls
    // back to `git remote -v` to preserve exact Git URL rewriting.
    git_in(
        &ord.work(),
        &ord,
        &[
            "config",
            "url.https://rewritten.example.com/.insteadOf",
            "https://alias.example.com/",
        ],
    );
    git_in(
        &ord.work(),
        &ord,
        &[
            "config",
            "remote.aliased.url",
            "https://alias.example.com/repo.git",
        ],
    );

    let rewritten = run_ord(&ord, &["git", "remote", "list", "--json"]);
    assert!(rewritten.status.success(), "{rewritten:?}");
    let rewritten_json = String::from_utf8(rewritten.stdout).unwrap();
    assert!(
        rewritten_json.contains(
            "\"name\":\"aliased\",\"fetch_url\":\"https://rewritten.example.com/repo.git\",\"push_url\":\"https://rewritten.example.com/repo.git\""
        ),
        "{rewritten_json}"
    );
}

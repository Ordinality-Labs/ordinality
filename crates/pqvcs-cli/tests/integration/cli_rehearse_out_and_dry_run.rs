use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ord-cli-rehearse-dryrun-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn ord_cmd(repo: &Path, key_dir: &Path, args: &[&str]) -> Output {
    Command::new(pqvcs_cli_test_support::binary())
        .current_dir(repo)
        .env("PQVCS_KEY_DIR", key_dir)
        .env("ORD_ALLOW_UNENCRYPTED_KEY", "1")
        .env("ORD_NO_UPDATE_CHECK", "1")
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args(args)
        .output()
        .expect("spawn ord")
}

fn run_ok(repo: &Path, key_dir: &Path, args: &[&str]) -> String {
    let out = ord_cmd(repo, key_dir, args);
    assert!(
        out.status.success(),
        "ord {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn create_key_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn rehearse_plan_and_pairs_out_writes_atomically_and_rejects_invalid_usage() {
    let base = unique_temp_dir("rehearse-out");
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    create_key_dir(&key_dir);

    run_ok(&repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("a.txt"), "base\n").unwrap();
    run_ok(&repo, &key_dir, &["save", "-m", "base"]);
    run_ok(&repo, &key_dir, &["switch", "-c", "feat-1"]);
    fs::write(repo.join("a.txt"), "feat1\n").unwrap();
    run_ok(&repo, &key_dir, &["save", "-m", "feat 1"]);
    run_ok(&repo, &key_dir, &["switch", "main"]);

    // 1. --out without --json fails cleanly.
    let no_json_out = base.join("no-json.json");
    let res = ord_cmd(
        &repo,
        &key_dir,
        &[
            "rehearse",
            "plan",
            "--base",
            "main",
            "--candidate",
            "feat-1",
            "--out",
            no_json_out.to_str().unwrap(),
        ],
    );
    assert!(
        !res.status.success(),
        "expected --out without --json to fail"
    );
    assert!(!no_json_out.exists());

    // 2. --out inside .ord/ fails cleanly.
    let ord_dir_out = repo.join(".ord").join("rehearsal.json");
    let res = ord_cmd(
        &repo,
        &key_dir,
        &[
            "rehearse",
            "pairs",
            "--json",
            "--base",
            "main",
            "--candidate",
            "feat-1",
            "--out",
            ord_dir_out.to_str().unwrap(),
        ],
    );
    assert!(!res.status.success(), "expected .ord/ --out to fail");
    assert!(!ord_dir_out.exists());

    // 3. rehearse plan --json --out writes identical envelope to stdout and file.
    let plan_path = base.join("nested").join("plan.json");
    let stdout = run_ok(
        &repo,
        &key_dir,
        &[
            "rehearse",
            "plan",
            "--json",
            "--base",
            "main",
            "--candidate",
            "feat-1",
            "--out",
            plan_path.to_str().unwrap(),
        ],
    );
    let file_body = fs::read_to_string(&plan_path).expect("plan.json written");
    assert_eq!(stdout, file_body);
    assert!(file_body.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(file_body.contains("\"command\":\"rehearse plan\""));
    assert!(file_body.contains("\"ok\":true"));

    // 4. rehearse pairs --json --out writes identical envelope to stdout and file.
    let pairs_path = base.join("pairs.json");
    let pairs_stdout = run_ok(
        &repo,
        &key_dir,
        &[
            "rehearse",
            "pairs",
            "--json",
            "--base",
            "main",
            "--candidate",
            "feat-1",
            "--out",
            pairs_path.to_str().unwrap(),
        ],
    );
    let pairs_file = fs::read_to_string(&pairs_path).expect("pairs.json written");
    assert_eq!(pairs_stdout, pairs_file);
    assert!(pairs_file.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(pairs_file.contains("\"command\":\"rehearse pairs\""));
    assert!(pairs_file.contains("\"ok\":true"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn branch_and_workspace_dry_run_flags_preview_without_mutating() {
    let base = unique_temp_dir("branch-ws-dry-run");
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    create_key_dir(&key_dir);

    run_ok(&repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("f.txt"), "v1\n").unwrap();
    run_ok(&repo, &key_dir, &["save", "-m", "v1"]);
    run_ok(&repo, &key_dir, &["branch", "create", "topic"]);
    fs::write(repo.join("f.txt"), "v2\n").unwrap();
    run_ok(&repo, &key_dir, &["save", "-m", "v2"]);
    run_ok(&repo, &key_dir, &["branch", "create", "target"]);

    let ws2 = base.join("ws2");
    run_ok(
        &repo,
        &key_dir,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    );

    let branches_before = run_ok(&repo, &key_dir, &["branch", "list", "--json"]);
    let ops_before = run_ok(&repo, &key_dir, &["op", "log", "--json", "-n", "5"]);
    let ws_before = run_ok(&repo, &key_dir, &["workspace", "list", "--json"]);

    // Human dry-run previews
    let set_human = run_ok(
        &repo,
        &key_dir,
        &["branch", "set", "topic", "-r", "target", "--force", "-n"],
    );
    assert!(set_human.contains("would move"), "got: {set_human}");
    let ren_human = run_ok(
        &repo,
        &key_dir,
        &["branch", "rename", "topic", "topic-new", "-n"],
    );
    assert!(ren_human.contains("would rename"), "got: {ren_human}");
    let del_human = run_ok(&repo, &key_dir, &["branch", "delete", "topic", "-n"]);
    assert!(del_human.contains("would delete"), "got: {del_human}");
    let ws_human = run_ok(&repo, &key_dir, &["workspace", "remove", "ws2", "-n"]);
    assert!(ws_human.contains("would remove"), "got: {ws_human}");

    // JSON dry-run previews
    let set_json = run_ok(
        &repo,
        &key_dir,
        &[
            "branch",
            "set",
            "topic",
            "-r",
            "target",
            "--force",
            "--dry-run",
            "--json",
        ],
    );
    assert!(set_json.contains("\"dry_run\":true"), "got: {set_json}");
    assert!(set_json.contains("\"op_id\":null"), "got: {set_json}");

    let ren_json = run_ok(
        &repo,
        &key_dir,
        &[
            "branch",
            "rename",
            "topic",
            "topic-new",
            "--dry-run",
            "--json",
        ],
    );
    assert!(ren_json.contains("\"dry_run\":true"), "got: {ren_json}");
    assert!(ren_json.contains("\"op_id\":null"), "got: {ren_json}");

    let del_json = run_ok(
        &repo,
        &key_dir,
        &["branch", "delete", "topic", "--dry-run", "--json"],
    );
    assert!(del_json.contains("\"dry_run\":true"), "got: {del_json}");
    assert!(del_json.contains("\"op_id\":null"), "got: {del_json}");

    let ws_json = run_ok(
        &repo,
        &key_dir,
        &["workspace", "remove", "ws2", "--dry-run", "--json"],
    );
    assert!(ws_json.contains("\"dry_run\":true"), "got: {ws_json}");
    assert!(ws_json.contains("\"operation\":null"), "got: {ws_json}");

    // Nothing mutated
    assert_eq!(
        branches_before,
        run_ok(&repo, &key_dir, &["branch", "list", "--json"])
    );
    assert_eq!(
        ops_before,
        run_ok(&repo, &key_dir, &["op", "log", "--json", "-n", "5"])
    );
    assert_eq!(
        ws_before,
        run_ok(&repo, &key_dir, &["workspace", "list", "--json"])
    );
    assert!(ws2.exists());

    let _ = fs::remove_dir_all(&base);
}

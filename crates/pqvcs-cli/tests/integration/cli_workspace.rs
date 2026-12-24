//! Integration tests for native local workspaces (`ord workspace`),
//! per-workspace locking, parallel `ord agent` runs, M8 compatibility,
//! read-only `ord workspace doctor`, `ord workspace forget`, and Git
//! colocation isolation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::common::git::{git_ok, git_text, init_git};
use crate::common::{binary, shared_keys, OrdHarness, TestDir};

fn run_ord_in(harness: &OrdHarness, cwd: impl AsRef<Path>, args: &[&str]) -> std::process::Output {
    harness
        .command_in(cwd.as_ref(), args)
        .output()
        .expect("spawn ord")
}

fn ok_text(out: std::process::Output) -> String {
    assert!(
        out.status.success(),
        "ord failed (code {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 stdout")
}

/// Recursively hashes every file (path + bytes) under `dir` to prove
/// read-only commands mutate zero bytes on disk.
fn dir_digest(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&p).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p).unwrap();
                out.insert(
                    format!("symlink:{rel}"),
                    target.to_string_lossy().into_owned().into_bytes(),
                );
            } else if meta.is_dir() {
                out.insert(format!("dir:{rel}"), Vec::new());
                walk(root, &p, out);
            } else if meta.is_file() {
                let bytes = fs::read(&p).unwrap();
                out.insert(format!("file:{rel}"), bytes);
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, &mut map);
    map
}

fn repo_root_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn init_primary(name: &str) -> OrdHarness {
    let ord = OrdHarness::sharing_keys(name, shared_keys());
    ok_text(run_ord_in(&ord, ord.work(), &["init"]));
    fs::write(ord.work().join("hello.txt"), "primary-v1\n").unwrap();
    ok_text(run_ord_in(&ord, ord.work(), &["save", "-m", "initial"]));
    ord
}

#[test]
fn workspace_lifecycle_relink_and_m8_independent_reader_compatibility() {
    let ord = init_primary("ws-lifecycle-m8");
    let ws_parent = TestDir::new("ws-lifecycle-linked");
    let ws1 = ws_parent.path().join("ws1");

    // Create linked workspace.
    let add_json = ok_text(run_ord_in(
        &ord,
        ord.work(),
        &[
            "workspace",
            "add",
            "alpha",
            ws1.to_str().unwrap(),
            "--owner",
            "alice",
            "--target",
            "main",
            "--json",
        ],
    ));
    assert!(add_json.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(add_json.contains("\"command\":\"workspace add\""));
    assert!(add_json.contains("\"name\":\"alpha\""));
    assert!(add_json.contains("\"owner\":\"alice\""));
    assert!(ws1.join("hello.txt").is_file());
    assert_eq!(
        fs::read_to_string(ws1.join("hello.txt")).unwrap(),
        "primary-v1\n"
    );

    // Extract durable 32-hex ID from `workspace show --json`.
    let show_before = ok_text(run_ord_in(&ord, &ws1, &["workspace", "show", "--json"]));
    assert!(show_before.contains("\"name\":\"alpha\""));
    assert!(show_before.contains("\"current\":true"));
    let id_marker = "\"id\":\"";
    let id_start = show_before.find(id_marker).unwrap() + id_marker.len();
    let id_before = &show_before[id_start..id_start + 32];
    assert!(id_before.chars().all(|c| c.is_ascii_hexdigit()));

    // Edit and save inside linked workspace; primary working copy is untouched.
    fs::write(ws1.join("hello.txt"), "alpha-v2\n").unwrap();
    fs::write(ws1.join("alpha.txt"), "from-alpha\n").unwrap();
    ok_text(run_ord_in(&ord, &ws1, &["save", "-m", "alpha work"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("hello.txt")).unwrap(),
        "primary-v1\n"
    );
    assert!(!ord.work().join("alpha.txt").exists());

    // `ord log --all` shows `workspace:alpha`.
    let log_out = ok_text(run_ord_in(&ord, ord.work(), &["log", "--all"]));
    assert!(
        log_out.contains("workspace:alpha"),
        "expected workspace:alpha in log:\n{log_out}"
    );

    // `ord init` inside linked workspace refuses to initialize over workspace-link.
    let reinit = run_ord_in(&ord, &ws1, &["init"]);
    assert!(!reinit.status.success());

    // `ord verify` passes on the shared repository.
    ok_text(run_ord_in(&ord, ord.work(), &["verify"]));

    // Independent M8 reader verifies the repository with zero errors!
    let reader = repo_root_dir().join("docs/m8/independent_reader.py");
    let py = Command::new("python3")
        .arg(&reader)
        .arg(ord.work().join(".ord"))
        .output()
        .expect("run independent_reader.py");
    assert!(
        py.status.success(),
        "independent_reader.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );

    // Move linked workspace directory and relink; ID must survive unchanged.
    let ws1_moved = ws_parent.path().join("ws1-moved");
    pqvcs_kernel::atomic_rename::rename_with_retry(&ws1, &ws1_moved).unwrap();
    let relink_json = ok_text(run_ord_in(
        &ord,
        ord.work(),
        &[
            "workspace",
            "relink",
            "alpha",
            ws1_moved.to_str().unwrap(),
            "--json",
        ],
    ));
    assert!(
        relink_json.contains(&format!("\"id\":\"{id_before}\"")),
        "durable ID changed on relink: {relink_json}"
    );

    // Commands work from the moved root after relink.
    let status_moved = ok_text(run_ord_in(&ord, &ws1_moved, &["status"]));
    assert!(!status_moved.is_empty());

    // `ord workspace list --json` shows primary + alpha.
    let list_json = ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "list", "--json"],
    ));
    assert!(list_json.contains("\"name\":\"primary\""));
    assert!(list_json.contains("\"name\":\"alpha\""));
}

#[test]
fn workspace_concurrent_operations_and_parallel_agents_are_isolated() {
    let ord = init_primary("ws-concurrency");
    let ws_parent = TestDir::new("ws-concurrency-linked");
    let ws_a = ws_parent.path().join("ws-a");
    let ws_b = ws_parent.path().join("ws-b");

    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws-a", ws_a.to_str().unwrap()],
    ));
    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws-b", ws_b.to_str().unwrap()],
    ));

    // Concurrent edits + saves in ws-a and ws-b.
    let key_dir = ord.key_dir();
    let sign_key_dir = ord.sign_key_dir();
    let cfg_home = ord.dir().join("config-home");
    let ws_a_clone = ws_a.clone();
    let ws_b_clone = ws_b.clone();

    let key_dir1 = key_dir.clone();
    let sign_key_dir1 = sign_key_dir.clone();
    let cfg_home1 = cfg_home.clone();
    let t1 = thread::spawn(move || {
        for i in 0..3 {
            fs::write(ws_a_clone.join("a.txt"), format!("a-{i}\n")).unwrap();
            let out = Command::new(binary())
                .current_dir(&ws_a_clone)
                .env("PQVCS_KEY_DIR", &key_dir1)
                .env("PQVCS_SIGN_KEY_DIR", &sign_key_dir1)
                .env("ORD_CONFIG_HOME", &cfg_home1)
                .env_remove("ORD_AGENT_RUN")
                .env_remove("ORD_AGENT_KEY")
                .args(["save", "-m", &format!("a-{i}")])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "ws-a save {i} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    });

    let key_dir2 = key_dir.clone();
    let sign_key_dir2 = sign_key_dir.clone();
    let cfg_home2 = cfg_home.clone();
    let t2 = thread::spawn(move || {
        for i in 0..3 {
            fs::write(ws_b_clone.join("b.txt"), format!("b-{i}\n")).unwrap();
            let out = Command::new(binary())
                .current_dir(&ws_b_clone)
                .env("PQVCS_KEY_DIR", &key_dir2)
                .env("PQVCS_SIGN_KEY_DIR", &sign_key_dir2)
                .env("ORD_CONFIG_HOME", &cfg_home2)
                .env_remove("ORD_AGENT_RUN")
                .env_remove("ORD_AGENT_KEY")
                .args(["save", "-m", &format!("b-{i}")])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "ws-b save {i} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    });

    t1.join().unwrap();
    t2.join().unwrap();

    // Neither workspace saw the other's files.
    assert!(ws_a.join("a.txt").is_file());
    assert!(!ws_a.join("b.txt").exists());
    assert!(ws_b.join("b.txt").is_file());
    assert!(!ws_b.join("a.txt").exists());
    assert!(!ord.work().join("a.txt").exists());
    assert!(!ord.work().join("b.txt").exists());

    // Parallel `ord agent` runs: both children must overlap in execution!
    let sync_dir = TestDir::new("ws-parallel-agent-sync");
    let started_a = sync_dir.path().join("started_a");
    let started_b = sync_dir.path().join("started_b");

    let script_a = format!(
        "touch '{}' && i=0; while [ ! -f '{}' ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i+1)); done; test -f '{}' && echo agent-a > agent_a.txt",
        started_a.display(),
        started_b.display(),
        started_b.display(),
    );
    let script_b = format!(
        "touch '{}' && i=0; while [ ! -f '{}' ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i+1)); done; test -f '{}' && echo agent-b > agent_b.txt",
        started_b.display(),
        started_a.display(),
        started_a.display(),
    );

    let key_a = key_dir.clone();
    let sign_a = sign_key_dir.clone();
    let cfg_a = cfg_home.clone();
    let ws_a_agent = ws_a.clone();
    let key_b = key_dir;
    let sign_b = sign_key_dir;
    let cfg_b = cfg_home;
    let ws_b_agent = ws_b.clone();

    let start_time = Instant::now();
    let ha = thread::spawn(move || {
        Command::new(binary())
            .current_dir(&ws_a_agent)
            .env("PQVCS_KEY_DIR", &key_a)
            .env("PQVCS_SIGN_KEY_DIR", &sign_a)
            .env("ORD_CONFIG_HOME", &cfg_a)
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY")
            .args(["agent", "--name", "bot-a", "--", "sh", "-c", &script_a])
            .output()
            .unwrap()
    });
    let hb = thread::spawn(move || {
        Command::new(binary())
            .current_dir(&ws_b_agent)
            .env("PQVCS_KEY_DIR", &key_b)
            .env("PQVCS_SIGN_KEY_DIR", &sign_b)
            .env("ORD_CONFIG_HOME", &cfg_b)
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY")
            .args(["agent", "--name", "bot-b", "--", "sh", "-c", &script_b])
            .output()
            .unwrap()
    });

    let out_a = ha.join().unwrap();
    let out_b = hb.join().unwrap();
    assert!(
        start_time.elapsed() < Duration::from_secs(20),
        "parallel agents took too long"
    );
    assert!(
        out_a.status.success(),
        "agent A failed (likely blocked instead of running in parallel):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        out_b.status.success(),
        "agent B failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );

    assert!(ws_a.join("agent_a.txt").is_file());
    assert!(!ws_a.join("agent_b.txt").exists());
    assert!(ws_b.join("agent_b.txt").is_file());
    assert!(!ws_b.join("agent_a.txt").exists());

    // Full repo verification passes after concurrent writes & parallel agents.
    ok_text(run_ord_in(&ord, ord.work(), &["verify"]));
}

#[test]
fn workspace_doctor_is_read_only_validates_schema_and_detects_orphans() {
    let ord = init_primary("ws-doctor");
    let ws_parent = TestDir::new("ws-doctor-linked");
    let ws1 = ws_parent.path().join("ws1");
    let ws2 = ws_parent.path().join("ws2");

    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws1", ws1.to_str().unwrap()],
    ));
    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws2", ws2.to_str().unwrap()],
    ));

    // Create unsaved files in ws1, interrupted checkout marker in primary,
    // and missing root for ws2.
    fs::write(ws1.join("unsaved.txt"), "uncommitted\n").unwrap();
    fs::write(ord.work().join(".ord").join("checkout-pending"), b"pending").unwrap();
    fs::remove_dir_all(&ws2).unwrap();

    // Digest `.ord` before running doctor.
    let before = dir_digest(&ord.work().join(".ord"));

    let doctor_json = ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "doctor", "--json"],
    ));

    // Digest `.ord` after running doctor: MUST be byte-for-byte identical!
    let after = dir_digest(&ord.work().join(".ord"));
    assert_eq!(before, after, "ord workspace doctor mutated .ord!");

    assert!(doctor_json.contains("\"schema\":\"pqvcs/orphan-report/v1\""));
    assert!(doctor_json.contains("\"kind\":\"unsaved_files\""));
    assert!(doctor_json.contains("\"kind\":\"interrupted_checkout\""));
    assert!(doctor_json.contains("\"kind\":\"missing_root\""));

    // Validate live `ord workspace doctor --json` output against the JSON schema.
    let schema_path = repo_root_dir().join("docs/m9/schemas/orphan-report-v1.schema.json");
    let validator_dir = repo_root_dir().join("scripts");
    let py_code = format!(
        "import json, sys; from pathlib import Path; sys.path.insert(0, {:?}); \
         from validate_artifact_schemas import load_json_strict, validate_instance; \
         schema = load_json_strict(Path({:?})); \
         data = json.loads(sys.stdin.read()); \
         errs = validate_instance(data, schema); \
         assert errs == [], errs",
        validator_dir.to_str().unwrap(),
        schema_path.to_str().unwrap(),
    );
    let mut py = Command::new("python3")
        .args(["-c", &py_code])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3");
    {
        use std::io::Write as _;
        py.stdin
            .as_mut()
            .unwrap()
            .write_all(doctor_json.as_bytes())
            .unwrap();
    }
    let py_out = py.wait_with_output().unwrap();
    assert!(
        py_out.status.success(),
        "orphan-report-v1 schema validation failed:\n{}",
        String::from_utf8_lossy(&py_out.stderr)
    );
}

#[test]
fn workspace_forget_refuses_orphan_work_and_force_is_human_only_with_rescue() {
    let ord = init_primary("ws-forget");
    let ws_parent = TestDir::new("ws-forget-linked");
    let ws1 = ws_parent.path().join("ws1");

    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws1", ws1.to_str().unwrap()],
    ));

    // Add unsaved work in ws1.
    fs::write(ws1.join("precious.txt"), "do not lose me\n").unwrap();

    // Non-forced forget refuses and keeps everything intact.
    let refused = run_ord_in(&ord, ord.work(), &["workspace", "forget", "ws1"]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("refused to forget workspace 'ws1'"),
        "unexpected refusal message: {stderr}"
    );
    assert!(ws1.join("precious.txt").is_file());

    // `--force` inside an agent run is refused.
    let mut agent_cmd = ord.command(["workspace", "forget", "ws1", "--force"]);
    agent_cmd
        .env("ORD_AGENT_RUN", "0123456789abcdef0123456789abcdef")
        .env("ORD_AGENT_KEY", "dummy-key");
    let agent_refused = agent_cmd.output().unwrap();
    assert!(!agent_refused.status.success());
    assert!(
        String::from_utf8_lossy(&agent_refused.stderr).contains("human-only"),
        "expected human-only refusal"
    );

    // Human `--force` records RESCUE snapshot and cleans up workspace state.
    let forced_json = ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "forget", "ws1", "--force", "--json"],
    ));
    assert!(forced_json.contains("\"forced\":true"));
    assert!(
        forced_json.contains("\"rescue_op_id\":\"")
            && !forced_json.contains("\"rescue_op_id\":null"),
        "expected rescue_op_id in forget --force output: {forced_json}"
    );
    assert!(!ws1.join(".ord").join("workspace-link").exists());

    // Repository verifies cleanly after forced forget.
    ok_text(run_ord_in(&ord, ord.work(), &["verify"]));
}

#[test]
fn workspace_rejects_chained_links_and_unknown_versions() {
    let ord = init_primary("ws-safety");
    let ws_parent = TestDir::new("ws-safety-linked");
    let ws1 = ws_parent.path().join("ws1");
    let ws2 = ws_parent.path().join("ws2");

    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "ws1", ws1.to_str().unwrap()],
    ));

    // Create a chained link in ws2 pointing to ws1/.ord instead of primary/.ord.
    fs::create_dir_all(ws2.join(".ord")).unwrap();
    let chained_json = format!(
        "{{\"id\":\"00112233445566778899aabbccddeeff\",\"schema\":\"pqvcs/workspace-link/v1\",\"shared_dir\":{:?}}}\n",
        ws1.join(".ord").to_str().unwrap()
    );
    fs::write(ws2.join(".ord").join("workspace-link"), chained_json).unwrap();
    let chained_open = run_ord_in(&ord, &ws2, &["status"]);
    assert!(!chained_open.status.success());
    let err = String::from_utf8_lossy(&chained_open.stderr);
    assert!(
        err.contains("chain") || err.contains("workspace-link"),
        "expected chain refusal, got: {err}"
    );

    // Corrupt workspace-link with unknown schema version.
    let bad_ver = format!(
        "{{\"id\":\"00112233445566778899aabbccddeeff\",\"schema\":\"pqvcs/workspace-link/v99\",\"shared_dir\":{:?}}}\n",
        ord.work().join(".ord").to_str().unwrap()
    );
    fs::write(ws2.join(".ord").join("workspace-link"), bad_ver).unwrap();
    let bad_open = run_ord_in(&ord, &ws2, &["status"]);
    assert!(!bad_open.status.success());
}

#[test]
fn workspace_branches_are_excluded_from_git_export_and_preserved_on_import() {
    let ord = OrdHarness::sharing_keys("ws-git-colocate", shared_keys());
    init_git(&ord, "false");
    ok_text(run_ord_in(&ord, ord.work(), &["init"]));
    fs::write(ord.work().join("base.txt"), "base\n").unwrap();
    ok_text(run_ord_in(&ord, ord.work(), &["save", "-m", "base"]));

    let ws_parent = TestDir::new("ws-git-linked");
    let ws1 = ws_parent.path().join("ws1");
    ok_text(run_ord_in(
        &ord,
        ord.work(),
        &["workspace", "add", "feature-ws", ws1.to_str().unwrap()],
    ));

    // Edit and save in linked workspace.
    fs::write(ws1.join("linked.txt"), "only-in-ws\n").unwrap();
    ok_text(run_ord_in(&ord, &ws1, &["save", "-m", "linked save"]));

    // Sync Git in primary workspace; `workspace:feature-ws` must NOT be exported to Git.
    ok_text(run_ord_in(&ord, ord.work(), &["git", "sync"]));
    let refs = git_text(&ord, &["show-ref"]);
    assert!(
        !refs.contains("workspace:"),
        "workspace:* branch leaked into Git refs:\n{refs}"
    );

    // Make a Git commit in primary and import it; `workspace:feature-ws` must be preserved.
    fs::write(ord.work().join("git_side.txt"), "from-git\n").unwrap();
    git_ok(&ord, &["add", "git_side.txt"]);
    git_ok(&ord, &["commit", "-m", "git commit"]);
    ok_text(run_ord_in(&ord, ord.work(), &["git", "sync"]));

    let log_out = ok_text(run_ord_in(&ord, ord.work(), &["log", "--all"]));
    assert!(
        log_out.contains("workspace:feature-ws"),
        "Git import deleted workspace:feature-ws!\n{log_out}"
    );
    ok_text(run_ord_in(&ord, ord.work(), &["verify"]));
}

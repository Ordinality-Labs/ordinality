//! End-to-end integration tests for secondary workspace discovery in
//! `ord rehearse` (`ord-workspace`) and drift-checked wave landing via
//! `ord merge --from-rehearsal <PATH> --wave <N>`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::git::{ok, ord_command};
use pqvcs_cli_test_support::m9_support::tree_digest;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir);
    cmd
}

fn run_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Output {
    ord_in(ord, dir, args).output().unwrap()
}

fn current_view(ord: &OrdHarness) -> View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

fn parse_json(text: &str) -> JsonValue {
    parse_with_options(
        text,
        ParseOptions {
            max_depth: 128,
            duplicate_keys: DuplicateKeyPolicy::Reject,
            surrogates: SurrogatePolicy::Decode,
            leading_zeros: LeadingZeroPolicy::Reject,
            numbers: NumberMode::U64Only,
        },
    )
    .unwrap()
}

fn extract_wave_tree(plan_json: &str, wave_num: u64) -> String {
    let root = parse_json(plan_json);
    let waves = root
        .as_object()
        .unwrap()
        .get("data")
        .unwrap()
        .as_object()
        .unwrap()
        .get("waves")
        .unwrap()
        .as_object()
        .unwrap()
        .get("waves")
        .unwrap()
        .as_array()
        .unwrap();
    for item in waves {
        let obj = item.as_object().unwrap();
        if obj.get("wave").and_then(JsonValue::as_u64) == Some(wave_num) {
            return obj
                .get("tree")
                .and_then(JsonValue::as_str)
                .unwrap()
                .to_owned();
        }
    }
    panic!("wave {wave_num} not found in plan JSON: {plan_json}");
}

/// Sets up a non-colocated Ord repository with a base commit on `main` and
/// three secondary workspaces:
/// - `agent-a`: adds `alpha.txt` and edits `shared.txt` line 1 -> "alpha"
/// - `agent-b`: adds `beta.txt` (disjoint from `agent-a` and `agent-c`)
/// - `agent-c`: edits `shared.txt` line 1 -> "gamma" (conflicts with `agent-a`)
struct WorkspaceFixture {
    ord: OrdHarness,
    ws_a: std::path::PathBuf,
    _ws_b: std::path::PathBuf,
    ws_c: std::path::PathBuf,
}

fn setup_workspace_fixture(name: &str) -> WorkspaceFixture {
    let ord = OrdHarness::new(name);
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("shared.txt"), b"line 1\nline 2\nline 3\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let parent = ord.work().parent().unwrap().to_path_buf();
    let ws_a = parent.join("ws-agent-a");
    let ws_b = parent.join("ws-agent-b");
    let ws_c = parent.join("ws-agent-c");

    for (path, ws_name) in [(&ws_a, "agent-a"), (&ws_b, "agent-b"), (&ws_c, "agent-c")] {
        ok(ord_command(
            &ord,
            &[
                "workspace",
                "add",
                path.to_str().unwrap(),
                "--name",
                ws_name,
            ],
        ));
    }

    fs::write(ws_a.join("alpha.txt"), b"from agent-a\n").unwrap();
    fs::write(ws_a.join("shared.txt"), b"alpha\nline 2\nline 3\n").unwrap();
    ok(ord_in(&ord, &ws_a, &["status"]));

    fs::write(ws_b.join("beta.txt"), b"from agent-b\n").unwrap();
    ok(ord_in(&ord, &ws_b, &["status"]));

    fs::write(ws_c.join("shared.txt"), b"gamma\nline 2\nline 3\n").unwrap();
    ok(ord_in(&ord, &ws_c, &["status"]));

    WorkspaceFixture {
        ord,
        ws_a,
        _ws_b: ws_b,
        ws_c,
    }
}

#[test]
fn rehearse_discovers_secondary_workspaces_and_preserves_read_only() {
    let fx = setup_workspace_fixture("m9-ws-discover");

    let before_tree = tree_digest(&fx.ord.work());
    let before_oplog = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();

    // 1. `ord rehearse inventory --json` discovers all secondary workspaces
    //    without manual `--candidate` flags and omits the default workspace.
    let inv_out = ord_command(&fx.ord, &["rehearse", "inventory", "--json"])
        .output()
        .unwrap();
    assert!(
        inv_out.status.success(),
        "inventory failed: {}",
        stderr(&inv_out)
    );
    let inv_json = stdout(&inv_out);
    assert_valid_against_schema(
        "docs/m9/schemas/rehearsal-inventory-v1.schema.json",
        &inv_json,
    );

    let inv_val = parse_json(&inv_json);
    let candidates = inv_val
        .as_object()
        .unwrap()
        .get("data")
        .unwrap()
        .as_object()
        .unwrap()
        .get("candidates")
        .unwrap()
        .as_array()
        .unwrap();

    let ws_names: Vec<&str> = candidates
        .iter()
        .filter_map(|c| {
            let obj = c.as_object()?;
            if obj.get("source")?.as_str()? == "ord-workspace" {
                assert_eq!(obj.get("state")?.as_str()?, "available");
                assert!(obj.get("head")?.as_str().is_some());
                assert!(obj.get("base")?.as_str().is_some());
                obj.get("name")?.as_str()
            } else {
                None
            }
        })
        .collect();
    assert_eq!(ws_names, vec!["agent-a", "agent-b", "agent-c"]);
    assert!(
        !candidates.iter().any(|c| {
            c.as_object()
                .and_then(|o| o.get("name"))
                .and_then(JsonValue::as_str)
                == Some("default")
        }),
        "default workspace must not be listed in rehearsal inventory"
    );

    // Human text output also lists `ord-workspace`.
    let inv_text = ok(ord_command(&fx.ord, &["rehearse", "inventory"]));
    let inv_text_str = String::from_utf8(inv_text.stdout).unwrap();
    assert!(inv_text_str.contains("ord-workspace"), "{inv_text_str}");
    assert!(inv_text_str.contains("agent-a"), "{inv_text_str}");

    // 2. `ord rehearse plan --json --base main` plans waves across workspaces
    //    and branches with zero repository mutations.
    let plan_out = ord_command(&fx.ord, &["rehearse", "plan", "--json", "--base", "main"])
        .output()
        .unwrap();
    assert!(
        plan_out.status.success(),
        "plan failed: {}",
        stderr(&plan_out)
    );
    let plan_json = stdout(&plan_out);
    assert_valid_against_schema("docs/m9/schemas/rehearsal-v1.schema.json", &plan_json);
    assert!(
        plan_json.contains("\"source\":\"ord-workspace\""),
        "{plan_json}"
    );
    assert!(
        plan_json.contains("\"real_conflict_waves\":2"),
        "{plan_json}"
    );

    // Strictly read-only: zero mutations to working copy or oplog.
    assert_eq!(before_tree, tree_digest(&fx.ord.work()));
    assert_eq!(
        before_oplog,
        fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
    );
}

#[test]
fn merge_from_rehearsal_dry_run_and_clean_wave_landing() {
    let fx = setup_workspace_fixture("m9-ws-land");

    let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
    let plan_out = ord_command(&fx.ord, &["rehearse", "plan", "--json", "--base", "main"])
        .output()
        .unwrap();
    assert!(plan_out.status.success(), "{}", stderr(&plan_out));
    let plan_json = stdout(&plan_out);
    fs::write(&plan_path, &plan_json).unwrap();
    let expected_wave1_tree = extract_wave_tree(&plan_json, 1);

    // Record repository state before `--dry-run`.
    let before_oplog = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
    let before_wc_state = fs::read(fx.ord.work().join(".ord/wc-state")).unwrap();
    let ws_before = current_view(&fx.ord).workspaces().to_vec();

    // 1. `--dry-run` (human text) previews the wave merge with zero mutations.
    let dry_text = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
            "--dry-run",
        ],
    )
    .output()
    .unwrap();
    assert!(dry_text.status.success(), "{}", stderr(&dry_text));
    let dry_text_out = stdout(&dry_text);
    assert!(
        dry_text_out.contains("would merge wave 1"),
        "{dry_text_out}"
    );
    assert!(dry_text_out.contains("alpha.txt"), "{dry_text_out}");
    assert!(dry_text_out.contains("beta.txt"), "{dry_text_out}");

    // 2. `--dry-run --json` emits `pqvcs/merge/v1` with `dry_run: true`.
    let dry_json_out = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
            "--dry-run",
            "--json",
        ],
    )
    .output()
    .unwrap();
    assert!(dry_json_out.status.success(), "{}", stderr(&dry_json_out));
    let dry_json = stdout(&dry_json_out);
    assert!(
        dry_json.contains("\"schema\":\"pqvcs/merge/v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"up_to_date\":false"), "{dry_json}");

    // Confirm zero mutations from both dry-runs.
    assert_eq!(
        before_oplog,
        fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
    );
    assert_eq!(
        before_wc_state,
        fs::read(fx.ord.work().join(".ord/wc-state")).unwrap()
    );
    assert!(!fx.ord.work().join("alpha.txt").exists());
    assert!(!fx.ord.work().join("beta.txt").exists());

    // 3. Land wave 1 with `--message` and `--json`.
    let land_out = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
            "-m",
            "Land verified wave 1",
            "--json",
        ],
    )
    .output()
    .unwrap();
    assert!(land_out.status.success(), "{}", stderr(&land_out));
    let land_json = stdout(&land_out);
    assert!(
        land_json.contains("\"schema\":\"pqvcs/merge/v1\""),
        "{land_json}"
    );
    assert!(land_json.contains("\"dry_run\":false"), "{land_json}");
    assert!(land_json.contains("\"conflicts\":[]"), "{land_json}");

    // Verify signed repository integrity.
    ok(ord_command(&fx.ord, &["verify"]));

    // Verify working copy files match the merged wave.
    assert_eq!(
        fs::read_to_string(fx.ord.work().join("alpha.txt")).unwrap(),
        "from agent-a\n"
    );
    assert_eq!(
        fs::read_to_string(fx.ord.work().join("beta.txt")).unwrap(),
        "from agent-b\n"
    );
    assert_eq!(
        fs::read_to_string(fx.ord.work().join("shared.txt")).unwrap(),
        "alpha\nline 2\nline 3\n"
    );

    // Inspect the recorded operation and merge Change.
    let repo = Repo::open(&fx.ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let last_op = idx.ops().last().unwrap();
    assert_eq!(last_op.op_type, op_type::MERGE);

    let view = current_view(&fx.ord);
    let main_id = view.branch(b"main").unwrap();
    let merge_change = Change::decode(&repo.store().get(main_id).unwrap()).unwrap();
    assert_eq!(merge_change.description, b"Land verified wave 1");
    assert_eq!(merge_change.tree.render(), expected_wave1_tree);
    assert!(
        merge_change.parents.len() >= 3,
        "expected base + agent-a + agent-b parents, got {:?}",
        merge_change.parents
    );

    // Secondary workspaces must NOT be mutated, refreshed, or forgotten.
    assert_eq!(view.workspaces(), ws_before.as_slice());
}

#[test]
fn merge_from_rehearsal_refuses_drift_with_zero_mutations() {
    // (a) Secondary workspace revision modified after planning.
    {
        let fx = setup_workspace_fixture("m9-ws-drift-ws");
        let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
        let plan_out = ok(ord_command(
            &fx.ord,
            &["rehearse", "plan", "--json", "--base", "main"],
        ));
        fs::write(&plan_path, &plan_out.stdout).unwrap();

        // Modify agent-a after planning.
        fs::write(fx.ws_a.join("alpha.txt"), b"edited after plan\n").unwrap();
        ok(ord_in(&fx.ord, &fx.ws_a, &["status"]));

        let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
        let res = ord_command(
            &fx.ord,
            &[
                "merge",
                "--from-rehearsal",
                plan_path.to_str().unwrap(),
                "--wave",
                "1",
            ],
        )
        .output()
        .unwrap();
        assert!(!res.status.success(), "must refuse drifted workspace");
        let err = stderr(&res);
        assert!(
            err.contains("ord workspace 'agent-a' moved"),
            "unexpected error: {err}"
        );
        assert_eq!(
            oplog_before,
            fs::read(fx.ord.work().join(".ord/oplog")).unwrap(),
            "drift refusal must perform zero repository mutations"
        );
    }

    // (b) Branch tip modified after planning.
    {
        let fx = setup_workspace_fixture("m9-ws-drift-branch");
        ok(ord_command(&fx.ord, &["branch", "create", "topic"]));
        ok(ord_command(&fx.ord, &["switch", "topic"]));
        fs::write(fx.ord.work().join("topic.txt"), b"v1\n").unwrap();
        ok(ord_command(&fx.ord, &["save", "-m", "topic v1"]));
        ok(ord_command(&fx.ord, &["switch", "main"]));

        let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
        let plan_out = ok(ord_command(
            &fx.ord,
            &["rehearse", "plan", "--json", "--base", "main"],
        ));
        fs::write(&plan_path, &plan_out.stdout).unwrap();

        // Advance `topic` branch after planning.
        ok(ord_command(&fx.ord, &["switch", "topic"]));
        fs::write(fx.ord.work().join("topic.txt"), b"v2\n").unwrap();
        ok(ord_command(&fx.ord, &["save", "-m", "topic v2"]));
        ok(ord_command(&fx.ord, &["switch", "main"]));

        let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
        let res = ord_command(
            &fx.ord,
            &[
                "merge",
                "--from-rehearsal",
                plan_path.to_str().unwrap(),
                "--wave",
                "1",
            ],
        )
        .output()
        .unwrap();
        assert!(!res.status.success(), "must refuse drifted branch");
        let err = stderr(&res);
        assert!(
            err.contains("ord branch 'topic' moved"),
            "unexpected error: {err}"
        );
        assert_eq!(
            oplog_before,
            fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
        );
    }

    // (c) Base revision modified after planning.
    {
        let fx = setup_workspace_fixture("m9-ws-drift-base");
        let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
        let plan_out = ok(ord_command(
            &fx.ord,
            &["rehearse", "plan", "--json", "--base", "main"],
        ));
        fs::write(&plan_path, &plan_out.stdout).unwrap();

        // Advance base (`main`) after planning.
        fs::write(fx.ord.work().join("base.txt"), b"base v2\n").unwrap();
        ok(ord_command(&fx.ord, &["save", "-m", "advance base"]));

        let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
        let res = ord_command(
            &fx.ord,
            &[
                "merge",
                "--from-rehearsal",
                plan_path.to_str().unwrap(),
                "--wave",
                "1",
            ],
        )
        .output()
        .unwrap();
        assert!(!res.status.success(), "must refuse drifted base");
        let err = stderr(&res);
        assert!(err.contains("stale rehearsal"), "unexpected error: {err}");
        assert_eq!(
            oplog_before,
            fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
        );
    }

    // (d) Tampered pinned `wave.tree` digest in JSON.
    {
        let fx = setup_workspace_fixture("m9-ws-drift-tree");
        let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
        let plan_out = ok(ord_command(
            &fx.ord,
            &["rehearse", "plan", "--json", "--base", "main"],
        ));
        let plan_json = String::from_utf8(plan_out.stdout).unwrap();
        let real_tree = extract_wave_tree(&plan_json, 1);
        let tampered_tree = if real_tree.ends_with('0') {
            format!("{}1", &real_tree[..real_tree.len() - 1])
        } else {
            format!("{}0", &real_tree[..real_tree.len() - 1])
        };
        let tampered_json = plan_json.replacen(&real_tree, &tampered_tree, 1);
        fs::write(&plan_path, tampered_json).unwrap();

        let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
        let res = ord_command(
            &fx.ord,
            &[
                "merge",
                "--from-rehearsal",
                plan_path.to_str().unwrap(),
                "--wave",
                "1",
            ],
        )
        .output()
        .unwrap();
        assert!(!res.status.success(), "must refuse tampered wave.tree");
        let err = stderr(&res);
        assert!(
            err.contains("does not match pinned wave tree"),
            "unexpected error: {err}"
        );
        assert_eq!(
            oplog_before,
            fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
        );
    }
}

#[test]
fn merge_from_rehearsal_fails_closed_on_invalid_inputs_and_package_workspace_drift() {
    let fx = setup_workspace_fixture("m9-ws-invalid");
    let parent = fx.ord.work().parent().unwrap().to_path_buf();
    let pairs_path = parent.join("pairs.json");
    let plan_path = parent.join("plan.json");
    let unverified_path = parent.join("unverified.json");

    let pairs_out = ok(ord_command(
        &fx.ord,
        &["rehearse", "pairs", "--json", "--base", "main"],
    ));
    fs::write(&pairs_path, &pairs_out.stdout).unwrap();

    let plan_out = ok(ord_command(
        &fx.ord,
        &["rehearse", "plan", "--json", "--base", "main"],
    ));
    let plan_json = String::from_utf8(plan_out.stdout).unwrap();
    fs::write(&plan_path, &plan_json).unwrap();
    fs::write(
        &unverified_path,
        plan_json.replacen("\"verified\":true", "\"verified\":false", 1),
    )
    .unwrap();

    // 1. Refuse `stage: "pairs"` file.
    let res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            pairs_path.to_str().unwrap(),
            "--wave",
            "1",
        ],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());
    assert!(
        stderr(&res).contains("expected stage 'plan'"),
        "{}",
        stderr(&res)
    );

    // 2. Refuse unverified wave.
    let res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            unverified_path.to_str().unwrap(),
            "--wave",
            "1",
        ],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());
    assert!(
        stderr(&res).contains("refusing unverified wave 1"),
        "{}",
        stderr(&res)
    );

    // 3. Refuse missing wave and wave 0.
    let res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "99",
        ],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());
    assert!(
        stderr(&res).contains("wave 99 was not found"),
        "{}",
        stderr(&res)
    );

    let res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "0",
        ],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());
    assert!(
        stderr(&res).contains("wave number must be at least 1"),
        "{}",
        stderr(&res)
    );

    // 4. Mutual exclusivity with positional revisions and `--wave` requirement.
    let res = ord_command(
        &fx.ord,
        &[
            "merge",
            "main",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
        ],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());

    let res = ord_command(
        &fx.ord,
        &["merge", "--from-rehearsal", plan_path.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(!res.status.success());

    // 5. `ord rehearse package --from-rehearsal` supports `ord-workspace` and
    //    rejects workspace drift.
    let pkg_ok = ord_command(
        &fx.ord,
        &[
            "rehearse",
            "package",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--candidate",
            "ord-workspace:agent-c",
            "--json",
        ],
    )
    .output()
    .unwrap();
    assert!(pkg_ok.status.success(), "{}", stderr(&pkg_ok));
    let pkg_json = stdout(&pkg_ok);
    assert_valid_against_schema("docs/m9/schemas/repair-package-v1.schema.json", &pkg_json);
    assert!(
        pkg_json.contains("\"source\":\"ord-workspace\""),
        "{pkg_json}"
    );

    // Modify agent-c -> repair package must refuse stale workspace!
    fs::write(fx.ws_c.join("shared.txt"), b"gamma-v2\nline 2\nline 3\n").unwrap();
    let _ = run_in(&fx.ord, &fx.ws_c, &["status"]);
    let pkg_stale = ord_command(
        &fx.ord,
        &[
            "rehearse",
            "package",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--candidate",
            "ord-workspace:agent-c",
            "--json",
        ],
    )
    .output()
    .unwrap();
    assert!(!pkg_stale.status.success());
    assert!(
        stderr(&pkg_stale).contains("ord workspace 'agent-c' moved"),
        "{}",
        stderr(&pkg_stale)
    );
}

#[test]
fn merge_from_rehearsal_scopes_drift_to_wave_and_supports_strict_all_candidates() {
    let fx = setup_workspace_fixture("m9-ws-scoped-drift");

    // Create two conflicting branches on `shared.txt`: `branch-a` lands in Wave 1
    // (alongside `agent-b`), while `branch-b`, `agent-a`, and `agent-c` land in later waves.
    for (name, content) in [
        ("branch-a", b"branch-a\nline 2\nline 3\n".as_slice()),
        ("branch-b", b"branch-b-v1\nline 2\nline 3\n".as_slice()),
    ] {
        ok(ord_command(&fx.ord, &["branch", "create", name]));
        ok(ord_command(&fx.ord, &["switch", name]));
        fs::write(fx.ord.work().join("shared.txt"), content).unwrap();
        ok(ord_command(&fx.ord, &["save", "-m", name]));
        ok(ord_command(&fx.ord, &["switch", "main"]));
    }

    let plan_path = fx.ord.work().parent().unwrap().join("plan.json");
    let plan_out = ok(ord_command(
        &fx.ord,
        &["rehearse", "plan", "--json", "--base", "main"],
    ));
    fs::write(&plan_path, &plan_out.stdout).unwrap();

    // Advance non-wave workspace (`agent-c`) and non-wave branch (`branch-b`) after planning.
    fs::write(fx.ws_c.join("shared.txt"), b"gamma-moved\nline 2\nline 3\n").unwrap();
    ok(ord_in(&fx.ord, &fx.ws_c, &["status"]));

    ok(ord_command(&fx.ord, &["switch", "branch-b"]));
    fs::write(
        fx.ord.work().join("shared.txt"),
        b"branch-b-v2\nline 2\nline 3\n",
    )
    .unwrap();
    ok(ord_command(&fx.ord, &["save", "-m", "branch-b v2"]));
    ok(ord_command(&fx.ord, &["switch", "main"]));

    // 1. `--strict-all-candidates` without `--from-rehearsal` is rejected by CLI parsing.
    let bad_cli = ord_command(&fx.ord, &["merge", "branch-b", "--strict-all-candidates"])
        .output()
        .unwrap();
    assert!(!bad_cli.status.success());

    // 2. `--strict-all-candidates` refuses Wave 1 when unrelated candidates moved, with zero mutations.
    let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
    let strict_res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
            "--strict-all-candidates",
        ],
    )
    .output()
    .unwrap();
    assert!(
        !strict_res.status.success(),
        "strict mode must refuse unrelated drift"
    );
    let strict_err = stderr(&strict_res);
    assert!(
        strict_err.contains("moved"),
        "expected stale candidate error, got: {strict_err}"
    );
    assert_eq!(
        oplog_before,
        fs::read(fx.ord.work().join(".ord/oplog")).unwrap(),
        "strict drift refusal must perform zero repository mutations"
    );

    // 3. Default scoped wave merge succeeds despite non-wave workspace and branch movement.
    let land_res = ord_command(
        &fx.ord,
        &[
            "merge",
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--wave",
            "1",
            "-m",
            "Land wave 1 alongside concurrent edits",
        ],
    )
    .output()
    .unwrap();
    assert!(land_res.status.success(), "{}", stderr(&land_res));
    assert_eq!(
        fs::read_to_string(fx.ord.work().join("shared.txt")).unwrap(),
        "branch-a\nline 2\nline 3\n"
    );
    assert_eq!(
        fs::read_to_string(fx.ord.work().join("beta.txt")).unwrap(),
        "from agent-b\n"
    );
    ok(ord_command(&fx.ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn merge_from_rehearsal_interactive_editor_and_non_interactive_guards() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_cli::commands::merge::MergeArgs;
    use pqvcs_cli::commands::{
        merge_from_rehearsal_with_terminal_for_test as merge_tty, RunContext,
    };
    use pqvcs_cli::test_env::EnvGuard;
    use pqvcs_keystore::KeyStore;

    let setup_plan = |name: &str| {
        let fx = setup_workspace_fixture(name);
        let plan = fx.ord.work().parent().unwrap().join("plan.json");
        let out = ok(ord_command(
            &fx.ord,
            &["rehearse", "plan", "--json", "--base", "main"],
        ));
        fs::write(&plan, &out.stdout).unwrap();
        let ctx = RunContext::resolve_from(&fx.ord.work(), &[], None).unwrap();
        let ks = KeyStore::file(fx.ord.key_dir());
        (fx, plan, ctx, ks)
    };
    let wave_args = |plan: &Path, message: Option<&str>, dry_run: bool| MergeArgs {
        revisions: Vec::new(),
        from_rehearsal: Some(plan.to_path_buf()),
        wave: Some(1),
        strict_all_candidates: false,
        message: (message.map(str::to_owned)).into(),
        no_ff: false,
        force: false,
        dry_run,
    };
    let helper_dir = pqvcs_cli_test_support::TestDir::new("m9-ws-editor-helpers");
    let ord_bin = pqvcs_cli_test_support::binary();
    let write_script = |name: &str, body: &str| {
        let p = helper_dir.path().join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };

    let (fx, plan_path, ctx, ks) = setup_plan("m9-ws-editor");
    let mut env = EnvGuard::new();
    env.remove("VISUAL");

    // 1. Empty message from $EDITOR aborts cleanly with zero oplog mutations.
    let empty_script = write_script("empty.sh", "#!/bin/sh\nprintf '\\n# comment\\n' > \"$1\"\n");
    env.set("EDITOR", empty_script.as_os_str());
    let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
    let err = merge_tty(&wave_args(&plan_path, None, false), &ctx, &ks, true).unwrap_err();
    assert!(err.to_string().contains("empty"), "unexpected error: {err}");
    assert_eq!(
        oplog_before,
        fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
    );

    // 2. `--dry-run` never launches $EDITOR even on a TTY without `-m`.
    let fail_marker = helper_dir.path().join("editor-invoked");
    let fail_script = write_script(
        "fail.sh",
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", fail_marker.display()),
    );
    env.set("EDITOR", fail_script.as_os_str());
    merge_tty(&wave_args(&plan_path, None, true), &ctx, &ks, true).unwrap();
    assert!(!fail_marker.exists(), "--dry-run must not launch $EDITOR");

    // 3. Interactive $EDITOR prompts with wave summary + parents, releases lock, and records entered message.
    let template_dump = helper_dir.path().join("wave-template.txt");
    let ok_script = write_script(
        "ok.sh",
        &format!(
            "#!/bin/sh\nset -e\n\
             cp \"$1\" '{}'\n\
             PQVCS_KEY_DIR='{}' '{}' -C '{}' status >/dev/null\n\
             printf 'Interactive wave 1 landing\\n# ignored\\n' > \"$1\"\n",
            template_dump.display(),
            fx.ord.key_dir().display(),
            ord_bin.display(),
            fx.ord.work().display(),
        ),
    );
    env.set("EDITOR", ok_script.as_os_str());
    merge_tty(&wave_args(&plan_path, None, false), &ctx, &ks, true).unwrap();

    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(
        template.contains("# Landing rehearsal wave 1:\n"),
        "{template}"
    );
    assert!(template.contains("# Merging parents:\n"), "{template}");
    let view = current_view(&fx.ord);
    let repo = Repo::open(&fx.ord.work(), LockMode::Read).unwrap();
    let merge_change =
        Change::decode(&repo.store().get(view.branch(b"main").unwrap()).unwrap()).unwrap();
    assert_eq!(merge_change.description, b"Interactive wave 1 landing");
    ok(ord_command(&fx.ord, &["verify"]));

    // 4. Wave member drift while $EDITOR is open aborts cleanly under write lock with zero merge op.
    let (fx2, plan2, ctx2, ks2) = setup_plan("m9-ws-editor-drift");
    let drift_script = write_script(
        "drift.sh",
        &format!(
            "#!/bin/sh\nset -e\n\
             printf 'drifted during editor\\n' > '{}'\n\
             PQVCS_KEY_DIR='{}' '{}' -C '{}' status >/dev/null\n\
             printf 'Should abort on post-editor drift\\n' > \"$1\"\n",
            fx2.ws_a.join("alpha.txt").display(),
            fx2.ord.key_dir().display(),
            ord_bin.display(),
            fx2.ws_a.display(),
        ),
    );
    env.set("EDITOR", drift_script.as_os_str());
    let err2 = merge_tty(&wave_args(&plan2, None, false), &ctx2, &ks2, true).unwrap_err();
    assert!(
        err2.to_string().contains("ord workspace 'agent-a' moved"),
        "{err2}"
    );
    let repo2 = Repo::open(&fx2.ord.work(), LockMode::Read).unwrap();
    let (idx2, _) = OpIndex::open_read_only(&repo2).unwrap();
    assert_ne!(idx2.ops().last().unwrap().op_type, op_type::MERGE);

    // 5. Non-TTY (`is_terminal = false`), `--json`, and `ORD_NON_INTERACTIVE=1` skip $EDITOR.
    env.set("EDITOR", fail_script.as_os_str());
    let (fx3, plan3, ctx3, ks3) = setup_plan("m9-ws-non-tty");
    merge_tty(&wave_args(&plan3, None, false), &ctx3, &ks3, false).unwrap();
    ok(ord_command(&fx3.ord, &["verify"]));

    let (fx4, plan4, ctx4, ks4) = setup_plan("m9-ws-non-interactive");
    env.set("ORD_NON_INTERACTIVE", "1");
    merge_tty(&wave_args(&plan4, None, false), &ctx4, &ks4, true).unwrap();
    env.remove("ORD_NON_INTERACTIVE");
    ok(ord_command(&fx4.ord, &["verify"]));

    let (fx5, plan5, ctx5, ks5) = setup_plan("m9-ws-json-no-editor");
    merge_tty(
        &wave_args(&plan5, None, false),
        &ctx5.with_json(true),
        &ks5,
        true,
    )
    .unwrap();
    assert!(
        !fail_marker.exists(),
        "non-interactive/--json must not launch $EDITOR"
    );
    ok(ord_command(&fx5.ord, &["verify"]));
}

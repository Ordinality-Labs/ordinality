//! Integration tests for `ord tag describe`, `ord tag list` filters/sorting,
//! and `ord log --shortlog [--summary] [--numbered]`.

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, PublicKeyFile, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use crate::m9_schema::assert_valid_against_schema;

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    pqvcs_cli_test_support::git::run_ord_in_process(ord, args)
}

fn ok_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    pqvcs_cli_test_support::git::ok_ord_in_process(ord, args)
}

#[test]
fn tag_describe_exact_descendant_filters_tie_breaking_and_always() {
    let ord = OrdHarness::shared("tag-describe");
    ok_ord(&ord, &["init", "--no-git"]);

    // Commit 1: base
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok_ord(&ord, &["save", "-m", "initial commit"]);

    // Before any tags exist: default fails, --always returns abbreviated prefix.
    let no_tag_err = run_ord(&ord, &["tag", "describe"]);
    assert_eq!(no_tag_err.status.code(), Some(1));
    assert!(
        stderr(&no_tag_err).contains("no matching"),
        "{}",
        stderr(&no_tag_err)
    );

    let always_text = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "--always", "--abbrev", "8"],
    ));
    let always_trimmed = always_text.trim();
    assert_eq!(always_trimmed.len(), 8, "{always_text}");
    assert!(always_trimmed.chars().all(|c| c.is_ascii_hexdigit()));

    let always_json = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "--always", "--abbrev", "8", "--json"],
    ));
    assert!(
        always_json.contains("\"command\":\"tag describe\""),
        "{always_json}"
    );
    assert!(always_json.contains("\"tag\":null"), "{always_json}");
    assert!(always_json.contains("\"distance\":null"), "{always_json}");
    assert!(always_json.contains("\"exact\":false"), "{always_json}");
    assert!(always_json.contains("\"tag_type\":null"), "{always_json}");
    assert!(
        always_json.contains(&format!("\"described\":\"{always_trimmed}\"")),
        "{always_json}"
    );

    // Add a lightweight tag on @- (commit 1). Default describe ignores lightweight tags.
    ok_ord(&ord, &["tag", "set", "lw-1", "-r", "@-"]);
    let lw_ignored = run_ord(&ord, &["tag", "describe", "@-"]);
    assert_eq!(lw_ignored.status.code(), Some(1));

    // With --tags, lightweight tag matches exactly (distance 0).
    let lw_exact = stdout(&ok_ord(&ord, &["tag", "describe", "@-", "--tags"]));
    assert_eq!(lw_exact.trim(), "lw-1");

    let lw_exact_json = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "@-", "--tags", "--json"],
    ));
    assert!(
        lw_exact_json.contains("\"tag\":\"lw-1\""),
        "{lw_exact_json}"
    );
    assert!(lw_exact_json.contains("\"distance\":0"), "{lw_exact_json}");
    assert!(lw_exact_json.contains("\"exact\":true"), "{lw_exact_json}");
    assert!(
        lw_exact_json.contains("\"tag_type\":\"lightweight\""),
        "{lw_exact_json}"
    );
    assert!(
        lw_exact_json.contains("\"described\":\"lw-1\""),
        "{lw_exact_json}"
    );

    // Add an annotated tag v1.0.0 on commit 1.
    ok_ord(
        &ord,
        &["tag", "set", "v1.0.0", "-r", "@-", "-m", "release 1.0.0"],
    );
    let exact_ann = stdout(&ok_ord(&ord, &["tag", "describe", "@-"]));
    assert_eq!(exact_ann.trim(), "v1.0.0");

    // Save two more commits so @- is at distance 2 from v1.0.0 and @ is at distance 3.
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    ok_ord(&ord, &["save", "-m", "second commit"]);
    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    ok_ord(&ord, &["save", "-m", "third commit"]);

    let desc_at = stdout(&ok_ord(&ord, &["tag", "describe", "--abbrev", "7"]));
    let desc_at_trimmed = desc_at.trim();
    assert!(
        desc_at_trimmed.starts_with("v1.0.0-3-g"),
        "expected v1.0.0-3-g<7hex>, got: {desc_at_trimmed}"
    );
    assert_eq!(
        desc_at_trimmed.len(),
        "v1.0.0-3-g".len() + 7,
        "{desc_at_trimmed}"
    );

    let desc_json = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "@-", "--abbrev", "7", "--json"],
    ));
    assert!(desc_json.contains("\"tag\":\"v1.0.0\""), "{desc_json}");
    assert!(desc_json.contains("\"distance\":2"), "{desc_json}");
    assert!(desc_json.contains("\"exact\":false"), "{desc_json}");
    assert!(
        desc_json.contains("\"tag_type\":\"annotated\""),
        "{desc_json}"
    );
    assert!(
        desc_json.contains("\"described\":\"v1.0.0-2-g"),
        "{desc_json}"
    );

    // --exact-match fails on descendant and succeeds on tagged revision.
    let exact_fail = run_ord(&ord, &["tag", "describe", "@-", "--exact-match"]);
    assert_eq!(exact_fail.status.code(), Some(1));
    let exact_ok = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "v1.0.0", "--exact-match"],
    ));
    assert_eq!(exact_ok.trim(), "v1.0.0");

    // --abbrev 0 suppresses -<distance>-g<rev>.
    let abbrev_zero = stdout(&ok_ord(&ord, &["tag", "describe", "@-", "--abbrev", "0"]));
    assert_eq!(abbrev_zero.trim(), "v1.0.0");

    // --match and --exclude filter candidate tags.
    ok_ord(
        &ord,
        &["tag", "set", "release-2", "-r", "@-", "-m", "release-2"],
    );
    // Nearest tag from @ is now release-2 (distance 1), but --match "v*" skips it -> v1.0.0 (distance 3).
    let matched_v = stdout(&ok_ord(&ord, &["tag", "describe", "--match", "v*"]));
    assert!(
        matched_v.trim().starts_with("v1.0.0-3-g"),
        "expected v1.0.0-3-g..., got: {matched_v}"
    );
    let excluded_rel = stdout(&ok_ord(
        &ord,
        &["tag", "describe", "--exclude", "release-*"],
    ));
    assert!(
        excluded_rel.trim().starts_with("v1.0.0-3-g"),
        "expected v1.0.0-3-g..., got: {excluded_rel}"
    );
}

#[test]
fn tag_list_globs_contains_points_at_and_sort_orders() {
    let ord = OrdHarness::shared("tag-list-filters");
    ok_ord(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), b"1\n").unwrap();
    ok_ord(&ord, &["save", "-m", "c1"]);
    ok_ord(&ord, &["tag", "set", "v1.2.0", "-r", "@-", "-m", "1.2.0"]);
    ok_ord(&ord, &["tag", "set", "other-1", "-r", "@-"]);

    fs::write(ord.work().join("f.txt"), b"2\n").unwrap();
    ok_ord(&ord, &["save", "-m", "c2"]);
    ok_ord(
        &ord,
        &["tag", "set", "v1.10.0-rc.1", "-r", "@-", "-m", "rc1"],
    );

    fs::write(ord.work().join("f.txt"), b"3\n").unwrap();
    ok_ord(&ord, &["save", "-m", "c3"]);
    ok_ord(&ord, &["tag", "set", "v1.10.0", "-r", "@-", "-m", "1.10.0"]);

    // Glob filter + semantic version descending sort (text).
    let ver_desc = stdout(&ok_ord(&ord, &["tag", "list", "v*", "--sort", "-version"]));
    let lines: Vec<&str> = ver_desc.lines().collect();
    assert_eq!(lines.len(), 3, "{ver_desc}");
    assert!(lines[0].starts_with("v1.10.0 "), "{lines:?}");
    assert!(lines[1].starts_with("v1.10.0-rc.1 "), "{lines:?}");
    assert!(lines[2].starts_with("v1.2.0 "), "{lines:?}");

    // Glob filter + --contains + --sort -version in JSON mode (preserving existing fields).
    let contains_json = stdout(&ok_ord(
        &ord,
        &[
            "tag",
            "list",
            "v*",
            "--contains",
            "v1.10.0-rc.1",
            "--sort",
            "-version",
            "--json",
        ],
    ));
    assert!(
        contains_json.contains("\"command\":\"tag list\""),
        "{contains_json}"
    );
    let pos_final = contains_json.find("\"name\":\"v1.10.0\"").unwrap();
    let pos_rc = contains_json.find("\"name\":\"v1.10.0-rc.1\"").unwrap();
    assert!(pos_final < pos_rc, "{contains_json}");
    assert!(
        !contains_json.contains("\"name\":\"v1.2.0\""),
        "{contains_json}"
    );
    assert!(
        !contains_json.contains("\"name\":\"other-1\""),
        "{contains_json}"
    );
    assert!(
        contains_json.contains("\"tag_type\":\"annotated\""),
        "{contains_json}"
    );
    assert!(
        contains_json.contains("\"signed\":false"),
        "{contains_json}"
    );

    // --points-at returns only tags pointing directly at v1.2.0's revision.
    let points = stdout(&ok_ord(&ord, &["tag", "list", "--points-at", "v1.2.0"]));
    assert!(points.contains("v1.2.0"), "{points}");
    assert!(points.contains("other-1"), "{points}");
    assert!(!points.contains("v1.10.0"), "{points}");

    // --sort -name reverses lexicographic order.
    let name_desc = stdout(&ok_ord(&ord, &["tag", "list", "v*", "--sort", "-name"]));
    let name_lines: Vec<&str> = name_desc.lines().collect();
    assert_eq!(name_lines.len(), 3, "{name_desc}");
    assert!(name_lines[0].starts_with("v1.2.0 "), "{name_lines:?}");
    assert!(name_lines[1].starts_with("v1.10.0-rc.1 "), "{name_lines:?}");
    assert!(name_lines[2].starts_with("v1.10.0 "), "{name_lines:?}");

    // --sort -creatordate puts newest tag first.
    let date_desc = stdout(&ok_ord(
        &ord,
        &["tag", "list", "v*", "--sort", "-creatordate"],
    ));
    let date_lines: Vec<&str> = date_desc.lines().collect();
    assert_eq!(date_lines.len(), 3, "{date_desc}");
    assert!(date_lines[0].starts_with("v1.10.0 "), "{date_lines:?}");
}

#[test]
fn log_shortlog_groups_humans_and_agents_with_signatures_and_json() {
    let ord = OrdHarness::shared("log-shortlog");
    ok_ord(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
    ok_ord(&ord, &["save", "-m", "base release"]);
    ok_ord(&ord, &["tag", "set", "v1.0.0", "-r", "@-", "-m", "v1.0.0"]);

    // Human commit 1 & 2 after v1.0.0
    fs::write(ord.work().join("file.txt"), b"human1\n").unwrap();
    ok_ord(&ord, &["save", "-m", "add feature alpha\n\nbody line"]);
    fs::write(ord.work().join("file.txt"), b"human2\n").unwrap();
    ok_ord(&ord, &["save", "-m", "fix edge case beta"]);

    // Record a delegated agent commit directly using a valid DelegationRecord
    // so both human and agent groups exist in v1.0.0..v2.0.0.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let mut idx = OpIndex::open(&repo).unwrap().0;
        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
        let wc_id = view.default_working_copy().clone();
        let wc_change = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
        let parent_id = wc_change.parents.first().unwrap().clone();
        let parent_change = Change::decode(&repo.store().get(&parent_id).unwrap()).unwrap();

        let now = SystemClock.now();
        let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir());
        let device = pqvcs_cli::keys::current_signer(&repo, &key_store, now).unwrap();
        let profile = repo.config().profile;
        let (agent_kp, _) = KeyPair::generate_exportable(profile).unwrap();
        let run_id = [0xABu8; 16];
        let del_rec = DelegationRecord {
            delegator: device.key().key_id(),
            agent_public_key: agent_kp.public().clone(),
            agent_run: run_id.to_vec(),
            workload: b"release-bot".to_vec(),
            scopes: vec![DelegationScope {
                repository: repo.config().repository.to_vec(),
                patterns: Vec::new(),
                actions: vec![ActionType::Land],
            }],
            not_before: now.saturating_sub(1_000),
            expiry: now.saturating_add(3_600_000),
        };
        let signed_del = SignedRecord::sign(&del_rec, device.key(), profile).unwrap();
        let del_entry_id = signed_del.entry_id(repo.config().hash).to_vec();
        let run_dir = repo.dir().join("runs").join(hex::encode(run_id));
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(
            run_dir.join("delegation"),
            StoredRecord::from_signed(&signed_del).encode().unwrap(),
        )
        .unwrap();
        let agent_pk_file = PublicKeyFile {
            key: agent_kp.public().clone(),
        };
        let signer_path = repo
            .dir()
            .join("signers")
            .join(hex::encode(agent_kp.public().key_id().as_bytes()));
        fs::write(signer_path, agent_pk_file.encode().unwrap()).unwrap();

        let agent_change = Change {
            id: ChangeId([0x42; 16]),
            parents: vec![parent_id],
            predecessors: Vec::new(),
            tree: parent_change.tree.clone(),
            time: now,
            description: b"automated changelog polish".to_vec(),
        };
        let agent_rev_id = repo.store().put(&agent_change.encode().unwrap()).unwrap();
        let next_wc = Change {
            id: wc_change.id,
            parents: vec![agent_rev_id.clone()],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            time: now,
            description: Vec::new(),
        };
        let next_wc_id = repo.store().put(&next_wc.encode().unwrap()).unwrap();
        let next_view = View::new_with_tag_objects(
            next_wc_id.clone(),
            view.branches().to_vec(),
            view.tags().to_vec(),
            view.workspaces().to_vec(),
            view.tag_objects().to_vec(),
        )
        .unwrap();
        let agent_signer = Signer::Agent {
            key: agent_kp,
            delegation: signed_del,
            delegation_id: del_entry_id,
            run: run_id,
        };
        record(
            &repo,
            &mut idx,
            &agent_signer,
            op_type::SAVE,
            &next_view,
            &[agent_rev_id, next_wc_id],
            None,
        )
        .unwrap();
    }

    ok_ord(&ord, &["tag", "set", "v2.0.0", "-r", "@-", "-m", "v2.0.0"]);

    // 1. Text mode: grouped by human signer and agent run, first-line titles only.
    let shortlog_text = stdout(&ok_ord(
        &ord,
        &["log", "-r", "v1.0.0..v2.0.0", "--shortlog"],
    ));
    assert!(shortlog_text.contains("you "), "{shortlog_text}");
    assert!(shortlog_text.contains("(2):"), "{shortlog_text}");
    assert!(
        shortlog_text.contains("add feature alpha"),
        "{shortlog_text}"
    );
    assert!(!shortlog_text.contains("body line"), "{shortlog_text}");
    assert!(
        shortlog_text.contains("fix edge case beta"),
        "{shortlog_text}"
    );
    assert!(
        shortlog_text.contains("agent abababab release-bot"),
        "{shortlog_text}"
    );
    assert!(
        shortlog_text.contains("automated changelog polish"),
        "{shortlog_text}"
    );

    // 2. --shortlog --summary --numbered shows counts only, sorted descending.
    let summary_text = stdout(&ok_ord(
        &ord,
        &[
            "log",
            "-r",
            "v1.0.0..v2.0.0",
            "--shortlog",
            "--summary",
            "--numbered",
        ],
    ));
    let summary_lines: Vec<&str> = summary_text.lines().collect();
    assert_eq!(summary_lines.len(), 2, "{summary_text}");
    assert!(summary_lines[0].contains("2  you "), "{summary_lines:?}");
    assert!(
        summary_lines[1].contains("1  agent abababab release-bot"),
        "{summary_lines:?}"
    );
    assert!(
        !summary_text.contains("add feature alpha"),
        "{summary_text}"
    );

    // 3. --shortlog --show-signature includes verified trust & signature badges.
    let sig_text = stdout(&ok_ord(
        &ord,
        &[
            "log",
            "-r",
            "v1.0.0..v2.0.0",
            "--shortlog",
            "--show-signature",
        ],
    ));
    assert!(sig_text.contains("[verified]"), "{sig_text}");
    assert!(
        sig_text.contains("[trusted]") || sig_text.contains("[untrusted]"),
        "{sig_text}"
    );

    // 4. --shortlog --json validates against log-v1.schema.json.
    let shortlog_json = stdout(&ok_ord(
        &ord,
        &[
            "log",
            "-r",
            "v1.0.0..v2.0.0",
            "--shortlog",
            "--show-signature",
            "--json",
        ],
    ));
    assert!(
        shortlog_json.contains("\"schema\":\"pqvcs/log/v1\""),
        "{shortlog_json}"
    );
    assert!(
        shortlog_json.contains("\"mode\":\"shortlog\""),
        "{shortlog_json}"
    );
    assert!(
        shortlog_json.contains("\"total_revisions\":3"),
        "{shortlog_json}"
    );
    assert!(
        shortlog_json.contains("\"kind\":\"human\""),
        "{shortlog_json}"
    );
    assert!(
        shortlog_json.contains("\"kind\":\"agent\""),
        "{shortlog_json}"
    );
    assert!(
        shortlog_json.contains("\"workload\":\"release-bot\""),
        "{shortlog_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &shortlog_json);

    // 5. Empty range in --shortlog --json also validates against schema.
    let empty_json = stdout(&ok_ord(
        &ord,
        &["log", "-r", "v2.0.0..v2.0.0", "--shortlog", "--json"],
    ));
    assert!(empty_json.contains("\"total_revisions\":0"), "{empty_json}");
    assert_valid_against_schema("docs/m9/schemas/log-v1.schema.json", &empty_json);

    // 6. Incompatible flag combinations are rejected clearly.
    for bad_args in [
        &["log", "--shortlog", "--ops"][..],
        &["log", "--shortlog", "--patch"][..],
        &["log", "--shortlog", "--format", "dot"][..],
        &["log", "--summary"][..],
        &["log", "--numbered"][..],
    ] {
        let out = run_ord(&ord, bad_args);
        assert_ne!(out.status.code(), Some(0), "expected {bad_args:?} to fail");
    }
}

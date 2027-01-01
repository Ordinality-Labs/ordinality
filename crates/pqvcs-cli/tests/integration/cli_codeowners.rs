//! End-to-end integration tests for offline `CODEOWNERS` routing and checks:
//! - `ord who --owners <path>` (text and `pqvcs/who/v1` JSON)
//! - `ord pr create --stack --auto-reviewers --dry-run` (per-branch routing, dedup, validation)
//! - `ord pr check` / `ord pr check --require-owners` (advisory vs blocked exit code 1)

use std::fs;

use crate::in_process_runner::run_ord_in_process;
use pqvcs_cli_test_support::git::colocated_with_remote;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
    run_ord_in_process(ord, args)
}

#[test]
fn cli_who_owners_text_and_json_reports_rules_and_unowned_state() {
    let ord = colocated_with_remote("who-owners", "git@github.com:acme/widgets.git");

    // No CODEOWNERS file yet: reports unowned cleanly in both text and JSON.
    let missing_text = run_ord(&ord, &["who", "--owners", "crates/api/lib.rs"]);
    assert!(missing_text.status.success(), "{missing_text:?}");
    let text = stdout(&missing_text);
    assert!(text.contains("Path: crates/api/lib.rs"), "{text}");
    assert!(text.contains("none found"), "{text}");
    assert!(text.contains("unowned"), "{text}");

    let missing_json = run_ord(&ord, &["who", "--owners", "--json", "crates/api/lib.rs"]);
    assert!(missing_json.status.success(), "{missing_json:?}");
    let j = stdout(&missing_json);
    assert!(j.contains("\"schema\":\"pqvcs/who/v1\""), "{j}");
    assert!(j.contains("\"mode\":\"owners\""), "{j}");
    assert!(j.contains("\"path\":\"crates/api/lib.rs\""), "{j}");
    assert!(j.contains("\"codeowners_path\":null"), "{j}");
    assert!(j.contains("\"owned\":false"), "{j}");
    assert!(j.contains("\"matched_rule\":null"), "{j}");
    assert!(j.contains("\"owners\":[]"), "{j}");

    // Add .github/CODEOWNERS with last-match-wins and empty-owner unassignment.
    fs::create_dir_all(ord.work().join(".github")).expect("mkdir .github");
    fs::write(
        ord.work().join(".github/CODEOWNERS"),
        "\
# Global default
* @default-team
crates/api/ @api-team @alice
docs/generated/
",
    )
    .expect("write CODEOWNERS");

    let owned_text = run_ord(&ord, &["who", "--owners", "crates/api/lib.rs"]);
    assert!(owned_text.status.success(), "{owned_text:?}");
    let text = stdout(&owned_text);
    assert!(text.contains(".github/CODEOWNERS:3"), "{text}");
    assert!(text.contains("Pattern: crates/api/"), "{text}");
    assert!(text.contains("Owners: @api-team, @alice"), "{text}");

    let owned_json = run_ord(&ord, &["who", "--owners", "--json", "crates/api/lib.rs"]);
    assert!(owned_json.status.success(), "{owned_json:?}");
    let j = stdout(&owned_json);
    assert!(j.contains("\"schema\":\"pqvcs/who/v1\""), "{j}");
    assert!(j.contains("\"mode\":\"owners\""), "{j}");
    assert!(
        j.contains("\"codeowners_path\":\".github/CODEOWNERS\""),
        "{j}"
    );
    assert!(j.contains("\"owned\":true"), "{j}");
    assert!(
        j.contains("\"matched_rule\":{\"line\":3,\"pattern\":\"crates/api/\"}"),
        "{j}"
    );
    assert!(j.contains("\"owners\":[\"@api-team\",\"@alice\"]"), "{j}");

    // Empty-owner rule unassigns docs/generated/*
    let unowned_json = run_ord(
        &ord,
        &["who", "--owners", "--json", "docs/generated/api.md"],
    );
    assert!(unowned_json.status.success(), "{unowned_json:?}");
    let j = stdout(&unowned_json);
    assert!(
        j.contains("\"codeowners_path\":\".github/CODEOWNERS\""),
        "{j}"
    );
    assert!(j.contains("\"owned\":false"), "{j}");
    assert!(j.contains("\"matched_rule\":null"), "{j}");
    assert!(j.contains("\"owners\":[]"), "{j}");
}

#[test]
fn cli_pr_create_stack_auto_reviewers_dry_run_routes_per_branch_and_deduplicates() {
    let ord = colocated_with_remote("pr-create-auto-rev", "git@github.com:acme/widgets.git");

    // Seed CODEOWNERS on main.
    fs::create_dir_all(ord.work().join(".github")).expect("mkdir .github");
    fs::write(
        ord.work().join(".github/CODEOWNERS"),
        "\
crates/api/ @api-team
crates/ui/ @ui-team @shared-lead
docs/ @docs-team
",
    )
    .expect("write CODEOWNERS");
    let save_base = run_ord(&ord, &["save", "-m", "add codeowners"]);
    assert!(save_base.status.success(), "{save_base:?}");

    // Branch 1: edits crates/api/
    let b1 = run_ord(&ord, &["switch", "-c", "feat/api"]);
    assert!(b1.status.success(), "{b1:?}");
    fs::create_dir_all(ord.work().join("crates/api")).expect("mkdir api");
    fs::write(ord.work().join("crates/api/handler.rs"), "pub fn h() {}\n").expect("write api");
    let s1 = run_ord(&ord, &["save", "-m", "api handler"]);
    assert!(s1.status.success(), "{s1:?}");

    // Branch 2 (stacked on feat/api): edits crates/ui/
    let b2 = run_ord(&ord, &["switch", "-c", "feat/ui"]);
    assert!(b2.status.success(), "{b2:?}");
    fs::create_dir_all(ord.work().join("crates/ui")).expect("mkdir ui");
    fs::write(ord.work().join("crates/ui/view.rs"), "pub fn v() {}\n").expect("write ui");
    let s2 = run_ord(&ord, &["save", "-m", "ui view"]);
    assert!(s2.status.success(), "{s2:?}");

    // Branch 3 (stacked on feat/ui): edits docs/
    let b3 = run_ord(&ord, &["switch", "-c", "feat/docs"]);
    assert!(b3.status.success(), "{b3:?}");
    fs::create_dir_all(ord.work().join("docs")).expect("mkdir docs");
    fs::write(ord.work().join("docs/guide.md"), "# Guide\n").expect("write docs");
    let s3 = run_ord(&ord, &["save", "-m", "docs guide"]);
    assert!(s3.status.success(), "{s3:?}");

    // Dry-run stack creation with --auto-reviewers and explicit --reviewer @shared-lead.
    let dry_json = run_ord(
        &ord,
        &[
            "pr",
            "create",
            "--stack",
            "--base",
            "main",
            "--auto-reviewers",
            "--reviewer",
            "@shared-lead",
            "--dry-run",
            "--json",
        ],
    );
    assert!(dry_json.status.success(), "{dry_json:?}");
    let out = stdout(&dry_json);
    assert!(out.contains("\"stack\":true"), "{out}");
    assert!(out.contains("\"dry_run\":true"), "{out}");

    // Split requests by head_ref to assert distinct per-branch reviewer routing & deduplication.
    let api_pos = out.find("\"head_ref\":\"feat/api\"").expect("feat/api");
    let ui_pos = out.find("\"head_ref\":\"feat/ui\"").expect("feat/ui");
    let docs_pos = out.find("\"head_ref\":\"feat/docs\"").expect("feat/docs");
    assert!(api_pos < ui_pos && ui_pos < docs_pos, "{out}");

    let api_slice = &out[api_pos..ui_pos];
    let ui_slice = &out[ui_pos..docs_pos];
    let docs_slice = &out[docs_pos..];

    assert!(
        api_slice.contains("\"reviewers\":[\"@shared-lead\",\"@api-team\"]"),
        "{api_slice}"
    );
    assert!(!api_slice.contains("@ui-team"), "{api_slice}");
    assert!(!api_slice.contains("@docs-team"), "{api_slice}");

    // @shared-lead is merged without duplication with @ui-team.
    assert!(
        ui_slice.contains("\"reviewers\":[\"@shared-lead\",\"@ui-team\"]"),
        "{ui_slice}"
    );
    assert_eq!(ui_slice.matches("@shared-lead").count(), 2, "{ui_slice}"); // once in reviewers, once in command
    assert!(!ui_slice.contains("@api-team"), "{ui_slice}");
    assert!(!ui_slice.contains("@docs-team"), "{ui_slice}");

    assert!(
        docs_slice.contains("\"reviewers\":[\"@shared-lead\",\"@docs-team\"]"),
        "{docs_slice}"
    );
    assert!(!docs_slice.contains("@api-team"), "{docs_slice}");
    assert!(!docs_slice.contains("@ui-team"), "{docs_slice}");

    // Malformed owner handle in CODEOWNERS is rejected before invoking forge CLIs.
    fs::write(
        ord.work().join(".github/CODEOWNERS"),
        "docs/ --malicious-flag\n",
    )
    .expect("write malformed CODEOWNERS");
    let bad = run_ord(
        &ord,
        &[
            "pr",
            "create",
            "--head",
            "feat/docs",
            "--base",
            "feat/ui",
            "--auto-reviewers",
            "--dry-run",
        ],
    );
    assert!(!bad.status.success(), "expected invalid handle error");
    let err = stderr(&bad);
    assert!(err.contains("invalid reviewer"), "{err}");
}

#[test]
fn cli_pr_check_reports_ownership_and_blocks_only_with_require_owners() {
    let ord = colocated_with_remote("pr-check-owners", "git@github.com:acme/widgets.git");

    fs::create_dir_all(ord.work().join(".github")).expect("mkdir .github");
    fs::write(
        ord.work().join(".github/CODEOWNERS"),
        "crates/api/ @api-team\n",
    )
    .expect("write CODEOWNERS");
    let save_base = run_ord(&ord, &["save", "-m", "add codeowners"]);
    assert!(save_base.status.success(), "{save_base:?}");

    // Branch with one owned file and one unowned file.
    let b_mixed = run_ord(&ord, &["switch", "-c", "feat/mixed"]);
    assert!(b_mixed.status.success(), "{b_mixed:?}");
    fs::create_dir_all(ord.work().join("crates/api")).expect("mkdir api");
    fs::create_dir_all(ord.work().join("notes")).expect("mkdir notes");
    fs::write(ord.work().join("crates/api/mod.rs"), "pub fn a() {}\n").expect("write api");
    fs::write(ord.work().join("notes/todo.txt"), "unowned\n").expect("write notes");
    let s_mixed = run_ord(&ord, &["save", "-m", "mixed changes"]);
    assert!(s_mixed.status.success(), "{s_mixed:?}");

    // Default `ord pr check --json` stays `ready` (exit 0) even with unowned paths.
    let advisory = run_ord(
        &ord,
        &[
            "pr",
            "check",
            "--head",
            "feat/mixed",
            "--base",
            "main",
            "--json",
        ],
    );
    assert!(advisory.status.success(), "{advisory:?}");
    let adv_out = stdout(&advisory);
    assert!(adv_out.contains("\"status\":\"ready\""), "{adv_out}");
    assert!(
        adv_out.contains("\"codeowners_path\":\".github/CODEOWNERS\""),
        "{adv_out}"
    );
    assert!(
        adv_out.contains("\"required_owners\":[\"@api-team\"]"),
        "{adv_out}"
    );
    assert!(
        adv_out.contains("\"unowned_paths\":[\"notes/todo.txt\"]"),
        "{adv_out}"
    );
    assert!(adv_out.contains("\"required\":false"), "{adv_out}");

    // `ord pr check --require-owners --json` returns `blocked` (exit code 1).
    let blocked = run_ord(
        &ord,
        &[
            "pr",
            "check",
            "--head",
            "feat/mixed",
            "--base",
            "main",
            "--require-owners",
            "--json",
        ],
    );
    assert_eq!(blocked.status.code(), Some(1), "{blocked:?}");
    let blk_out = stdout(&blocked);
    assert!(blk_out.contains("\"status\":\"blocked\""), "{blk_out}");
    assert!(blk_out.contains("\"required\":true"), "{blk_out}");
    assert!(
        blk_out.contains("\"unowned_paths\":[\"notes/todo.txt\"]"),
        "{blk_out}"
    );

    // Human-readable output includes Owners section and unowned paths.
    let blocked_text = run_ord(
        &ord,
        &[
            "pr",
            "check",
            "--head",
            "feat/mixed",
            "--base",
            "main",
            "--require-owners",
        ],
    );
    assert_eq!(blocked_text.status.code(), Some(1), "{blocked_text:?}");
    let text = stdout(&blocked_text);
    assert!(text.contains("BLOCKED"), "{text}");
    assert!(text.contains("Owners:"), "{text}");
    assert!(text.contains("@api-team"), "{text}");
    assert!(text.contains("notes/todo.txt"), "{text}");

    // Branch with only owned files passes `--require-owners` with exit 0.
    let sw = run_ord(&ord, &["switch", "main"]);
    assert!(sw.status.success(), "{sw:?}");
    let b_owned = run_ord(&ord, &["switch", "-c", "feat/owned"]);
    assert!(b_owned.status.success(), "{b_owned:?}");
    fs::create_dir_all(ord.work().join("crates/api")).expect("mkdir api");
    fs::write(ord.work().join("crates/api/owned.rs"), "pub fn b() {}\n").expect("write owned");
    let s_owned = run_ord(&ord, &["save", "-m", "owned change"]);
    assert!(s_owned.status.success(), "{s_owned:?}");

    let ready = run_ord(
        &ord,
        &[
            "pr",
            "check",
            "--head",
            "feat/owned",
            "--base",
            "main",
            "--require-owners",
            "--json",
        ],
    );
    assert!(ready.status.success(), "{ready:?}");
    let ready_out = stdout(&ready);
    assert!(ready_out.contains("\"status\":\"ready\""), "{ready_out}");
    assert!(
        ready_out.contains("\"required_owners\":[\"@api-team\"]"),
        "{ready_out}"
    );
    assert!(ready_out.contains("\"unowned_paths\":[]"), "{ready_out}");
}

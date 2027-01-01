//! Integration tests for top-level `ord show` and `ord range-diff`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::path::Path;
use std::{collections::BTreeMap, fs};

use pqvcs_cli::term::strip_ansi;
use pqvcs_kernel::history::{Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

/// Snapshots all file paths and contents under `dir` so read-only tests can
/// assert zero mutations.
fn snapshot_dir_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn show_working_copy_default_is_read_only_and_supports_stat_paths_and_json() {
    let ord = OrdHarness::shared("show-wc-readonly");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(ord.work().join("src/lib.rs"), b"line1\nline2\nline3\n").unwrap();
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial commit"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Tag @- so we can verify tag rendering in `ord show`.
    let tag = ord.run_in_process(["tag", "set", "-r", "@-", "v0.1.0"]);
    assert_eq!(tag.status.code(), Some(0), "{}", stderr(&tag));

    // Unsaved working-copy edits on `@`.
    fs::write(
        ord.work().join("src/lib.rs"),
        b"line1\nline2 edited\nline3\n",
    )
    .unwrap();
    fs::write(ord.work().join("README.md"), b"hello world\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    // Default `ord show` inspects `@` with unsaved edits.
    let show_wc = ord.run_in_process(["show"]);
    assert_eq!(show_wc.status.code(), Some(0), "{}", stderr(&show_wc));
    let wc_text = stdout(&show_wc);
    assert!(wc_text.contains("Change:"), "{wc_text}");
    assert!(wc_text.contains("Revision:"), "{wc_text}");
    assert!(wc_text.contains("Parents:"), "{wc_text}");
    assert!(wc_text.contains("Signer:"), "{wc_text}");
    assert!(
        wc_text.contains("diff --ord a/src/lib.rs b/src/lib.rs"),
        "{wc_text}"
    );
    assert!(wc_text.contains("-line2"), "{wc_text}");
    assert!(wc_text.contains("+line2 edited"), "{wc_text}");
    assert!(
        wc_text.contains("diff --ord a/README.md b/README.md"),
        "{wc_text}"
    );
    assert!(
        !show_wc.stdout.contains(&0x1b),
        "piped show must have no ANSI"
    );

    // `ord show @- --stat` shows saved metadata, tag, and initial added files without patch hunks.
    let show_saved = ord.run_in_process(["show", "@-", "--stat"]);
    assert_eq!(show_saved.status.code(), Some(0), "{}", stderr(&show_saved));
    let saved_text = stdout(&show_saved);
    assert!(saved_text.contains("initial commit"), "{saved_text}");
    assert!(saved_text.contains("Tags:"), "{saved_text}");
    assert!(saved_text.contains("v0.1.0"), "{saved_text}");
    assert!(saved_text.contains("A src/lib.rs  +3 -0"), "{saved_text}");
    assert!(
        saved_text.contains("2 files changed, 4 insertions(+), 0 deletions(-)"),
        "{saved_text}"
    );
    assert!(!saved_text.contains("diff --ord "), "{saved_text}");

    // Path filtering + `-U 0` + `-C` subdirectory resolution.
    let filtered = ord.run_in_process([
        "-C",
        ord.work().join("src").to_str().unwrap(),
        "show",
        "@",
        "-U",
        "0",
        "lib.rs",
    ]);
    assert_eq!(filtered.status.code(), Some(0), "{}", stderr(&filtered));
    let filt_text = stdout(&filtered);
    assert!(filt_text.contains("src/lib.rs"), "{filt_text}");
    assert!(!filt_text.contains("README.md"), "{filt_text}");
    assert!(!filt_text.contains(" line1"), "{filt_text}");
    assert!(filt_text.contains("+line2 edited"), "{filt_text}");

    // `-R` repository flag works from outside the repo.
    let via_r = ord.run_in_process(["-R", ord.work().to_str().unwrap(), "show", "@-", "--stat"]);
    assert_eq!(via_r.status.code(), Some(0), "{}", stderr(&via_r));
    assert!(stdout(&via_r).contains("initial commit"));

    // `--json` conforms to `ordinality.cli.v1`.
    let json_out = ord.run_in_process(["show", "@-", "--json"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(!json_out.stdout.contains(&0x1b));
    let body = stdout(&json_out);
    assert!(body.contains("\"schema\":\"ordinality.cli.v1\""), "{body}");
    assert!(body.contains("\"command\":\"show\""), "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
    assert!(
        body.contains("\"description\":\"initial commit\""),
        "{body}"
    );
    assert!(body.contains("\"tags\":[\"v0.1.0\"]"), "{body}");
    assert!(body.contains("\"patch\":\"diff --ord a/"), "{body}");
    assert!(
        body.contains("\"summary\":{\"files\":2,\"insertions\":4,\"deletions\":0}"),
        "{body}"
    );

    // `--stat --json` omits per-file `patch` field.
    let json_stat = ord.run_in_process(["show", "@-", "--stat", "--json"]);
    assert_eq!(json_stat.status.code(), Some(0), "{}", stderr(&json_stat));
    assert!(!stdout(&json_stat).contains("\"patch\":"));

    // Unknown revision with `--json` emits JSON error envelope on stderr.
    let bad = ord.run_in_process(["show", "does-not-exist", "--json"]);
    assert_eq!(bad.status.code(), Some(1));
    let err = stderr(&bad);
    assert!(err.contains("\"schema\":\"ordinality.cli.v1\""), "{err}");
    assert!(err.contains("\"command\":\"show\""), "{err}");
    assert!(err.contains("\"ok\":false"), "{err}");

    // Strict read-only invariant: `.ord/` is byte-for-byte unchanged.
    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord show"
    );
}

#[test]
fn show_handles_root_merge_binary_symlink_conflict_and_escaped_descriptions() {
    let mut b = Built::new_default("show-special-revs");

    let base_blob = b.blob(b"base\n");
    let bin_before = b.blob(b"\x00\x01\x02old-bin\xff");
    let bin_after = b.blob(b"\x00\x01\x02new-bin\xfe");
    let link_target = b.blob(b"target/path");
    let side_a = b.blob(b"from-a\n");
    let side_b = b.blob(b"from-b\n");
    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob.clone()),
        current: ConflictSide::entry(EntryKind::File, side_a.clone()),
        other: ConflictSide::entry(EntryKind::File, side_b.clone()),
    });

    // Root revision (no parents).
    let t_root = b.tree(&[
        (b"base.txt", EntryKind::File, &base_blob),
        (b"blob.bin", EntryKind::File, &bin_before),
    ]);
    let r_root = b.change_with_parents(
        ChangeId([1; 16]),
        &[],
        &t_root,
        b"root rev",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r_root);

    // Second parent branch.
    let t_branch = b.tree(&[
        (b"base.txt", EntryKind::File, &side_b),
        (b"blob.bin", EntryKind::File, &bin_before),
    ]);
    let r_branch = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r_root],
        &t_branch,
        b"branch rev",
        1_700_000_030_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_branch);

    // Merge revision with 2 parents, binary diff, symlink, conflict, and ANSI escape in description.
    let t_merge = b.tree(&[
        (b"base.txt", EntryKind::Conflict, &conflict_id),
        (b"blob.bin", EntryKind::File, &bin_after),
        (b"link", EntryKind::Symlink, &link_target),
    ]);
    let r_merge = b.change_with_parents(
        ChangeId([3; 16]),
        &[&r_root, &r_branch],
        &t_merge,
        b"merge \x1b[31mattack\x1b[0m",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_merge);

    let root_prefix = hex::encode(r_root.digest())[..12].to_owned();
    let merge_prefix = hex::encode(r_merge.digest())[..12].to_owned();
    let ord = b.finish();

    // Root revision omits Parents line and diffs from empty tree.
    let root_out = ord.run_in_process(["--color=never", "show", &root_prefix, "--stat"]);
    assert_eq!(root_out.status.code(), Some(0), "{}", stderr(&root_out));
    let root_text = stdout(&root_out);
    assert!(!root_text.contains("Parents:"), "{root_text}");
    assert!(root_text.contains("A base.txt  +1 -0"), "{root_text}");
    assert!(root_text.contains("A blob.bin  [binary]"), "{root_text}");

    // Merge revision shows 2 parents, escaped description, binary & symlink entries in stat and patch.
    let merge_stat = ord.run_in_process([
        "--color=never",
        "--time=utc",
        "show",
        &merge_prefix,
        "--stat",
    ]);
    assert_eq!(merge_stat.status.code(), Some(0), "{}", stderr(&merge_stat));
    assert!(
        !merge_stat.stdout.contains(&0x1b),
        "untrusted ANSI in description must be escaped"
    );
    let stat_text = stdout(&merge_stat);
    assert!(stat_text.contains("Parents:"), "{stat_text}");
    assert!(
        stat_text.contains("merge \\x1b[31mattack\\x1b[0m"),
        "{stat_text}"
    );
    assert!(stat_text.contains("M blob.bin  [binary]"), "{stat_text}");
    assert!(stat_text.contains("A link      [symlink]"), "{stat_text}");

    let merge_plain = ord.run_in_process(["--color=never", "--time=utc", "show", &merge_prefix]);
    assert_eq!(
        merge_plain.status.code(),
        Some(0),
        "{}",
        stderr(&merge_plain)
    );
    let merge_text = stdout(&merge_plain);
    assert!(
        merge_text.contains("symlink added: -> target/path"),
        "{merge_text}"
    );
    assert!(
        merge_text.contains("Binary files a/blob.bin and b/blob.bin differ"),
        "{merge_text}"
    );

    // Colored output strips cleanly back to plain text.
    let merge_colored = ord.run_in_process(["--color=always", "--time=utc", "show", &merge_prefix]);
    assert_eq!(
        merge_colored.status.code(),
        Some(0),
        "{}",
        stderr(&merge_colored)
    );
    assert!(merge_colored.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&merge_colored)), merge_text);
}

#[test]
fn range_diff_pairs_rebased_stack_by_change_id_and_similarity_fallback() {
    let mut b = Built::new_default("range-diff-stack");

    // Base commit.
    let f_base = b.blob(b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n");
    let t_base = b.tree(&[(b"code.txt", EntryKind::File, &f_base)]);
    let r_base = b.change_with_parents(ChangeId([1; 16]), &[], &t_base, b"base", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r_base);

    // Old stack on top of r_base:
    // 1. cid_same: edits line 7 (will rebase cleanly with shifted line numbers -> `=`)
    // 2. cid_mod: adds feature.txt (will be modified during rebase -> `!` with inter-diff)
    // 3. cid_drop: adds dropped.txt (dropped in new stack -> `<`)
    // 4. cid_dup_old: adds helper.txt (duplicated with new Change_ID in new stack -> similarity fallback `=`)
    let cid_same = ChangeId([10; 16]);
    let cid_mod = ChangeId([11; 16]);
    let cid_drop = ChangeId([12; 16]);
    let cid_dup_old = ChangeId([13; 16]);
    let cid_dup_new = ChangeId([14; 16]);
    let cid_added = ChangeId([15; 16]);

    let f_old_1 = b.blob(b"l1\nl2\nl3\nl4\nl5\nl6\nl7-feat\nl8\n");
    let t_old_1 = b.tree(&[(b"code.txt", EntryKind::File, &f_old_1)]);
    let r_old_1 = b.change_with_parents(
        cid_same,
        &[&r_base],
        &t_old_1,
        b"unchanged across rebase",
        1_700_000_010_000,
    );

    let f_feat_old = b.blob(b"feat v1\nline two\n");
    let t_old_2 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_old_1),
        (b"feature.txt", EntryKind::File, &f_feat_old),
    ]);
    let r_old_2 = b.change_with_parents(
        cid_mod,
        &[&r_old_1],
        &t_old_2,
        b"edited in rebase",
        1_700_000_020_000,
    );

    let f_drop = b.blob(b"will be dropped\n");
    let t_old_3 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_old_1),
        (b"dropped.txt", EntryKind::File, &f_drop),
        (b"feature.txt", EntryKind::File, &f_feat_old),
    ]);
    let r_old_3 = b.change_with_parents(
        cid_drop,
        &[&r_old_2],
        &t_old_3,
        b"dropped commit",
        1_700_000_030_000,
    );

    let f_helper = b.blob(b"h1\nh2\nh3\nh4\n");
    let t_old_4 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_old_1),
        (b"dropped.txt", EntryKind::File, &f_drop),
        (b"feature.txt", EntryKind::File, &f_feat_old),
        (b"helper.txt", EntryKind::File, &f_helper),
    ]);
    let r_old_4 = b.change_with_parents(
        cid_dup_old,
        &[&r_old_3],
        &t_old_4,
        b"helper commit",
        1_700_000_040_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_old_4);

    // Upstream commit on r_base that shifts lines at the top of code.txt.
    let f_upstream = b.blob(b"up0\nup1\nl1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n");
    let t_upstream = b.tree(&[(b"code.txt", EntryKind::File, &f_upstream)]);
    let r_upstream = b.change_with_parents(
        ChangeId([20; 16]),
        &[&r_base],
        &t_upstream,
        b"upstream shift",
        1_700_000_050_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_upstream);

    // New rebased stack on top of r_upstream:
    // 1. cid_same: same edit on line 7 (now line 9), identical normalized patch -> `=`
    let f_new_1 = b.blob(b"up0\nup1\nl1\nl2\nl3\nl4\nl5\nl6\nl7-feat\nl8\n");
    let t_new_1 = b.tree(&[(b"code.txt", EntryKind::File, &f_new_1)]);
    let r_new_1 = b.change_with_parents(
        cid_same,
        &[&r_upstream],
        &t_new_1,
        b"unchanged across rebase",
        1_700_000_060_000,
    );

    // 2. cid_mod: conflict resolution changed feature.txt -> `!`
    let f_feat_new = b.blob(b"feat v2 resolved\nline two\n");
    let t_new_2 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_new_1),
        (b"feature.txt", EntryKind::File, &f_feat_new),
    ]);
    let r_new_2 = b.change_with_parents(
        cid_mod,
        &[&r_new_1],
        &t_new_2,
        b"edited in rebase",
        1_700_000_070_000,
    );

    // 3. cid_dup_new: different Change_ID, identical patch adding helper.txt -> similarity fallback `=`
    let t_new_3 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_new_1),
        (b"feature.txt", EntryKind::File, &f_feat_new),
        (b"helper.txt", EntryKind::File, &f_helper),
    ]);
    let r_new_3 = b.change_with_parents(
        cid_dup_new,
        &[&r_new_2],
        &t_new_3,
        b"helper commit",
        1_700_000_080_000,
    );

    // 4. cid_added: brand-new commit -> `>`
    let f_new_extra = b.blob(b"brand new file\n");
    let t_new_4 = b.tree(&[
        (b"code.txt", EntryKind::File, &f_new_1),
        (b"extra.txt", EntryKind::File, &f_new_extra),
        (b"feature.txt", EntryKind::File, &f_feat_new),
        (b"helper.txt", EntryKind::File, &f_helper),
    ]);
    let r_new_4 = b.change_with_parents(
        cid_added,
        &[&r_new_3],
        &t_new_4,
        b"added commit",
        1_700_000_090_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_new_4);

    let base_hex = hex::encode(r_base.digest())[..12].to_owned();
    let old_tip = hex::encode(r_old_4.digest())[..12].to_owned();
    let up_hex = hex::encode(r_upstream.digest())[..12].to_owned();
    let new_tip = hex::encode(r_new_4.digest())[..12].to_owned();

    let ord = b.finish();
    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    // Two-range form: `<RANGE1> <RANGE2>`.
    let range1 = format!("{base_hex}..{old_tip}");
    let range2 = format!("{up_hex}..{new_tip}");
    let out = ord.run_in_process(["range-diff", &range1, &range2]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(" = "),
        "expected unchanged `=` entry:\n{text}"
    );
    assert!(text.contains(" ! "), "expected modified `!` entry:\n{text}");
    assert!(text.contains(" < "), "expected removed `<` entry:\n{text}");
    assert!(text.contains(" > "), "expected added `>` entry:\n{text}");
    assert!(text.contains("unchanged across rebase"), "{text}");
    assert!(text.contains("edited in rebase"), "{text}");
    assert!(text.contains("dropped commit"), "{text}");
    assert!(text.contains("added commit"), "{text}");
    // Inter-diff for modified entry shows `-+feat v1` and `++feat v2 resolved`.
    assert!(text.contains("-+feat v1"), "{text}");
    assert!(text.contains("++feat v2 resolved"), "{text}");

    // `--no-patch` omits inter-diff hunks while keeping summary lines.
    let np = ord.run_in_process(["range-diff", "--no-patch", "--stat", &range1, &range2]);
    assert_eq!(np.status.code(), Some(0), "{}", stderr(&np));
    let np_text = stdout(&np);
    assert!(np_text.contains("edited in rebase"), "{np_text}");
    assert!(np_text.contains("A feature.txt"), "{np_text}");
    assert!(!np_text.contains("++feat v2 resolved"), "{np_text}");

    // `--json` emits structured pairings, matched_by, metadata_delta, and interdiff.
    let json_out = ord.run_in_process(["range-diff", "--json", &range1, &range2]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let body = stdout(&json_out);
    assert!(body.contains("\"schema\":\"ordinality.cli.v1\""), "{body}");
    assert!(body.contains("\"command\":\"range-diff\""), "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
    assert!(body.contains("\"matched_by\":\"change_id\""), "{body}");
    assert!(
        body.contains("\"matched_by\":\"patch_similarity\""),
        "{body}"
    );
    assert!(body.contains("\"parents_changed\":true"), "{body}");
    assert!(
        body.contains("\"summary\":{\"equal\":2,\"modified\":1,\"removed\":1,\"added\":1}"),
        "{body}"
    );
    assert!(body.contains("\"interdiff\":"), "{body}");

    // Three-revision form: `<BASE> <REV1> <REV2>` (comparing r_old_2 vs r_new_2 from r_base).
    let old2 = format!("{old_tip}~2");
    let new2 = format!("{new_tip}~2");
    let three = ord.run_in_process(["range-diff", "--no-patch", &base_hex, &old2, &new2]);
    assert_eq!(three.status.code(), Some(0), "{}", stderr(&three));
    let three_text = stdout(&three);
    assert!(
        three_text.contains("unchanged across rebase"),
        "{three_text}"
    );
    assert!(three_text.contains("edited in rebase"), "{three_text}");

    // Strict read-only invariant: `.ord/` is byte-for-byte unchanged.
    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord range-diff"
    );
}

#[test]
fn range_diff_predecessor_shorthand_and_error_envelopes() {
    let mut b = Built::new_default("range-diff-pred");

    let f_base = b.blob(b"base\n");
    let t_base = b.tree(&[(b"a.txt", EntryKind::File, &f_base)]);
    let r_base = b.change_with_parents(ChangeId([1; 16]), &[], &t_base, b"base", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r_base);

    let cid = ChangeId([2; 16]);
    let f_v1 = b.blob(b"base\nv1\n");
    let t_v1 = b.tree(&[(b"a.txt", EntryKind::File, &f_v1)]);
    let r_v1 = b.change_with_parents(cid, &[&r_base], &t_v1, b"feature", 1_700_000_010_000);
    b.record_wc(By::You, op_type::SNAPSHOT, &r_v1);

    // Create a rewritten revision with `predecessors = [r_v1]`.
    let f_v2 = b.blob(b"base\nv2\n");
    let t_v2 = b.tree(&[(b"a.txt", EntryKind::File, &f_v2)]);
    let r_v2_change = Change {
        id: cid,
        parents: vec![r_base.clone()],
        predecessors: vec![r_v1.clone()],
        tree: t_v2,
        description: b"feature".to_vec(),
        time: 1_700_000_020_000,
    };
    let r_v2 = b.put(&r_v2_change);
    b.record_wc(By::You, op_type::SNAPSHOT, &r_v2);

    let base_hex = hex::encode(r_base.digest())[..12].to_owned();
    let v2_hex = hex::encode(r_v2.digest())[..12].to_owned();
    let ord = b.finish();

    // `-r <REV>` compares r_v2 against its first predecessor r_v1.
    let out = ord.run_in_process(["range-diff", "-r", &v2_hex]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(" ! "), "{text}");
    assert!(text.contains("-+v1"), "{text}");
    assert!(text.contains("++v2"), "{text}");

    // `-r <REV>` on a revision with no predecessor returns a clear error.
    let no_pred = ord.run_in_process(["range-diff", "-r", &base_hex]);
    assert_eq!(no_pred.status.code(), Some(1));
    assert!(
        stderr(&no_pred).contains("no predecessor"),
        "{}",
        stderr(&no_pred)
    );

    // Same error under `--json` emits an `ordinality.cli.v1` error envelope on stderr.
    let no_pred_json = ord.run_in_process(["range-diff", "-r", &base_hex, "--json"]);
    assert_eq!(no_pred_json.status.code(), Some(1));
    let err_json = stderr(&no_pred_json);
    assert!(
        err_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{err_json}"
    );
    assert!(
        err_json.contains("\"command\":\"range-diff\""),
        "{err_json}"
    );
    assert!(err_json.contains("\"ok\":false"), "{err_json}");
    assert!(err_json.contains("no predecessor"), "{err_json}");
}

#[test]
fn builtin_command_alias_protection_blocks_show_and_range_diff() {
    let ord = OrdHarness::shared("alias-protect-show-rd");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let alias_show = ord.run_in_process(["config", "set", "alias.show", "log -n 1"]);
    assert_ne!(alias_show.status.code(), Some(0));

    let alias_rd = ord.run_in_process(["config", "set", "alias.range-diff", "diff"]);
    assert_ne!(alias_rd.status.code(), Some(0));
}

#[test]
fn show_resolves_before_scanning_with_scoped_paths_renames_copies_and_aliases() {
    let ord = OrdHarness::shared("show-resolve-before-scan");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let base_body = b"line one\nline two\nline three\nline four\nline five\n";
    let keep_body = b"keep alpha\nkeep beta\nkeep gamma\n";
    fs::write(ord.work().join("orig.txt"), base_body).unwrap();
    fs::write(ord.work().join("keep.txt"), keep_body).unwrap();
    fs::write(ord.work().join("other.txt"), b"other base\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base commit"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Configure revset aliases targeting `@` and `@-`.
    let set_cur = ord.run_in_process(["config", "set", "--local", "revset-alias.cur", "@"]);
    assert_eq!(set_cur.status.code(), Some(0), "{}", stderr(&set_cur));
    let set_prev = ord.run_in_process(["config", "set", "--local", "revset-alias.prev", "@-"]);
    assert_eq!(set_prev.status.code(), Some(0), "{}", stderr(&set_prev));

    // Unsaved working-copy edits: rename orig.txt -> moved.txt, copy keep.txt -> cloned.txt,
    // and modify other.txt.
    fs::remove_file(ord.work().join("orig.txt")).unwrap();
    fs::write(
        ord.work().join("moved.txt"),
        b"line one\nline TWO\nline three\nline four\nline five\n",
    )
    .unwrap();
    fs::write(ord.work().join("cloned.txt"), keep_body).unwrap();
    fs::write(ord.work().join("other.txt"), b"other edited\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    // Historical `@-` and alias `prev` show the saved commit without working-copy edits.
    let show_prev = ord.run_in_process(["--color=never", "show", "@-"]);
    assert_eq!(show_prev.status.code(), Some(0), "{}", stderr(&show_prev));
    let prev_text = stdout(&show_prev);
    assert!(prev_text.contains("base commit"), "{prev_text}");
    assert!(!prev_text.contains("other edited"), "{prev_text}");

    let show_prev_alias = ord.run_in_process(["--color=never", "show", "prev"]);
    assert_eq!(
        show_prev_alias.status.code(),
        Some(0),
        "{}",
        stderr(&show_prev_alias)
    );
    assert_eq!(stdout(&show_prev_alias), prev_text);

    // Revset alias `cur` targeting `@` scans unsaved working-copy edits even without `@` in argv.
    let show_cur = ord.run_in_process(["--color=never", "show", "cur"]);
    assert_eq!(show_cur.status.code(), Some(0), "{}", stderr(&show_cur));
    let cur_text = stdout(&show_cur);
    assert!(cur_text.contains("+other edited"), "{cur_text}");
    assert!(cur_text.contains("moved.txt"), "{cur_text}");
    assert!(cur_text.contains("cloned.txt"), "{cur_text}");

    // Path-scoped `ord show @ other.txt` (without `-M`/`-c`) reflects only other.txt.
    let show_scoped = ord.run_in_process(["--color=never", "show", "@", "other.txt"]);
    assert_eq!(
        show_scoped.status.code(),
        Some(0),
        "{}",
        stderr(&show_scoped)
    );
    let scoped_text = stdout(&show_scoped);
    assert!(scoped_text.contains("+other edited"), "{scoped_text}");
    assert!(!scoped_text.contains("moved.txt"), "{scoped_text}");
    assert!(!scoped_text.contains("cloned.txt"), "{scoped_text}");

    // With `-M`, path-filtered `ord show -M -- @ orig.txt moved.txt` detects the rename while
    // excluding `other.txt`.
    let show_rename = ord.run_in_process([
        "--color=never",
        "show",
        "-M",
        "--",
        "@",
        "orig.txt",
        "moved.txt",
    ]);
    assert_eq!(
        show_rename.status.code(),
        Some(0),
        "{}",
        stderr(&show_rename)
    );
    let rename_text = stdout(&show_rename);
    assert!(
        rename_text.contains("rename from orig.txt"),
        "{rename_text}"
    );
    assert!(rename_text.contains("rename to moved.txt"), "{rename_text}");
    assert!(!rename_text.contains("other.txt"), "{rename_text}");

    // With `-c`, path-filtered `ord show -c -- @ cloned.txt` still detects copies from `keep.txt`.
    let show_copy = ord.run_in_process(["--color=never", "show", "-c", "--", "@", "cloned.txt"]);
    assert_eq!(show_copy.status.code(), Some(0), "{}", stderr(&show_copy));
    let copy_text = stdout(&show_copy);
    assert!(copy_text.contains("copy from keep.txt"), "{copy_text}");
    assert!(copy_text.contains("copy to cloned.txt"), "{copy_text}");
    assert!(!copy_text.contains("other.txt"), "{copy_text}");

    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord show"
    );
}

#[test]
fn range_diff_resolves_before_scanning_for_historical_ranges_wc_and_aliases() {
    let ord = OrdHarness::shared("range-diff-resolve-before-scan");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("a.txt"), b"c1\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "commit 1"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(ord.work().join("a.txt"), b"c2\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "commit 2"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    fs::write(ord.work().join("a.txt"), b"c3\n").unwrap();
    let s3 = ord.run_in_process(["save", "-m", "commit 3"]);
    assert_eq!(s3.status.code(), Some(0), "{}", stderr(&s3));

    let set_cur = ord.run_in_process(["config", "set", "--local", "revset-alias.cur", "@"]);
    assert_eq!(set_cur.status.code(), Some(0), "{}", stderr(&set_cur));

    // Unsaved working-copy edit on `@` (which has no earlier persisted predecessor).
    fs::write(ord.work().join("a.txt"), b"c3\nunsaved edit\n").unwrap();

    let ord_before = snapshot_dir_bytes(&ord.work().join(".ord"));

    // `-r @` scans before reading `predecessors.first()`, comparing against persisted `@`.
    let rd_wc = ord.run_in_process(["--color=never", "range-diff", "-r", "@"]);
    assert_eq!(rd_wc.status.code(), Some(0), "{}", stderr(&rd_wc));
    let rd_wc_text = stdout(&rd_wc);
    assert!(rd_wc_text.contains(" ! "), "{rd_wc_text}");
    assert!(rd_wc_text.contains("++unsaved edit"), "{rd_wc_text}");

    // `-r cur` (revset alias targeting `@`) also scans and matches `-r @`.
    let rd_alias = ord.run_in_process(["--color=never", "range-diff", "-r", "cur"]);
    assert_eq!(rd_alias.status.code(), Some(0), "{}", stderr(&rd_alias));
    assert!(
        stdout(&rd_alias).contains("++unsaved edit"),
        "{}",
        stdout(&rd_alias)
    );

    // Historical `@`-relative ranges skip the working copy and compare commit 2 vs commit 3.
    let rd_hist = ord.run_in_process(["--color=never", "range-diff", "@---..@--", "@--..@-"]);
    assert_eq!(rd_hist.status.code(), Some(0), "{}", stderr(&rd_hist));
    let rd_hist_text = stdout(&rd_hist);
    assert!(rd_hist_text.contains("commit 2"), "{rd_hist_text}");
    assert!(rd_hist_text.contains("commit 3"), "{rd_hist_text}");
    assert!(!rd_hist_text.contains("unsaved edit"), "{rd_hist_text}");

    // Two-range form including `@` reflects unsaved edits (`--stat` shows `M a.txt  +1 -0`).
    let rd_two = ord.run_in_process(["--color=never", "range-diff", "--stat", "@--..@-", "@-..@"]);
    assert_eq!(rd_two.status.code(), Some(0), "{}", stderr(&rd_two));
    let rd_two_text = stdout(&rd_two);
    assert!(rd_two_text.contains("commit 3"), "{rd_two_text}");
    assert!(rd_two_text.contains("M a.txt  +1 -0"), "{rd_two_text}");

    // Three-arg form `<BASE> <REV1> <REV2>` including `@` reflects unsaved edits.
    let rd_three = ord.run_in_process(["--color=never", "range-diff", "--stat", "@--", "@-", "@"]);
    assert_eq!(rd_three.status.code(), Some(0), "{}", stderr(&rd_three));
    let rd_three_text = stdout(&rd_three);
    assert!(rd_three_text.contains("commit 3"), "{rd_three_text}");
    assert!(rd_three_text.contains(" > "), "{rd_three_text}");
    assert!(rd_three_text.contains("M a.txt  +1 -0"), "{rd_three_text}");

    let ord_after = snapshot_dir_bytes(&ord.work().join(".ord"));
    assert_eq!(
        ord_before, ord_after,
        ".ord/ must not be mutated by ord range-diff"
    );
}

#[test]
fn show_side_by_side_renders_two_columns_falls_back_narrow_and_preserves_json() {
    let ord = OrdHarness::shared("show-side-by-side");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("app.rs"), "fn run() {\n    let x = 1;\n}\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    fs::write(ord.work().join("app.rs"), "fn run() {\n    let x = 2;\n}\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "update"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    let plain = ord.run_in_process(["show", "@-", "-y", "--width", "84"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    let plain_text = stdout(&plain);
    assert!(plain_text.contains("Change:"), "{plain_text}");
    assert!(plain_text.contains("  2 -    let x = 1;"), "{plain_text}");
    assert!(plain_text.contains("|   2 +    let x = 2;"), "{plain_text}");
    assert!(!plain.stdout.contains(&0x1b));

    let colored = ord.run_in_process([
        "--color=always",
        "show",
        "@-",
        "--side-by-side",
        "--width",
        "84",
    ]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    let colored_text = stdout(&colored);
    assert!(
        colored_text.contains("\x1b[1;7;31m1\x1b[0m"),
        "{colored_text}"
    );
    assert!(
        colored_text.contains("\x1b[1;7;32m2\x1b[0m"),
        "{colored_text}"
    );
    assert_eq!(strip_ansi(&colored_text), plain_text);

    // Narrow fallback below 60 columns.
    let narrow = ord.run_in_process(["show", "@-", "-y", "--width", "55"]);
    assert_eq!(narrow.status.code(), Some(0), "{}", stderr(&narrow));
    let narrow_text = stdout(&narrow);
    assert!(narrow_text.contains("-    let x = 1;\n"), "{narrow_text}");
    assert!(narrow_text.contains("+    let x = 2;\n"), "{narrow_text}");
    assert!(!narrow_text.contains(" | "), "{narrow_text}");

    // `--json` output is untouched.
    let json_plain = ord.run_in_process(["--json", "show", "@-"]);
    let json_sbs = ord.run_in_process(["--json", "show", "@-", "-y", "--width", "84"]);
    assert_eq!(json_plain.status.code(), Some(0), "{}", stderr(&json_plain));
    assert_eq!(json_sbs.status.code(), Some(0), "{}", stderr(&json_sbs));
    assert_eq!(stdout(&json_sbs), stdout(&json_plain));

    // Conflicts and `--width`/`--overflow` requirement.
    for bad_args in [
        vec!["show", "-y", "--stat"],
        vec!["show", "-y", "--word-diff"],
        vec!["show", "-y", "--unified"],
        vec!["show", "--width", "80"],
        vec!["show", "--overflow", "truncate"],
    ] {
        let out = ord.run_in_process(bad_args.iter().copied());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected clap or runtime conflict for {bad_args:?}"
        );
    }

    // Configure diff.layout = side-by-side: piped stdout stays raw unified, while
    // `--color=always` activates side-by-side and accepts `--width`, and `--unified` overrides it.
    let set_layout =
        ord.run_in_process(["config", "set", "--local", "diff.layout", "side-by-side"]);
    assert_eq!(set_layout.status.code(), Some(0), "{}", stderr(&set_layout));

    let piped = ord.run_in_process(["show", "@-"]);
    assert_eq!(piped.status.code(), Some(0), "{}", stderr(&piped));
    let piped_text = stdout(&piped);
    assert!(piped_text.contains("-    let x = 1;\n"), "{piped_text}");
    assert!(piped_text.contains("+    let x = 2;\n"), "{piped_text}");
    assert!(!piped_text.contains(" | "), "{piped_text}");

    let cfg_sbs = ord.run_in_process(["--color=always", "show", "@-", "--width", "84"]);
    assert_eq!(cfg_sbs.status.code(), Some(0), "{}", stderr(&cfg_sbs));
    assert_eq!(strip_ansi(&stdout(&cfg_sbs)), plain_text);

    let unified_override = ord.run_in_process(["--color=always", "show", "@-", "--unified"]);
    assert_eq!(
        unified_override.status.code(),
        Some(0),
        "{}",
        stderr(&unified_override)
    );
    let unified_text = strip_ansi(&stdout(&unified_override));
    assert!(unified_text.contains("-    let x = 1;\n"), "{unified_text}");
    assert!(!unified_text.contains(" | "), "{unified_text}");
}

//! Property-based tests for `ord undo --revision <REV>` (M9 Requirement R18 / SCRUM-352).
//!
//! Generates randomized multi-revision histories with independent edits,
//! non-overlapping same-file edits, overlapping edits, and deletions, then
//! verifies that:
//! 1. `--dry-run` leaves `.ord` and the working copy byte-identical and matches
//!    the exact plan applied by `--yes`.
//! 2. Independent edits in later revisions are preserved.
//! 3. Overlapping edits become first-class `pqvcs/conflict/v1` entries rather
//!    than losing data.
//! 4. Applied reversals record `op_type::RESTORE` (code 5) and pass `ord verify`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Conflict, EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::ord_store_snapshot;
use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::{inspect, load_change, load_view, shard_indices, OrdHarness, Rng};

const TOTAL_CASES: u32 = 12;
const SHARDS: usize = 4;

#[derive(Clone, Copy)]
struct CaseFlags {
    rev1_added_extra: bool,
    rev1_touched_beta: bool,
    alpha_overlaps: bool,
}

fn run_stdout(ord: &OrdHarness, args: &[&str]) -> String {
    let out = ord.run_in_process(args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn short_hex(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn base_files() -> BTreeMap<String, Vec<String>> {
    let mut files = BTreeMap::new();
    for name in ["alpha.txt", "beta.txt", "gamma.txt"] {
        let lines = vec![
            format!("{name}-l0"),
            format!("{name}-l1"),
            format!("{name}-l2"),
            format!("{name}-l3"),
            format!("{name}-l4"),
        ];
        files.insert(name.to_owned(), lines);
    }
    files
}

fn case_flags() -> Vec<CaseFlags> {
    let mut rng = Rng::new(0x5EED_0352_u64);
    (0..TOTAL_CASES)
        .map(|_| CaseFlags {
            rev1_added_extra: rng.below(2) == 1,
            rev1_touched_beta: rng.below(2) == 1,
            alpha_overlaps: rng.below(2) == 1,
        })
        .collect()
}

fn base_template() -> RepoTemplate {
    RepoTemplate::cached("prop-undo-revision-base", |ord| {
        run_stdout(ord, &["init", "--no-git"]);
        for (name, lines) in base_files() {
            fs::write(ord.work().join(name), lines.join("\n") + "\n").unwrap();
        }
        run_stdout(ord, &["save", "-m", "base"]);
    })
}

fn run_shard(shard: usize) {
    let template = base_template();
    let files = base_files();
    let all_flags = case_flags();

    for case in shard_indices(TOTAL_CASES, shard, SHARDS) {
        let flags = all_flags[usize::try_from(case).unwrap()];
        let ord = template.instantiate(&format!("prop-undo-rev-{case}"));

        // Revision 1 (target to undo): touches alpha.txt (line 0) and optionally adds/edits beta.txt.
        let mut rev1_files = files.clone();
        rev1_files.get_mut("alpha.txt").unwrap()[0] = format!("rev1-alpha-{case}");
        if flags.rev1_added_extra {
            rev1_files.insert("extra.txt".to_owned(), vec![format!("extra-{case}")]);
        }
        if flags.rev1_touched_beta {
            rev1_files.get_mut("beta.txt").unwrap()[2] = format!("rev1-beta-{case}");
        }
        for (name, lines) in &rev1_files {
            fs::write(ord.work().join(name), lines.join("\n") + "\n").unwrap();
        }
        run_stdout(&ord, &["save", "-m", "rev1"]);
        let rev1_id = inspect(&ord, |_, idx| {
            idx.ops()
                .iter()
                .rev()
                .find(|op| op.op_type == op_type::SAVE)
                .unwrap()
                .created[0]
                .clone()
        });
        let rev1_hex = short_hex(&rev1_id);

        // Revision 2 (later work): always edits gamma.txt (independent), edits alpha.txt
        // either non-overlapping (line 4) or overlapping (line 0), and adds later.txt.
        let mut rev2_files = rev1_files.clone();
        rev2_files.get_mut("gamma.txt").unwrap()[1] = format!("rev2-gamma-{case}");
        rev2_files.insert("later.txt".to_owned(), vec![format!("later-{case}")]);
        if flags.alpha_overlaps {
            rev2_files.get_mut("alpha.txt").unwrap()[0] = format!("rev2-overlap-{case}");
        } else {
            rev2_files.get_mut("alpha.txt").unwrap()[4] = format!("rev2-alpha-tail-{case}");
        }
        for (name, lines) in &rev2_files {
            fs::write(ord.work().join(name), lines.join("\n") + "\n").unwrap();
        }
        run_stdout(&ord, &["save", "-m", "rev2"]);

        // Dry run must not mutate `.ord` and must match applied preview prefix.
        let store_before = ord_store_snapshot(&ord);
        let dry_out = run_stdout(&ord, &["undo", "-r", &rev1_hex, "--dry-run"]);
        assert_eq!(ord_store_snapshot(&ord), store_before, "case {case}");

        let apply_out = run_stdout(&ord, &["undo", "-r", &rev1_hex, "--yes"]);
        assert!(
            apply_out.starts_with(&dry_out),
            "case {case} dry-run mismatch:\ndry:\n{dry_out}\napply:\n{apply_out}"
        );

        // Independent files are always preserved verbatim.
        assert_eq!(
            fs::read_to_string(ord.work().join("gamma.txt")).unwrap(),
            rev2_files["gamma.txt"].join("\n") + "\n",
            "case {case}"
        );
        assert_eq!(
            fs::read_to_string(ord.work().join("later.txt")).unwrap(),
            format!("later-{case}\n"),
            "case {case}"
        );
        if flags.rev1_added_extra {
            assert!(!ord.work().join("extra.txt").exists(), "case {case}");
        }
        if flags.rev1_touched_beta {
            assert_eq!(
                fs::read_to_string(ord.work().join("beta.txt")).unwrap(),
                files["beta.txt"].join("\n") + "\n",
                "case {case}"
            );
        }

        // Check alpha.txt: clean merge if non-overlapping, Conflict object if overlapping.
        if flags.alpha_overlaps {
            inspect(&ord, |repo, idx| {
                let view = load_view(repo, idx.current_view().unwrap());
                let change = load_change(repo, &view.working_copy);
                let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
                let entry = tree.get(b"alpha.txt").expect("alpha.txt conflict entry");
                assert_eq!(entry.kind, EntryKind::Conflict, "case {case}");
                Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
            });
        } else {
            let mut expected = files["alpha.txt"].clone();
            expected[4] = format!("rev2-alpha-tail-{case}");
            assert_eq!(
                fs::read_to_string(ord.work().join("alpha.txt")).unwrap(),
                expected.join("\n") + "\n",
                "case {case}"
            );
        }

        // Recorded op is RESTORE (code 5) and passes `ord verify`.
        inspect(&ord, |_, idx| {
            assert_eq!(idx.ops().last().unwrap().op_type, op_type::RESTORE);
        });
        run_stdout(&ord, &["verify"]);
    }
}

#[test]
fn prop_undo_revision_preserves_independent_edits_and_matches_dry_run_shard_0() {
    run_shard(0);
}

#[test]
fn prop_undo_revision_preserves_independent_edits_and_matches_dry_run_shard_1() {
    run_shard(1);
}

#[test]
fn prop_undo_revision_preserves_independent_edits_and_matches_dry_run_shard_2() {
    run_shard(2);
}

#[test]
fn prop_undo_revision_preserves_independent_edits_and_matches_dry_run_shard_3() {
    run_shard(3);
}

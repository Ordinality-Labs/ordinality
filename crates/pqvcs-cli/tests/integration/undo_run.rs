//! CLI integration tests for `ord undo --run` (Requirement 14).
//!
//! These tests build repositories and run Operations through the library API
//! in the shape the commands write, then run `ord undo --run` itself as the
//! compiled CLI.

use std::fs::{self, File};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Conflict, ConflictOrigin, EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::fixture::ord_store_snapshot;
use crate::common::{
    agent_signer as build_agent_signer, current_view, init_repo, inspect, load_change, read_work,
    with_write_repo, write_work, OrdHarness,
};

struct RunInfo {
    run: [u8; 16],
    hex: String,
    start: ObjectId,
}

/// An Agent signer whose Delegation is stored exactly as `ord agent` stores it.
fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    build_agent_signer(repo, device, run, b"local:undo-run-test", true)
}

fn start_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> ObjectId {
    let view = current_view(repo, idx);
    record(repo, idx, agent, op_type::RUN_START, &view, &[], None).unwrap()
}

fn end_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> ObjectId {
    let view = current_view(repo, idx);
    record(repo, idx, agent, op_type::RUN_END, &view, &[], None).unwrap()
}

/// The standard interleaved history: a baseline, agent changes, a device-only
/// change inside the run, a normal end operation, then a later edit to one file
/// the agent changed.
// shortcut: replace the write/save portions with `ord save` and `ord agent` child operations once tasks 9.1 and 9.2 are merged on this base
fn standard_run(ord: &OrdHarness, run: [u8; 16]) -> RunInfo {
    with_write_repo(ord, |repo, idx, device| {
        write_work(ord, "conflict.txt", b"before\n");
        write_work(ord, "revert.txt", b"before revert\n");
        write_work(ord, "device-only.txt", b"person before\n");
        write_work(ord, "keep.txt", b"keep\n");
        write_work(ord, "removed.txt", b"bring me back\n");
        write_work(ord, "nested/revert.txt", b"nested before\n");
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(ord, "conflict.txt", b"agent after\n");
        write_work(ord, "revert.txt", b"agent revert\n");
        write_work(ord, "added.txt", b"agent added\n");
        write_work(ord, "nested/revert.txt", b"nested agent\n");
        fs::remove_file(ord.work().join("removed.txt")).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();

        write_work(ord, "device-only.txt", b"person during\n");
        scan::snapshot(repo, idx, device).unwrap();
        end_run(repo, idx, &agent);

        write_work(ord, "conflict.txt", b"person later\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    })
}

fn run_hex_prefix(info: &RunInfo) -> String {
    info.hex.chars().take(8).collect()
}

fn undo_yes(ord: &OrdHarness, prefix: &str) -> std::process::Output {
    ord.run(["undo", "--run", prefix, "--yes"])
}

fn operations(ord: &OrdHarness) -> Vec<IndexedOp> {
    inspect(ord, |_, idx| idx.ops().to_vec())
}

fn root_entry(ord: &OrdHarness, name: &[u8]) -> Option<(EntryKind, ObjectId)> {
    inspect(ord, |repo, idx| {
        let view = current_view(repo, idx);
        let change = load_change(repo, &view.working_copy);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        tree.get(name)
            .map(|entry| (entry.kind, entry.target.clone()))
    })
}

#[test]
fn undo_run_reverts_removes_conflicts_and_keeps_device_work() {
    let ord = OrdHarness::shared("undo-run-main");
    init_repo(&ord);
    let info = standard_run(&ord, [0x42; 16]);
    let prefix = run_hex_prefix(&info);
    let before_count = operations(&ord).len();

    let out = undo_yes(&ord, &prefix);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("remove added.txt\n"), "{stdout}");
    assert!(stdout.contains("conflict conflict.txt\n"), "{stdout}");
    assert!(stdout.contains("revert revert.txt\n"), "{stdout}");
    assert!(stdout.contains("restore removed.txt\n"), "{stdout}");
    assert!(stdout.contains("revert nested/revert.txt\n"), "{stdout}");
    assert!(
        stdout.contains("5 paths to undo: 2 revert, 1 remove, 1 restore, 1 conflict\n"),
        "{stdout}"
    );
    assert!(stdout.contains("undid agent run "), "{stdout}");

    assert_eq!(read_work(&ord, "revert.txt"), b"before revert\n");
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(read_work(&ord, "device-only.txt"), b"person during\n");
    assert_eq!(read_work(&ord, "keep.txt"), b"keep\n");
    assert_eq!(read_work(&ord, "removed.txt"), b"bring me back\n");
    assert_eq!(read_work(&ord, "nested/revert.txt"), b"nested before\n");
    let conflict_text = read_work(&ord, "conflict.txt");
    assert!(
        conflict_text.starts_with(b"<<<<<<< current\nperson later\n"),
        "{}",
        String::from_utf8_lossy(&conflict_text)
    );
    assert!(conflict_text
        .windows(b"||||||| after agent run\nagent after\n".len())
        .any(|w| w == b"||||||| after agent run\nagent after\n"));
    assert!(conflict_text
        .windows(b"=======\nbefore\n".len())
        .any(|w| w == b"=======\nbefore\n"));

    let (kind, conflict_id) = root_entry(&ord, b"conflict.txt").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&ord, |repo, idx| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        for side in [&conflict.base, &conflict.current, &conflict.other] {
            assert_eq!(side.kind, Some(EntryKind::File));
        }
        assert_eq!(
            read_file(repo.store(), conflict.base.target.as_ref().unwrap()).unwrap(),
            b"agent after\n"
        );
        assert_eq!(
            read_file(repo.store(), conflict.current.target.as_ref().unwrap()).unwrap(),
            b"person later\n"
        );
        assert_eq!(
            read_file(repo.store(), conflict.other.target.as_ref().unwrap()).unwrap(),
            b"before\n"
        );

        let ops = idx.ops();
        assert_eq!(ops.len(), before_count + 1);
        let undo = ops.last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO_RUN);
        assert_eq!(undo.second_input.as_ref(), Some(&info.start));
        assert!(ops.iter().any(|op| op.op_id == info.start));
        assert!(ops
            .iter()
            .any(|op| op.op_type == op_type::RUN_END && op.run.as_deref() == Some(&info.run[..])));
        for op in ops.iter().filter(|op| op.op_type != op_type::UNDO_RUN) {
            for revision in &op.created {
                assert!(
                    repo.store().contains(revision).unwrap(),
                    "history revision remains"
                );
            }
        }
    });
}

#[test]
fn dead_run_is_closed_then_undo_uses_the_run_closed_operation() {
    let ord = OrdHarness::shared("undo-run-closed");
    init_repo(&ord);
    let run = [0x51; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "base.txt", b"base\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        let active = repo
            .dir()
            .join("runs")
            .join(hex::encode(run))
            .join("active");
        File::create(active).unwrap();
        write_work(&ord, "dead.txt", b"dead run bytes\n");
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !ord.work().join("dead.txt").exists(),
        "run closed addition is removed"
    );
    assert_eq!(read_work(&ord, "base.txt"), b"base\n");

    let ops = operations(&ord);
    let closed = ops
        .iter()
        .find(|op| {
            op.op_type == op_type::RUN_CLOSED && op.second_input.as_ref() == Some(&info.start)
        })
        .expect("the undo command closed the dead run");
    assert!(ops.iter().all(|op| op.op_type != op_type::RUN_END));
    let undo = ops.last().unwrap();
    assert_eq!(undo.op_type, op_type::UNDO_RUN);
    assert_eq!(undo.second_input.as_ref(), Some(&info.start));
    assert!(closed.position < undo.position);
}

#[test]
fn restored_file_colliding_with_a_later_directory_becomes_one_conflict() {
    let ord = OrdHarness::shared("undo-run-file-dir-collision");
    init_repo(&ord);
    let run = [0x63; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "collision", b"file before\n");
        write_work(&ord, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        fs::remove_file(ord.work().join("collision")).unwrap();
        write_work(&ord, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::create_dir(ord.work().join("collision")).unwrap();
        write_work(&ord, "collision/local.toml", b"later work\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });
    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict collision\n"), "{stdout}");
    assert!(!stdout.contains("restore collision\n"), "{stdout}");
    assert_eq!(read_work(&ord, "unrelated.txt"), b"before\n");
    assert!(!ord.work().join("collision").exists());

    let (kind, conflict_id) = root_entry(&ord, b"collision").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&ord, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, None);
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, Some(EntryKind::File));
    });
}

#[test]
fn child_change_colliding_with_a_later_file_becomes_one_conflict() {
    let ord = OrdHarness::shared("undo-run-dir-file-collision");
    init_repo(&ord);
    let run = [0x64; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "dir/a.txt", b"before\n");
        write_work(&ord, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "dir/a.txt", b"agent\n");
        write_work(&ord, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_dir_all(ord.work().join("dir")).unwrap();
        write_work(&ord, "dir", b"person's later file\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict dir\n"), "{stdout}");
    assert!(!stdout.contains("conflict dir/a.txt\n"), "{stdout}");
    assert_eq!(read_work(&ord, "unrelated.txt"), b"before\n");
    assert_eq!(read_work(&ord, "dir"), b"person's later file\n");

    let (kind, conflict_id) = root_entry(&ord, b"dir").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&ord, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.current.kind, Some(EntryKind::File));
        assert_eq!(conflict.other.kind, Some(EntryKind::Directory));
    });
}

#[test]
fn conflicted_collision_parent_is_refused_in_the_preview() {
    let ord = OrdHarness::shared("undo-run-conflicted-parent");
    init_repo(&ord);
    let run = [0x75; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "dir/a.txt", b"before\n");
        write_work(&ord, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "dir/a.txt", b"agent\n");
        write_work(&ord, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_dir_all(ord.work().join("dir")).unwrap();
        write_work(&ord, "dir", b"person's later file\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let first = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let (kind, _) = root_entry(&ord, b"dir").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    let undo_ops_after_first = operations(&ord)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(second.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("refusing dir"), "{stdout}");
    assert!(!stdout.contains("conflict dir/a.txt\n"), "{stdout}");
    assert!(
        stdout.contains("resolve it, then run 'ord save'"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("can't make a conflict side from an existing conflict entry"),
        "the refusal happened only after confirmation: {stderr}"
    );
    assert_eq!(
        operations(&ord)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the refused undo recorded another undo-by-run operation"
    );
}

#[test]
fn changed_file_replaced_by_a_later_directory_conflicts_with_that_directory() {
    let ord = OrdHarness::shared("undo-run-changed-file-later-dir");
    init_repo(&ord);
    let run = [0x65; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "edited", b"before\n");
        write_work(&ord, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "edited", b"agent\n");
        write_work(&ord, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_file(ord.work().join("edited")).unwrap();
        write_work(&ord, "edited/later.txt", b"later work\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict edited\n"), "{stdout}");
    assert_eq!(read_work(&ord, "unrelated.txt"), b"before\n");

    let (kind, conflict_id) = root_entry(&ord, b"edited").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&ord, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::File));
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, Some(EntryKind::File));
    });
}

#[test]
fn unknown_and_ambiguous_prefixes_are_refused() {
    let ord = OrdHarness::shared("undo-run-prefixes");
    init_repo(&ord);
    let runs = [
        [0xab, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0xab, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    with_write_repo(&ord, |repo, idx, device| {
        for run in runs {
            let agent = agent_signer(repo, device, run);
            start_run(repo, idx, &agent);
            end_run(repo, idx, &agent);
        }
    });
    let count = operations(&ord).len();

    let unknown = undo_yes(&ord, "ffff");
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown agent run ffff"));
    let ambiguous = undo_yes(&ord, "ab");
    assert_eq!(ambiguous.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("ambiguous agent run prefix"));
    assert_eq!(
        operations(&ord).len(),
        count,
        "neither lookup wrote an undo operation"
    );
}

#[test]
fn non_terminal_requires_yes_after_printing_the_preview() {
    let ord = OrdHarness::shared("undo-run-needs-yes");
    init_repo(&ord);
    let info = standard_run(&ord, [0x62; 16]);
    let count = operations(&ord).len();

    let out = ord.run(["undo", "--run", &run_hex_prefix(&info)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pass --yes"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("remove added.txt\n"), "{stdout}");
    assert!(stdout.contains("conflict conflict.txt\n"), "{stdout}");
    assert_eq!(read_work(&ord, "revert.txt"), b"agent revert\n");
    assert!(ord.work().join("added.txt").exists());
    assert_eq!(operations(&ord).len(), count);
}

#[test]
fn open_run_uses_its_last_agent_operation_as_the_after_tree() {
    let ord = OrdHarness::shared("undo-run-open");
    init_repo(&ord);
    let run = [0x71; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "live.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "live.txt", b"agent first\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        write_work(&ord, "live.txt", b"agent last\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        write_work(&ord, "person.txt", b"person outside the run\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_work(&ord, "live.txt"), b"before\n");
    assert_eq!(read_work(&ord, "person.txt"), b"person outside the run\n");
}

#[test]
fn added_file_replaced_by_a_later_directory_conflicts_instead_of_nothing_to_undo() {
    let ord = OrdHarness::shared("undo-run-added-file-later-dir");
    init_repo(&ord);
    let run = [0x66; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(
            &ord,
            "unrelated.txt",
            b"before
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &ord,
            "config",
            b"agent file
",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_file(ord.work().join("config")).unwrap();
        write_work(
            &ord,
            "config/local.toml",
            b"later work
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("nothing to undo"), "{stdout}");
    assert!(
        stdout.contains(
            "conflict config
"
        ),
        "{stdout}"
    );

    let (kind, conflict_id) = root_entry(&ord, b"config").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&ord, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::File));
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, None);
    });
}

#[test]
fn conflicted_child_below_a_collapsed_collision_is_still_refused() {
    let ord = OrdHarness::shared("undo-run-collapsed-child-refusal");
    init_repo(&ord);
    let run_a = [0x67; 16];
    let run_b = [0x68; 16];
    let (info_a, info_b) = with_write_repo(&ord, |repo, idx, device| {
        write_work(
            &ord,
            "config",
            b"file before
",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent_a = agent_signer(repo, device, run_a);
        let start_a = start_run(repo, idx, &agent_a);
        fs::remove_file(ord.work().join("config")).unwrap();
        write_work(
            &ord,
            "config/app.toml",
            b"run a
",
        );
        scan::snapshot(repo, idx, &agent_a).unwrap();
        end_run(repo, idx, &agent_a);

        let agent_b = agent_signer(repo, device, run_b);
        let start_b = start_run(repo, idx, &agent_b);
        write_work(
            &ord,
            "config/app.toml",
            b"run b
",
        );
        scan::snapshot(repo, idx, &agent_b).unwrap();
        end_run(repo, idx, &agent_b);

        write_work(
            &ord,
            "config/app.toml",
            b"person later
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        (
            RunInfo {
                run: run_a,
                hex: hex::encode(run_a),
                start: start_a,
            },
            RunInfo {
                run: run_b,
                hex: hex::encode(run_b),
                start: start_b,
            },
        )
    });

    let undo_b = undo_yes(&ord, &run_hex_prefix(&info_b));
    assert_eq!(
        undo_b.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&undo_b.stderr)
    );
    let stdout = String::from_utf8_lossy(&undo_b.stdout);
    assert!(
        stdout.contains(
            "conflict config/app.toml
"
        ),
        "{stdout}"
    );
    let undo_ops_after_b = operations(&ord)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let undo_a = undo_yes(&ord, &run_hex_prefix(&info_a));
    assert_eq!(undo_a.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&undo_a.stdout);
    assert!(stdout.contains("refusing config/app.toml"), "{stdout}");
    assert!(stdout.contains("undo refused"), "{stdout}");
    assert_eq!(
        operations(&ord)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_b,
        "the refused undo recorded an undo-by-run operation for run A"
    );
}

#[test]
fn second_undo_with_every_path_already_reverted_records_nothing() {
    let ord = OrdHarness::shared("undo-run-twice-clean");
    init_repo(&ord);
    let run = [0x73; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "revert.txt", b"before revert\n");
        write_work(&ord, "removed.txt", b"before removed\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "revert.txt", b"agent revert\n");
        write_work(&ord, "added.txt", b"agent added\n");
        fs::remove_file(ord.work().join("removed.txt")).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let first = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let undo_ops_after_first = operations(&ord)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        second.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stdout = String::from_utf8_lossy(&second.stdout);
    let expected = format!("nothing to undo for run {}\n", info.hex);
    assert!(stdout.contains(&expected), "{stdout}");
    assert!(!stdout.contains("conflict "), "{stdout}");
    assert_eq!(
        operations(&ord)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the second undo recorded another undo-by-run operation"
    );
    assert_eq!(read_work(&ord, "revert.txt"), b"before revert\n");
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(read_work(&ord, "removed.txt"), b"before removed\n");
}

#[test]
fn existing_conflict_is_refused_in_the_preview_before_confirmation() {
    let ord = OrdHarness::shared("undo-run-existing-conflict");
    init_repo(&ord);
    let info = standard_run(&ord, [0x74; 16]);
    let first = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let undo_ops_after_first = operations(&ord)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(second.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("refusing conflict.txt"), "{stdout}");
    assert!(
        stdout.contains("resolve it, then run 'ord save'"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("can't make a conflict side from an existing conflict entry"),
        "the refusal happened only after confirmation: {stderr}"
    );
    assert_eq!(
        operations(&ord)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the refused undo recorded another undo-by-run operation"
    );
}

#[cfg(target_os = "linux")]
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A real terminal decline through util-linux `script` on Linux. Windows has
/// no standard-library ConPTY API; the confirmation decision itself is also
/// unit-tested in undo_run.rs on every platform.
#[cfg(target_os = "linux")]
#[test]
fn terminal_question_declined_applies_nothing() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let ord = OrdHarness::shared("undo-run-tty-decline");
    init_repo(&ord);
    let info = standard_run(&ord, [0x72; 16]);
    let count = operations(&ord).len();
    let command_text = format!(
        "cd {} && {} undo --run {}",
        shell_quote(&ord.work().to_string_lossy()),
        shell_quote(&crate::common::binary().to_string_lossy()),
        shell_quote(&run_hex_prefix(&info)),
    );
    let spawned = Command::new("script")
        .args(["-q", "-e", "-c", &command_text, "/dev/null"])
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("could not start script: {e}"),
    };
    child.stdin.as_mut().unwrap().write_all(b"n\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Undo these changes? [y/N/d/s]"), "{text}");
    assert!(text.contains("not undoing; no changes applied"), "{text}");
    assert_eq!(read_work(&ord, "revert.txt"), b"agent revert\n");
    assert!(ord.work().join("added.txt").exists());
    assert_eq!(operations(&ord).len(), count);
}

#[test]
fn undo_run_dry_run_previews_off_tty_without_yes_or_mutation() {
    let ord = OrdHarness::shared("undo-run-dry-run");
    init_repo(&ord);
    let info = standard_run(&ord, [0x42; 16]);
    // Unsnapshotted working-copy file proves commands::prepare is not called.
    write_work(&ord, "untracked_unsaved.txt", b"must not be snapshotted\n");

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    for flag in ["--dry-run", "-n"] {
        let out = ord.run(["undo", "--run", &run_hex_prefix(&info), flag]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "flag={flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout,
            "remove added.txt\n\
             conflict conflict.txt\n\
             revert nested/revert.txt\n\
             restore removed.txt\n\
             revert revert.txt\n\
             5 paths to undo: 2 revert, 1 remove, 1 restore, 1 conflict\n",
            "flag={flag}: {stdout}"
        );
        assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
        assert_eq!(read_work(&ord, "revert.txt"), b"agent revert\n");
        assert!(ord.work().join("added.txt").exists());
        assert!(!ord.work().join("removed.txt").exists());
    }
}

#[test]
fn undo_run_dry_run_refuses_existing_conflict_without_mutation() {
    let ord = OrdHarness::shared("undo-run-dry-run-refuse");
    init_repo(&ord);
    let info = standard_run(&ord, [0x79; 16]);

    // First real undo creates a conflict on conflict.txt.
    let first = ord.run(["undo", "--run", &run_hex_prefix(&info), "--yes"]);
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Dry-run against the same run detects the existing conflict, prints the
    // refusal preview, exits non-zero, and leaves .ord/oplog byte-identical.
    let dry = ord.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(dry.status.code(), Some(1));
    let stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(stdout.contains("refusing conflict.txt"), "{stdout}");
    assert!(
        stdout.contains("undo refused; no changes will be applied"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(stderr.contains("conflict.txt"), "{stderr}");
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn non_overlapping_text_edit_previews_as_merge_and_completes_without_conflict() {
    let ord = OrdHarness::shared("undo-run-3way-clean-merge");
    init_repo(&ord);
    let run = [0x81; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(
            &ord,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &ord,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(
            &ord,
            "notes.txt",
            b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let objects_before: Vec<_> = {
        let mut paths = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        walk(&ord.work().join(".ord/objects"), &mut paths);
        paths.sort();
        paths
    };
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    // Dry-run previews `merge` and writes zero objects.
    let dry = ord.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8(dry.stdout).unwrap();
    assert_eq!(
        dry_out,
        "merge notes.txt\n1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    let objects_after_dry: Vec<_> = {
        let mut paths = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        walk(&ord.work().join(".ord/objects"), &mut paths);
        paths.sort();
        paths
    };
    assert_eq!(objects_after_dry, objects_before);

    // Real undo cleanly merges with zero conflict entries.
    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("merge notes.txt\n"), "{stdout}");
    assert!(stdout.contains("1 merge, 0 conflict\n"), "{stdout}");
    assert!(!stdout.contains("conflict notes.txt"), "{stdout}");
    assert!(!stdout.contains("conflict files written"), "{stdout}");
    assert_eq!(
        read_work(&ord, "notes.txt"),
        b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n"
    );
    let (kind, _) = root_entry(&ord, b"notes.txt").unwrap();
    assert_eq!(kind, EntryKind::File);

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&list.stdout), "no conflicts\n");

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn overlapping_multiline_edit_writes_hunk_markers_and_status_detects_untouched_conflict() {
    let ord = OrdHarness::shared("undo-run-hunk-conflict");
    init_repo(&ord);
    let run = [0x82; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(
            &ord,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &ord,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(
            &ord,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (user)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected = b"line 1\nline 2\nline 3\nline 4\n\
<<<<<<< current\n\
line 5 (user)\n\
||||||| after agent run\n\
line 5 (agent)\n\
=======\n\
line 5 (before)\n\
>>>>>>> before agent run\n\
line 6\n";
    assert_eq!(read_work(&ord, "notes.txt"), expected);

    // `ord status` still sees the untouched conflict via WC_State.
    let status = ord.run(["status"]);
    assert_eq!(
        status.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(status_out.contains("conflicts:"), "{status_out}");
    assert!(status_out.contains("notes.txt (text;"), "{status_out}");

    // `ord save` keeps the untouched conflict entry as EntryKind::Conflict.
    let save = ord.run(["save", "-m", "still conflicted"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&save.stderr)
    );
    let (kind, _) = root_entry(&ord, b"notes.txt").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
}

#[cfg(unix)]
#[test]
fn mode_mismatch_with_non_overlapping_text_stays_conflict() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("undo-run-mode-mismatch");
    init_repo(&ord);
    let run = [0x83; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "run.sh", b"line 1\nline 2\nline 3\nline 4\nbefore\n");
        fs::set_permissions(ord.work().join("run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "run.sh", b"line 1\nline 2\nline 3\nline 4\nagent\n");
        fs::set_permissions(ord.work().join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(&ord, "run.sh", b"USER 1\nline 2\nline 3\nline 4\nagent\n");
        fs::set_permissions(ord.work().join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict run.sh\n"), "{stdout}");
    assert!(!stdout.contains("merge run.sh\n"), "{stdout}");
    let (kind, _) = root_entry(&ord, b"run.sh").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
}

#[test]
fn binary_non_overlapping_bytes_stay_conflict() {
    let ord = OrdHarness::shared("undo-run-binary-no-merge");
    init_repo(&ord);
    let run = [0x84; 16];
    let info = with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "data.bin", b"line 1\n\x00\nline 3\n");
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&ord, "data.bin", b"line 1\n\x00\nagent 3\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(&ord, "data.bin", b"user 1\n\x00\nagent 3\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&ord, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict data.bin\n"), "{stdout}");
    let (kind, _) = root_entry(&ord, b"data.bin").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    assert_eq!(read_work(&ord, "data.bin"), b"user 1\n\x00\nagent 3\n");
}

#[test]
fn undo_run_dry_run_detects_unsaved_conflict_and_collision_without_mutation() {
    let ord = OrdHarness::shared("undo-run-dry-run-dirty-conflict");
    init_repo(&ord);
    let info = standard_run(&ord, [0x51; 16]);

    // Edit an agent-touched file without saving.
    write_work(&ord, "revert.txt", b"unsaved human edit\n");
    let state_before = ord_store_snapshot(&ord);

    let dry = ord.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let stdout = String::from_utf8(dry.stdout).unwrap();
    assert_eq!(
        stdout,
        "remove added.txt\n\
         conflict conflict.txt\n\
         revert nested/revert.txt\n\
         restore removed.txt\n\
         conflict revert.txt\n\
         5 paths to undo: 1 revert, 1 remove, 1 restore, 2 conflict\n",
        "{stdout}"
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);

    // Replace an agent-added file with a directory without saving (file/dir collision).
    fs::remove_file(ord.work().join("added.txt")).unwrap();
    write_work(&ord, "added.txt/child.txt", b"nested\n");

    let dry_collision = ord.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(
        dry_collision.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry_collision.stderr)
    );
    let stdout_collision = String::from_utf8(dry_collision.stdout).unwrap();
    assert_eq!(
        stdout_collision,
        "conflict added.txt\n\
         conflict conflict.txt\n\
         revert nested/revert.txt\n\
         restore removed.txt\n\
         conflict revert.txt\n\
         5 paths to undo: 1 revert, 0 remove, 1 restore, 3 conflict\n",
        "{stdout_collision}"
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);
}

#[test]
fn undo_run_dry_run_refuses_active_git_operation_unless_forced() {
    let ord = OrdHarness::shared("undo-run-dry-run-git-in-progress");
    crate::common::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        crate::common::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    let init = run_isolated(&["init", "--git"]);
    assert!(init.status.success(), "{init:?}");
    let info = standard_run(&ord, [0x61; 16]);

    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let state_before = ord_store_snapshot(&ord);

    let refused = run_isolated(&["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("Git merge is in progress"),
        "stderr: {stderr}"
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);

    let forced = run_isolated(&[
        "undo",
        "--run",
        &run_hex_prefix(&info),
        "--dry-run",
        "--force",
    ]);
    assert_eq!(
        forced.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);
}

#[test]
fn undo_run_path_scoped_and_exclude_preserve_unselected_changes_and_three_way_merge() {
    let ord = OrdHarness::shared("undo-run-path-scoped");
    init_repo(&ord);
    let info = standard_run(&ord, [0x73; 16]);
    let prefix = run_hex_prefix(&info);

    // 1. Dry-run with a single path previews only that path and writes nothing.
    let state_before = ord_store_snapshot(&ord);
    let dry_one = ord.run(["undo", "--run", &prefix, "--dry-run", "revert.txt"]);
    assert_eq!(
        dry_one.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry_one.stderr)
    );
    let dry_text = String::from_utf8(dry_one.stdout).unwrap();
    assert_eq!(
        dry_text,
        "revert revert.txt\n1 path to undo: 1 revert, 0 remove, 0 restore, 0 conflict\n"
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);

    // 2. Untouched path fails clearly without modifying the working copy.
    let bad_path = ord.run(["undo", "--run", &prefix, "--dry-run", "keep.txt"]);
    assert_eq!(bad_path.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_path.stderr).contains("was not changed by agent run"),
        "{}",
        String::from_utf8_lossy(&bad_path.stderr)
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);

    // 3. Apply path-scoped undo for `revert.txt` and directory `nested`:
    //    only those paths are reverted; `added.txt`, `removed.txt`, and `conflict.txt` stay untouched.
    let scoped = ord.run(["undo", "--run", &prefix, "--yes", "revert.txt", "nested"]);
    assert_eq!(
        scoped.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scoped.stderr)
    );
    assert_eq!(read_work(&ord, "revert.txt"), b"before revert\n");
    assert_eq!(read_work(&ord, "nested/revert.txt"), b"nested before\n");
    assert_eq!(read_work(&ord, "added.txt"), b"agent added\n");
    assert!(!ord.work().join("removed.txt").exists());
    assert_eq!(read_work(&ord, "conflict.txt"), b"person later\n");
    assert_eq!(read_work(&ord, "device-only.txt"), b"person during\n");

    // 4. Undo the remaining run changes while excluding `conflict.txt`:
    //    `added.txt` is removed and `removed.txt` is restored, while `conflict.txt` stays untouched.
    let excluded = ord.run([
        "undo",
        "--run",
        &prefix,
        "--yes",
        "--exclude",
        "conflict.txt",
    ]);
    assert_eq!(
        excluded.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&excluded.stderr)
    );
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(read_work(&ord, "removed.txt"), b"bring me back\n");
    assert_eq!(read_work(&ord, "conflict.txt"), b"person later\n");
}

#[test]
fn undo_run_path_scoped_preserves_clean_three_way_merge() {
    let ord = OrdHarness::shared("undo-run-scoped-merge");
    init_repo(&ord);
    let run = [0x74; 16];

    with_write_repo(&ord, |repo, idx, device| {
        write_work(&ord, "merge.txt", b"line1\nline2\nline3\nline4\nline5\n");
        write_work(&ord, "keep_agent.txt", b"old\n");
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        start_run(repo, idx, &agent);
        write_work(&ord, "merge.txt", b"agent1\nline2\nline3\nline4\nline5\n");
        write_work(&ord, "keep_agent.txt", b"new from agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        // Non-overlapping later edit at the bottom of merge.txt.
        write_work(&ord, "merge.txt", b"agent1\nline2\nline3\nline4\nlater5\n");
        scan::snapshot(repo, idx, device).unwrap();
    });

    let prefix: String = hex::encode(run).chars().take(8).collect();
    let out = ord.run(["undo", "--run", &prefix, "--yes", "merge.txt"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("merge merge.txt\n"), "{stdout}");
    assert_eq!(
        read_work(&ord, "merge.txt"),
        b"line1\nline2\nline3\nline4\nlater5\n"
    );
    assert_eq!(read_work(&ord, "keep_agent.txt"), b"new from agent\n");
}

#[test]
fn undo_rejects_paths_and_exclude_without_run() {
    let ord = OrdHarness::shared("undo-path-usage-errors");
    init_repo(&ord);

    for bad in [
        &["undo", "file.txt"][..],
        &["undo", "--exclude", "file.txt"][..],
        &["undo", "--op", "abcdef", "file.txt"][..],
        &["undo", "--op", "abcdef", "--exclude", "file.txt"][..],
        &["undo", "--stat"][..],
        &["undo", "--patch"][..],
        &["undo", "--op", "abcdef", "--stat"][..],
        &["undo", "--op", "abcdef", "--patch"][..],
    ] {
        let out = ord.run(bad);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected clap usage error (exit 2) for ord {bad:?}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn undo_run_dry_run_stat_patch_and_color_preview() {
    let ord = OrdHarness::shared("undo-run-stat-patch-color");
    init_repo(&ord);
    let info = standard_run(&ord, [0x75; 16]);
    let prefix = run_hex_prefix(&info);

    // Plain --dry-run --stat emits zero ANSI bytes and includes diffstat + summary.
    let stat_out = ord.run(["undo", "--run", &prefix, "--dry-run", "--stat"]);
    assert_eq!(
        stat_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stat_out.stderr)
    );
    let stat_text = String::from_utf8(stat_out.stdout).unwrap();
    assert!(!stat_text.contains('\x1b'), "{stat_text}");
    assert!(stat_text.contains("revert revert.txt\n"), "{stat_text}");
    assert!(stat_text.contains("D added.txt"), "{stat_text}");
    assert!(stat_text.contains("A removed.txt"), "{stat_text}");
    assert!(stat_text.contains("M revert.txt"), "{stat_text}");
    assert!(stat_text.contains("5 files changed,"), "{stat_text}");

    // --dry-run --patch emits unified diff hunks.
    let patch_out = ord.run(["undo", "--run", &prefix, "--dry-run", "--patch"]);
    assert_eq!(
        patch_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&patch_out.stderr)
    );
    let patch_text = String::from_utf8(patch_out.stdout).unwrap();
    assert!(!patch_text.contains('\x1b'), "{patch_text}");
    assert!(
        patch_text.contains("diff --ord a/revert.txt b/revert.txt\n"),
        "{patch_text}"
    );
    assert!(
        patch_text.contains("-agent revert\n+before revert\n"),
        "{patch_text}"
    );

    // --color=always styles both preview action verbs and stat/patch output.
    let color_out = ord.run([
        "--color=always",
        "undo",
        "--run",
        &prefix,
        "--dry-run",
        "--stat",
        "--patch",
    ]);
    assert_eq!(
        color_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&color_out.stderr)
    );
    let color_text = String::from_utf8(color_out.stdout).unwrap();
    assert!(
        color_text.contains("\x1b[33mrevert\x1b[0m revert.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[31mremove\x1b[0m added.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[32mrestore\x1b[0m removed.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[1;31mconflict\x1b[0m conflict.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("diff --ord a/revert.txt b/revert.txt"),
        "{color_text}"
    );
}

#[test]
fn undo_run_conflict_hints_surface_interactive_resolve_and_show() {
    let ord = OrdHarness::shared("undo-run-conflict-hints");
    init_repo(&ord);
    let info = standard_run(&ord, [0x76; 16]);
    let prefix = run_hex_prefix(&info);

    let out = undo_yes(&ord, &prefix);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("'ord resolve'"), "{stdout}");
    assert!(stdout.contains("'ord resolve --show'"), "{stdout}");
    assert!(stdout.contains("'ord resolve --list'"), "{stdout}");
    assert!(
        stdout.contains("'ord resolve --mark-resolved <path>'"),
        "{stdout}"
    );
    assert!(
        stdout.contains("'ord resolve --take <side> <path>'"),
        "{stdout}"
    );
    assert!(stdout.contains("'ord save'"), "{stdout}");
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_question_inspects_stat_and_diff_before_declining() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let ord = OrdHarness::shared("undo-run-tty-inspect");
    init_repo(&ord);
    let info = standard_run(&ord, [0x77; 16]);
    let count = operations(&ord).len();
    let command_text = format!(
        "cd {} && {} undo --run {}",
        shell_quote(&ord.work().to_string_lossy()),
        shell_quote(&crate::common::binary().to_string_lossy()),
        shell_quote(&run_hex_prefix(&info)),
    );
    let spawned = Command::new("script")
        .args(["-q", "-e", "-c", &command_text, "/dev/null"])
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("could not start script: {e}"),
    };
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"s\nd\nn\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Undo these changes? [y/N/d/s]"), "{text}");
    assert!(text.contains("5 files changed,"), "{text}");
    assert!(
        text.contains("diff --ord a/revert.txt b/revert.txt"),
        "{text}"
    );
    assert!(text.contains("not undoing; no changes applied"), "{text}");
    assert_eq!(operations(&ord).len(), count);
}

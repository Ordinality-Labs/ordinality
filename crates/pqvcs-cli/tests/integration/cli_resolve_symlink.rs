//! Unix symlink conflict integration tests for `ord resolve`.

use std::fs;
use std::os::unix::fs::symlink;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::{init_repo, inspect, text, with_write_repo, write_work, OrdHarness};

fn current_tree(repo: &Repo, idx: &OpIndex) -> Tree {
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

fn root_entry_kind(ord: &OrdHarness, name: &[u8]) -> Option<EntryKind> {
    inspect(ord, |repo, idx| {
        current_tree(repo, idx).get(name).map(|e| e.kind)
    })
}

#[test]
fn merge_symlink_vs_file_conflict_unmaterialized_and_resolves_cleanly() {
    let ord = OrdHarness::shared("resolve-merge-symlink-vs-file");
    init_repo(&ord);
    write_work(&ord, "entry", b"base\n");
    let save_base = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(
        save_base.status.code(),
        Some(0),
        "{}",
        text(&save_base.stderr)
    );

    // Record `base_id`, then save a symlink on `main` and a divergent regular
    // file commit on `side`.
    let base_id = with_write_repo(&ord, |repo, idx, _| {
        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
        view.branch(b"main").unwrap().clone()
    });

    // On main, replace `entry` with a symlink.
    fs::remove_file(ord.work().join("entry")).unwrap();
    symlink("target-main", ord.work().join("entry")).unwrap();
    let save_main = ord.run_in_process(["save", "-m", "main symlink"]);
    assert_eq!(
        save_main.status.code(),
        Some(0),
        "{}",
        text(&save_main.stderr)
    );

    // Create a divergent commit on branch `side` that modifies `entry` as a regular file.
    with_write_repo(&ord, |repo, idx, device| {
        let store = repo.store();
        let alg = repo.config().hash;
        let side_blob = store_file(
            store,
            alg,
            b"side regular file\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let side_tree = Tree::new(vec![TreeEntry {
            name: b"entry".to_vec(),
            kind: EntryKind::File,
            target: side_blob,
        }])
        .unwrap();
        let side_tree_id = store.put(&side_tree.encode().unwrap()).unwrap();
        let side_change = Change {
            id: ChangeId([0x5a; 16]),
            parents: vec![base_id],
            tree: side_tree_id,
            description: b"side file".to_vec(),
            time: 2,
            predecessors: Vec::new(),
        };
        let side_id = store.put(&side_change.encode().unwrap()).unwrap();

        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&store.get(&view_id).unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"side".to_vec(), side_id.clone()));
        let new_view = View::new(view.working_copy.clone(), branches).unwrap();
        record(
            repo,
            idx,
            device,
            op_type::RESTORE,
            &new_view,
            &[side_id],
            None,
        )
        .unwrap();
    });

    // Merge `side` into `main` -> symlink-vs-file conflict.
    let merge = ord.run_in_process(["merge", "side", "-m", "merge side"]);
    assert_eq!(merge.status.code(), Some(0), "{}", text(&merge.stderr));

    // Must not write a regular file with diff3 markers on disk.
    assert!(
        fs::symlink_metadata(ord.work().join("entry")).is_err(),
        "symlink-vs-file conflict must not materialize a regular file on disk"
    );

    let status = ord.run_in_process(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(status_out.contains("entry"), "{status_out}");
    assert!(status_out.contains("symlink"), "{status_out}");

    // Validate live `ord resolve --list --json` and `--show --json` payloads
    // for a real symlink conflict against `resolve-v1.schema.json`.
    let list_json_out = ord.run_in_process(["resolve", "--list", "--json"]);
    assert_eq!(
        list_json_out.status.code(),
        Some(0),
        "{}",
        text(&list_json_out.stderr)
    );
    let list_json = text(&list_json_out.stdout);
    assert!(list_json.contains("\"kind\":\"symlink\""), "{list_json}");
    assert!(list_json.contains("\"hunk_count\":null"), "{list_json}");
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &list_json);

    let show_json_out = ord.run_in_process(["resolve", "--show", "entry", "--json"]);
    assert_eq!(
        show_json_out.status.code(),
        Some(0),
        "{}",
        text(&show_json_out.stderr)
    );
    let show_json = text(&show_json_out.stdout);
    assert!(show_json.contains("\"kind\":\"symlink\""), "{show_json}");
    assert!(show_json.contains("\"hunk_count\":null"), "{show_json}");
    assert!(show_json.contains("\"preview\":"), "{show_json}");
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &show_json);

    // Resolving with `--ours` restores the symlink entry and a real symlink on Unix.
    let ours = ord.run_in_process(["resolve", "--take", "ours", "entry"]);
    assert_eq!(ours.status.code(), Some(0), "{}", text(&ours.stderr));
    assert_eq!(root_entry_kind(&ord, b"entry"), Some(EntryKind::Symlink));
    assert_eq!(
        fs::read_link(ord.work().join("entry"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target-main"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

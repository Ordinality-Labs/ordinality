use std::path::Path;

use super::*;
use crate::helpers::strip_repo_prefix;
use crate::term::Style;

#[test]
fn strip_repo_prefix_verifies_root_identity() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("Repo");
    std::fs::create_dir(&repo_root).unwrap();

    let same_case = repo_root.join("a.txt");
    assert_eq!(
        strip_repo_prefix(&same_case, &repo_root, false),
        Some(Path::new("a.txt"))
    );

    let other_case_root = base.join("repo");
    let other_case_file = other_case_root.join("a.txt");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);
    if same_dir {
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, true),
            Some(Path::new("a.txt"))
        );
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert_eq!(strip_repo_prefix(&other_case_root, &repo_root, true), None);
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, true), None);
    }
}

fn branch_view(entries: &[(&[u8], u8)]) -> View {
    use pqvcs_kernel::hash::HashAlgorithm;

    let id = |tag: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]);
    let branches = entries
        .iter()
        .map(|(name, tag)| (name.to_vec(), id(*tag)))
        .collect();
    View::new(id(99), branches).unwrap()
}

fn branch_id(tag: u8) -> ObjectId {
    use pqvcs_kernel::hash::HashAlgorithm;

    ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
}

#[test]
fn save_prefers_an_attached_branch_at_the_parent() {
    let view = branch_view(&[(b"main", 1), (b"topic", 1)]);
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"topic".to_vec())
    );
}

#[test]
fn save_falls_back_to_main_when_the_attached_branch_is_not_at_the_parent() {
    let view = branch_view(&[(b"main", 1), (b"topic", 2)]);
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: false,
            }
        ),
        None
    );
}

#[test]
fn save_keeps_the_main_rule_for_default_main_and_leaves_main_unchanged_when_detached() {
    let view = branch_view(&[(b"main", 1)]);
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::DefaultMain),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(2)), &SyncPointBranch::DefaultMain),
        None
    );
    assert_eq!(
        branch_to_move(
            &view,
            Some(&branch_id(1)),
            &SyncPointBranch::Attached {
                name: b"topic".to_vec(),
                fallback_to_main: true,
            }
        ),
        Some(b"main".to_vec())
    );
    assert_eq!(
        branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::Detached),
        None
    );
    assert_eq!(
        branch_to_move(&branch_view(&[]), None, &SyncPointBranch::Detached),
        None
    );
}

#[test]
fn diff_trees_matches_flatten_oracle_for_added_modified_deleted_and_empty_dirs() {
    use std::collections::BTreeMap;

    use pqvcs_kernel::history::EntryKind;

    use crate::wc::state::Entry;
    use crate::wc::tree::{build_tree, flatten};

    let f = crate::ops::test_support::fixture();
    let store = f.repo.store();
    let blob = |data: &[u8]| {
        let mut enc = pqvcs_kernel::encoding::Encoder::new(pqvcs_kernel::encoding::DomainTag::BLOB);
        enc.bytes(data);
        store.put(&enc.finish().unwrap()).unwrap()
    };
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let file = |data: &[u8]| Entry {
        kind: EntryKind::File,
        target: blob(data),
    };
    let empty_dir = Entry {
        kind: EntryKind::Directory,
        target: empty_tree.clone(),
    };

    let mut old_map = BTreeMap::new();
    old_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
    old_map.insert(b"dir/mod.txt".to_vec(), file(b"v1"));
    old_map.insert(b"dir/del.txt".to_vec(), file(b"gone"));
    old_map.insert(b"empty_old".to_vec(), empty_dir.clone());
    let old_root = build_tree(store, &old_map).unwrap();

    let mut new_map = BTreeMap::new();
    new_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
    new_map.insert(b"dir/mod.txt".to_vec(), file(b"v2"));
    new_map.insert(b"dir/add.txt".to_vec(), file(b"new"));
    new_map.insert(b"empty_new".to_vec(), empty_dir);
    let new_root = build_tree(store, &new_map).unwrap();

    let oracle = |parent: Option<&ObjectId>, current: &ObjectId| {
        let p_tree = match parent {
            Some(id) => Tree::decode(&store.get(id).unwrap()).unwrap(),
            None => Tree::empty(),
        };
        let c_tree = Tree::decode(&store.get(current).unwrap()).unwrap();
        let mut p_flat = BTreeMap::new();
        flatten(store, &p_tree, &mut p_flat, None, EmptyDirs::Omit).unwrap();
        let mut c_flat = BTreeMap::new();
        flatten(store, &c_tree, &mut c_flat, None, EmptyDirs::Omit).unwrap();
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        for (path, cur) in &c_flat {
            match p_flat.get(path) {
                None => added.push(path.clone()),
                Some(prev) if prev != cur => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in p_flat.keys() {
            if !c_flat.contains_key(path) {
                deleted.push(path.clone());
            }
        }
        (added, modified, deleted)
    };

    let diff = diff_trees(store, Some(&old_root), &new_root, &empty_tree).unwrap();
    let (exp_add, exp_mod, exp_del) = oracle(Some(&old_root), &new_root);
    assert_eq!(diff.added, exp_add);
    assert_eq!(diff.modified, exp_mod);
    assert_eq!(diff.deleted, exp_del);
    assert_eq!(diff.added, vec![b"dir/add.txt".to_vec()]);
    assert_eq!(diff.modified, vec![b"dir/mod.txt".to_vec()]);
    assert_eq!(diff.deleted, vec![b"dir/del.txt".to_vec()]);

    // Initial commit (parent = None)
    let init_diff = diff_trees(store, None, &new_root, &empty_tree).unwrap();
    let (exp_add, exp_mod, exp_del) = oracle(None, &new_root);
    assert_eq!(init_diff.added, exp_add);
    assert_eq!(init_diff.modified, exp_mod);
    assert_eq!(init_diff.deleted, exp_del);
}

#[test]
fn format_save_confirmation_preserves_plain_and_emits_ansi_when_colored() {
    let proof_path = Path::new(".ord/proofs/abc123.ocp");
    let plain = format_save_confirmation(
        "kmnopqrs",
        1,
        2,
        3,
        b"fix\x1b[31mmsg",
        Some(proof_path),
        Style::plain(),
    );
    assert_eq!(
        plain,
        "saved kmnopqrs (1 added, 2 modified, 3 deleted): fix\\x1b[31mmsg\nproof .ord/proofs/abc123.ocp\n"
    );
    assert!(!plain.contains('\x1b'));

    let colored = format_save_confirmation(
        "kmnopqrs",
        1,
        2,
        3,
        b"fix\x1b[31mmsg",
        Some(proof_path),
        Style::colored(),
    );
    assert!(colored.contains("\x1b[1;32msaved\x1b[0m"));
    assert!(colored.contains("\x1b[1;35mkmnopqrs\x1b[0m"));
    assert!(colored.contains("\x1b[32m1 added\x1b[0m"));
    assert!(colored.contains("\x1b[33m2 modified\x1b[0m"));
    assert!(colored.contains("\x1b[31m3 deleted\x1b[0m"));
    assert!(colored.contains("fix\\x1b[31mmsg"));
    assert!(colored.contains("\x1b[1mproof\x1b[0m \x1b[35m.ord/proofs/abc123.ocp\x1b[0m"));
}

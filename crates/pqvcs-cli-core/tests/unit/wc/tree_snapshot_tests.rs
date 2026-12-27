use pqvcs_cli_core::wc::state::{Entry, FlatEntries};
use pqvcs_cli_core::wc::tree::TreeAttrSummary;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

fn oid(tag: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[tag; 48]).unwrap()
}

fn file(tag: u8) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: oid(tag),
    }
}

#[test]
fn tree_attr_summary_matches_tree_stats_and_dfs_preorder() {
    let mut flat = FlatEntries::new();
    flat.insert(b".gitattributes", file(1));
    flat.insert(b"!foo/.gitattributes", file(2));
    flat.insert(b"a-b/.gitattributes", file(3));
    flat.insert(b"a/.gitattributes", file(4));
    flat.insert(b"a/b/.gitattributes", file(5));
    flat.insert(
        b"a/sym/.gitattributes",
        Entry {
            kind: EntryKind::Symlink,
            target: oid(6),
        },
    );
    flat.insert(b"d00/sub/file.txt", file(7));

    let summary = TreeAttrSummary::from_flat_entries(&flat).unwrap();

    // Distinct dirs: "!foo", "a-b", "a", "a/b", "a/sym", "d00", "d00/sub" (7 dirs)
    // Leaf entries: 7 -> total entries = 14, max_depth = 2.
    assert_eq!(summary.stats.entries, 14);
    assert_eq!(summary.stats.max_depth, 2);
    let expected_dirs: &[&[u8]] = &[b"!foo", b"a-b", b"a", b"a/b", b"a/sym", b"d00", b"d00/sub"];
    let expected_bytes: usize = flat
        .iter()
        .map(|(p, _)| p.len())
        .sum::<usize>()
        .saturating_add(expected_dirs.iter().map(|d| d.len()).sum::<usize>());
    assert_eq!(summary.stats.path_bytes, expected_bytes);

    // DFS pre-order: root "", then "!foo", then "a", "a/b", then "a-b".
    // Symlink ".gitattributes" under "a/sym" must be ignored.
    let expected_attrs = vec![
        (Vec::new(), oid(1)),
        (b"!foo".to_vec(), oid(2)),
        (b"a".to_vec(), oid(4)),
        (b"a/b".to_vec(), oid(5)),
        (b"a-b".to_vec(), oid(3)),
    ];
    assert_eq!(summary.attr_files, expected_attrs);
}

#[test]
fn tree_attr_summary_rejects_directory_entries() {
    let mut flat = FlatEntries::new();
    flat.insert(
        b"empty",
        Entry {
            kind: EntryKind::Directory,
            target: oid(9),
        },
    );
    assert!(TreeAttrSummary::from_flat_entries(&flat).is_err());
}

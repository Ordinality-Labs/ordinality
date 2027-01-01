use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::state::FlatEntries;
use crate::wc::tree::tests::{put_tree, CountingStore};
use crate::wc::tree::{EmptyDirs, TreeBudget, TreeCache};

fn put_blob(store: &MemoryStore, content: &[u8]) -> ObjectId {
    store
        .put(
            &Blob {
                content: content.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
}

fn assert_budget_err(res: Result<(), CliError>, expected_field: &str, label: &str) {
    assert!(
        matches!(
            res,
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field:?}, got {res:?}"
    );
}

#[test]
fn scoped_flatten_charges_directly_matched_leaves_and_submodules() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"data");
    let sub_tree = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"file.rs".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            },
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: blob_id.clone(),
            },
        ],
    );
    let sibling_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"ignored.rs".to_vec(),
            kind: EntryKind::File,
            target: blob_id,
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Directory,
                target: sub_tree,
            },
            TreeEntry {
                name: b"other".to_vec(),
                kind: EntryKind::Directory,
                target: sibling_tree,
            },
        ],
    );

    // Visited entries for scope ["dir/file.rs", "dir/submod"]:
    //   1. "dir" (AncestorOnly, 3 bytes)
    //   2. "dir/file.rs" (InScope leaf, 11 bytes)
    //   3. "dir/submod" (InScope submodule, 10 bytes)
    // Total: 3 entries, 24 path bytes. Outside sibling "other" is never charged or decoded.
    let scope = vec![b"dir/file.rs".to_vec(), b"dir/submod".to_vec()];

    // Entry limit 2 < 3 fails before pushing "dir/submod".
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 2,
        path_bytes: 1024,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree entry limit",
        "leaf+submodule entry limit",
    );
    assert!(
        opaque.is_empty(),
        "submodule must not be pushed on budget failure"
    );

    // Path-byte limit 23 < 24 fails before pushing "dir/submod".
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 16,
        path_bytes: 23,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree path byte limit",
        "leaf+submodule path byte limit",
    );
    assert!(
        opaque.is_empty(),
        "submodule must not be pushed on path byte failure"
    );

    // Exact fit (3 entries, 24 path bytes) succeeds and skips "other".
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 3,
        path_bytes: 24,
    };
    cache
        .flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
    assert_eq!(out.len(), 2);
    assert_eq!(opaque, vec![b"dir/submod".to_vec()]);
    assert_eq!(
        counting.get_ids().len(),
        2,
        "only root and dir should be decoded; outside sibling must be skipped"
    );
}

#[test]
fn scoped_flatten_charges_empty_dirs_keep_and_omit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_dir = put_tree(&store, Vec::new());
    let root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"empty".to_vec(),
            kind: EntryKind::Directory,
            target: empty_dir,
        }],
    );
    let scope = vec![b"empty".to_vec()];

    // Under EmptyDirs::Keep, "empty" costs 1 entry and 5 path bytes.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 0,
        path_bytes: 1024,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree entry limit",
        "empty dir Keep entry limit",
    );
    // Only root was loaded; budget failed before try_load(&entry.target).
    assert_eq!(counting.get_ids().len(), 1);
    assert!(opaque.is_empty());

    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 1,
        path_bytes: 4,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree path byte limit",
        "empty dir Keep path byte limit",
    );

    // Exact fit under EmptyDirs::Keep: 1 entry, 5 path bytes.
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 1,
        path_bytes: 5,
    };
    cache
        .flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
    assert_eq!(out.len(), 1);
    assert_eq!(opaque, vec![b"empty".to_vec()]);

    // Under EmptyDirs::Omit, delegating to flatten_entries_at charges no extra entries.
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 1,
        path_bytes: 5,
    };
    cache
        .flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Omit,
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
    assert!(out.is_empty());
    assert!(opaque.is_empty());
}

#[test]
fn scoped_flatten_charges_opaque_dir_before_try_load() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"not-a-tree");
    let root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"opaque_dir".to_vec(),
            kind: EntryKind::Directory,
            target: blob_id,
        }],
    );
    let scope = vec![b"opaque_dir".to_vec()];

    // Entry budget exhausted: must fail BEFORE try_load probes blob_id.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 0,
        path_bytes: 1024,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree entry limit",
        "opaque dir entry limit",
    );
    assert_eq!(
        counting.get_ids().len(),
        1,
        "only root should be loaded; opaque target must not be probed after budget failure"
    );
    assert!(opaque.is_empty());

    // Exact fit (1 entry, 10 path bytes) succeeds and marks opaque_dir opaque.
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut opaque = Vec::new();
    let mut budget = TreeBudget {
        entries: 1,
        path_bytes: 10,
    };
    cache
        .flatten_entries_scoped_with_budget(
            &root,
            &scope,
            NameFolding::default(),
            &mut out,
            Some(&mut opaque),
            EmptyDirs::Keep,
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
    assert_eq!(out.len(), 1);
    assert_eq!(opaque, vec![b"opaque_dir".to_vec()]);
}

#[test]
fn scoped_flatten_expanded_dir_matches_unscoped_budget_without_double_counting() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"x");
    let sub = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.rs".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            },
            TreeEntry {
                name: b"b.rs".to_vec(),
                kind: EntryKind::File,
                target: blob_id,
            },
        ],
    );
    let root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"pkg".to_vec(),
            kind: EntryKind::Directory,
            target: sub,
        }],
    );

    // Total entries: "pkg" (3) + "pkg/a.rs" (8) + "pkg/b.rs" (8) = 3 entries, 19 path bytes.
    let mut unscoped_budget = TreeBudget::default();
    let mut unscoped_cache = TreeCache::new(&store);
    let root_tree = unscoped_cache.load(&root).unwrap();
    let mut unscoped_out = FlatEntries::new();
    let mut path_buf = Vec::new();
    let _ = unscoped_cache
        .flatten_entries_at(
            &root,
            &root_tree,
            &mut path_buf,
            &mut unscoped_out,
            None,
            EmptyDirs::Keep,
            &mut unscoped_budget,
        )
        .unwrap();

    let mut scoped_budget = TreeBudget::default();
    let mut scoped_cache = TreeCache::new(&store);
    let mut scoped_out = FlatEntries::new();
    scoped_cache
        .flatten_entries_scoped_with_budget(
            &root,
            &[b"pkg".to_vec()],
            NameFolding::default(),
            &mut scoped_out,
            None,
            EmptyDirs::Keep,
            &mut scoped_budget,
        )
        .unwrap();

    assert_eq!(scoped_budget.entries, unscoped_budget.entries);
    assert_eq!(scoped_budget.path_bytes, unscoped_budget.path_bytes);
    let (max_entries, max_path_bytes, _) = TreeBudget::limits();
    assert_eq!(max_entries.saturating_sub(scoped_budget.entries), 3);
    assert_eq!(max_path_bytes.saturating_sub(scoped_budget.path_bytes), 19);
}

#[test]
fn scoped_flatten_enforces_budget_across_name_folding_ancestor_dag_fanout() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"leaf");
    let leaf_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"target.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id,
        }],
    );

    // Build a 6-level binary DAG where every level has two case-colliding
    // directories ("a" and "A") pointing to the same child tree.
    // All 6 levels match ScopedPathMatch::AncestorOnly for scope "a/a/a/a/a/a/target.txt":
    //   AncestorOnly visits = 2 + 4 + 8 + 16 + 32 + 64 = 126
    //   InScope leaf visits = 64
    //   Total visited entries = 190.
    let mut cur = leaf_tree;
    for _ in 0..6usize {
        cur = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"A".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }

    let scope = vec![b"a/a/a/a/a/a/target.txt".to_vec()];
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // Tight entry budget (10) fails early during AncestorOnly fan-out.
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut budget = TreeBudget {
        entries: 10,
        path_bytes: 1024 * 1024,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &cur,
            &scope,
            folding,
            &mut out,
            None,
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree entry limit",
        "NameFolding DAG entry limit",
    );

    // Tight path-byte budget (64) fails early during AncestorOnly fan-out.
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut budget = TreeBudget {
        entries: 1024,
        path_bytes: 64,
    };
    assert_budget_err(
        cache.flatten_entries_scoped_with_budget(
            &cur,
            &scope,
            folding,
            &mut out,
            None,
            EmptyDirs::Keep,
            &mut budget,
        ),
        "working-copy tree path byte limit",
        "NameFolding DAG path byte limit",
    );

    // Sufficient budget succeeds and charges all 190 visited entries (126 AncestorOnly + 64 leaves).
    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let mut budget = TreeBudget {
        entries: 190,
        path_bytes: 1024 * 1024,
    };
    cache
        .flatten_entries_scoped_with_budget(
            &cur,
            &scope,
            folding,
            &mut out,
            None,
            EmptyDirs::Keep,
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(out.len(), 64);
}

fn entry(name: &[u8], kind: EntryKind, target: &ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind,
        target: target.clone(),
    }
}

fn flatten_scoped_with_budget(
    store: &dyn ObjectStore,
    root: &ObjectId,
    scope: &[Vec<u8>],
    folding: NameFolding,
    budget: &mut TreeBudget,
) -> FlatEntries {
    let mut cache = TreeCache::new(store);
    let mut out = FlatEntries::new();
    cache
        .flatten_entries_scoped_with_budget(
            root,
            scope,
            folding,
            &mut out,
            None,
            EmptyDirs::Keep,
            budget,
        )
        .unwrap();
    out
}

#[test]
fn scoped_flatten_wide_ancestor_directory_under_name_folding() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"data");
    let outside_sub = put_tree(
        &store,
        vec![entry(b"never_decoded.rs", EntryKind::File, &blob_id)],
    );
    let leaf_dir = put_tree(
        &store,
        (0..32u32)
            .map(|i| {
                entry(
                    format!("file_{i:03}.rs").as_bytes(),
                    EntryKind::File,
                    &blob_id,
                )
            })
            .collect(),
    );

    let mut root_entries: Vec<TreeEntry> = (0..256u32)
        .map(|i| {
            entry(
                format!("sibling_{i:04}").as_bytes(),
                EntryKind::Directory,
                &outside_sub,
            )
        })
        .collect();
    root_entries.push(entry(b"TargetDir", EntryKind::Directory, &leaf_dir));
    root_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let root = put_tree(&store, root_entries);

    let scope = vec![
        b"targetdir/FILE_005.rs".to_vec(),
        b"TARGETDIR/file_020.RS".to_vec(),
    ];
    let folding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };

    let counting = CountingStore::new(&store);
    let mut budget = TreeBudget {
        entries: 3,
        path_bytes: b"TargetDir".len()
            + b"TargetDir/file_005.rs".len()
            + b"TargetDir/file_020.rs".len(),
    };
    let out = flatten_scoped_with_budget(&counting, &root, &scope, folding, &mut budget);

    assert_eq!((budget.entries, budget.path_bytes), (0, 0));
    let paths: Vec<&[u8]> = out.keys().collect();
    assert_eq!(
        paths,
        vec![
            b"TargetDir/file_005.rs".as_slice(),
            b"TargetDir/file_020.rs".as_slice(),
        ]
    );
    assert_eq!(counting.get_ids().len(), 2);
}

#[test]
fn scoped_flatten_overlapping_scopes_in_both_orders() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"x");
    let sub = put_tree(
        &store,
        vec![
            entry(b"a.rs", EntryKind::File, &blob_id),
            entry(b"b.rs", EntryKind::File, &blob_id),
        ],
    );
    let root = put_tree(&store, vec![entry(b"dir", EntryKind::Directory, &sub)]);

    let foldings = [
        NameFolding::default(),
        NameFolding {
            case: true,
            normalization: Normalization::None,
        },
        NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        },
    ];
    let scope_orders = [
        vec![b"dir".to_vec(), b"dir/a.rs".to_vec()],
        vec![b"dir/a.rs".to_vec(), b"dir".to_vec()],
    ];

    for folding in foldings {
        for scope in &scope_orders {
            let mut budget = TreeBudget {
                entries: 3,
                path_bytes: b"dir".len() + b"dir/a.rs".len() + b"dir/b.rs".len(),
            };
            let out = flatten_scoped_with_budget(&store, &root, scope, folding, &mut budget);
            assert_eq!((budget.entries, budget.path_bytes), (0, 0));
            let paths: Vec<&[u8]> = out.keys().collect();
            assert_eq!(paths, vec![b"dir/a.rs".as_slice(), b"dir/b.rs".as_slice()]);
        }
    }
}

#[test]
fn scoped_flatten_duplicate_and_case_colliding_scopes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"dup");
    let src_tree = put_tree(
        &store,
        vec![
            entry(b"a.rs", EntryKind::File, &blob_id),
            entry(b"b.rs", EntryKind::File, &blob_id),
            entry(b"c.rs", EntryKind::File, &blob_id),
        ],
    );
    let root = put_tree(&store, vec![entry(b"src", EntryKind::Directory, &src_tree)]);

    let scope = vec![
        b"Src/a.rs".to_vec(),
        b"src/A.RS".to_vec(),
        b"SRC/b.rs".to_vec(),
        b"src/b.rs".to_vec(),
    ];
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    let mut budget = TreeBudget {
        entries: 3,
        path_bytes: b"src".len() + b"src/a.rs".len() + b"src/b.rs".len(),
    };
    let out = flatten_scoped_with_budget(&store, &root, &scope, folding, &mut budget);

    assert_eq!((budget.entries, budget.path_bytes), (0, 0));
    let paths: Vec<&[u8]> = out.keys().collect();
    assert_eq!(paths, vec![b"src/a.rs".as_slice(), b"src/b.rs".as_slice()]);
}

#[test]
fn scoped_flatten_apfs_canonical_normalization() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = put_blob(&store, b"apfs");
    let nfd_dir = "Cafe\u{0301}".as_bytes();
    let nfd_file = "Re\u{0301}sume\u{0301}.txt".as_bytes();
    let nfd_other = "o\u{0308}ther".as_bytes();

    let cafe_tree = put_tree(
        &store,
        vec![
            entry(nfd_file, EntryKind::File, &blob_id),
            entry(b"skip.txt", EntryKind::File, &blob_id),
        ],
    );
    let other_tree = put_tree(
        &store,
        vec![entry(b"unused.txt", EntryKind::File, &blob_id)],
    );
    let mut root_entries = vec![
        entry(nfd_dir, EntryKind::Directory, &cafe_tree),
        entry(nfd_other, EntryKind::Directory, &other_tree),
    ];
    root_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let root = put_tree(&store, root_entries);

    let nfc_scope = vec!["caf\u{00e9}/r\u{00e9}sum\u{00e9}.txt".as_bytes().to_vec()];

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut out = FlatEntries::new();
    let apfs = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    cache
        .flatten_entries_scoped(&root, &nfc_scope, apfs, &mut out, None, EmptyDirs::Keep)
        .unwrap();

    let mut expected_path = nfd_dir.to_vec();
    expected_path.push(b'/');
    expected_path.extend_from_slice(nfd_file);
    let paths: Vec<&[u8]> = out.keys().collect();
    assert_eq!(paths, vec![expected_path.as_slice()]);
    assert_eq!(counting.get_ids().len(), 2);

    let mut cache = TreeCache::new(&store);
    let mut out = FlatEntries::new();
    let ntfs = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    cache
        .flatten_entries_scoped(&root, &nfc_scope, ntfs, &mut out, None, EmptyDirs::Keep)
        .unwrap();
    assert!(out.is_empty());
}

#[test]
fn scoped_flatten_with_budget_empty_scope_flattens_whole_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = put_blob(&store, b"all");
    let sub = put_tree(&store, vec![entry(b"a.rs", EntryKind::File, &blob)]);
    let root = put_tree(
        &store,
        vec![
            entry(b"dir", EntryKind::Directory, &sub),
            entry(b"root.rs", EntryKind::File, &blob),
        ],
    );
    let foldings = [
        NameFolding::default(),
        NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        },
    ];
    for folding in foldings {
        for scope in [vec![b"".to_vec()], vec![b"dir".to_vec(), b"".to_vec()]] {
            let mut budget = TreeBudget {
                entries: 3,
                path_bytes: b"dir".len() + b"dir/a.rs".len() + b"root.rs".len(),
            };
            let out = flatten_scoped_with_budget(&store, &root, &scope, folding, &mut budget);
            assert_eq!((budget.entries, budget.path_bytes), (0, 0));
            assert_eq!(
                out.keys().collect::<Vec<_>>(),
                vec![b"dir/a.rs".as_slice(), b"root.rs".as_slice()]
            );
        }
    }
}

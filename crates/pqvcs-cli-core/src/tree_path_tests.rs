use super::*;
use crate::wc::portable::Normalization;

const STRICT: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::None,
};
const CASE_ONLY: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

fn names(root: &str, cwd: &str, path: &str) -> Result<Vec<String>, CliError> {
    repo_names(Path::new(root), Path::new(cwd), Path::new(path), STRICT).map(|v| {
        v.into_iter()
            .map(|n| String::from_utf8(n).unwrap())
            .collect()
    })
}

#[test]
fn paths_are_read_from_the_current_directory() {
    let root = std::env::temp_dir().join("ord-who-root");
    let sub = root.join("sub");
    let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
    assert_eq!(names(root, sub, "a/b").unwrap(), ["sub", "a", "b"]);
    assert_eq!(names(root, sub, "../a").unwrap(), ["a"]);
    assert_eq!(names(root, sub, "./a/../b").unwrap(), ["sub", "b"]);
    assert_eq!(names(root, root, ".").unwrap(), Vec::<String>::new());
    assert_eq!(names(root, sub, "..").unwrap(), Vec::<String>::new());
    assert_eq!(names(root, root, "x/").unwrap(), ["x"]);
}

#[test]
fn paths_outside_the_root_are_errors() {
    let root = std::env::temp_dir().join("ord-who-root");
    let sub = root.join("sub");
    let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
    assert!(names(root, sub, "../..").is_err());
    assert!(names(root, root, "../x").is_err());
    let sibling = format!("{root}-other");
    assert!(names(root, root, &sibling).is_err());
}

#[test]
fn repo_names_respects_case_insensitive_and_rejects_escape() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("TreeRoot");
    std::fs::create_dir(&repo_root).unwrap();

    let other_case_root = base.join("treeroot");
    let other_case_file = other_case_root.join("dir").join("file.rs");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);

    if same_dir {
        let got = repo_names(&repo_root, &repo_root, &other_case_file, CASE_ONLY).unwrap();
        assert_eq!(got, vec![b"dir".to_vec(), b"file.rs".to_vec()]);
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, STRICT).is_err());
        let escaped = other_case_root.join("..").join("outside.rs");
        assert!(repo_names(&repo_root, &repo_root, &escaped, CASE_ONLY).is_err());
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, CASE_ONLY).is_err());
    }

    let sibling = base.join("TreeRoot-other").join("file.rs");
    assert!(repo_names(&repo_root, &repo_root, &sibling, CASE_ONLY).is_err());
}

#[test]
fn lookup_cached_reuses_trees_and_preserves_error_rules() {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry as KernelTreeEntry;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    struct CountingStore {
        inner: MemoryStore,
        raw: RefCell<HashMap<ObjectId, Vec<u8>>>,
        gets: RefCell<HashMap<ObjectId, usize>>,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                raw: RefCell::new(HashMap::new()),
                gets: RefCell::new(HashMap::new()),
            }
        }

        fn put_raw(&self, bytes: Vec<u8>) -> ObjectId {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            self.raw.borrow_mut().insert(id.clone(), bytes);
            id
        }

        fn count(&self, id: &ObjectId) -> usize {
            self.gets.borrow().get(id).copied().unwrap_or(0)
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
            if let Some(bytes) = self.raw.borrow().get(id) {
                return Ok(bytes.clone());
            }
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            Ok(self.raw.borrow().contains_key(id) || self.inner.contains(id)?)
        }
    }

    let store = CountingStore::new();
    let blob = store
        .put(
            &Blob {
                content: b"hi".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let leaf_tree = Tree::new(vec![KernelTreeEntry {
        name: b"target.txt".to_vec(),
        kind: EntryKind::File,
        target: blob.clone(),
    }])
    .unwrap();
    let leaf_id = store.put(&leaf_tree.encode().unwrap()).unwrap();
    let mid_tree = Tree::new(vec![KernelTreeEntry {
        name: b"sub".to_vec(),
        kind: EntryKind::Directory,
        target: leaf_id.clone(),
    }])
    .unwrap();
    let mid_id = store.put(&mid_tree.encode().unwrap()).unwrap();
    let root1 = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: mid_id.clone(),
    }])
    .unwrap();
    let root1_id = store.put(&root1.encode().unwrap()).unwrap();
    let other_blob = store
        .put(
            &Blob {
                content: b"x".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root2 = Tree::new(vec![
        KernelTreeEntry {
            name: b"dir".to_vec(),
            kind: EntryKind::Directory,
            target: mid_id.clone(),
        },
        KernelTreeEntry {
            name: b"other.txt".to_vec(),
            kind: EntryKind::File,
            target: other_blob.clone(),
        },
    ])
    .unwrap();
    let root2_id = store.put(&root2.encode().unwrap()).unwrap();

    let names = vec![b"dir".to_vec(), b"sub".to_vec(), b"target.txt".to_vec()];
    let mut cache = TreeCache::new(&store);

    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &names, STRICT).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root2_id, &names, STRICT).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &names, STRICT).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    // Empty path returns root without reading store.
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &[], STRICT).unwrap(),
        Some((EntryKind::Directory, root1_id.clone()))
    );
    // Shared intermediate trees and roots are each read at most once.
    assert_eq!(store.count(&root1_id), 1);
    assert_eq!(store.count(&root2_id), 1);
    assert_eq!(store.count(&mid_id), 1);
    assert_eq!(store.count(&leaf_id), 1);

    // Non-tree root returns decode error (matching lookup_in_store).
    assert!(lookup_in_store(&store, &blob, &names, STRICT).is_err());
    assert!(lookup_cached(&mut cache, &blob, &names, STRICT).is_err());

    // Non-tree non-root target returns Ok(None) (matching lookup_in_store).
    let mismatch_root = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: blob.clone(),
    }])
    .unwrap();
    let mismatch_root_id = store.put(&mismatch_root.encode().unwrap()).unwrap();
    assert_eq!(
        lookup_in_store(&store, &mismatch_root_id, &names, STRICT).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &mismatch_root_id, &names, STRICT).unwrap(),
        None
    );

    // Damaged tree-tagged non-root target returns decode error (matching lookup_in_store).
    let mut damaged_tree = Tree::TAG.name().as_bytes().to_vec();
    damaged_tree.push(0);
    damaged_tree.extend_from_slice(b"not-a-valid-tree");
    let damaged_id = store.put_raw(damaged_tree);
    let damaged_root = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: damaged_id,
    }])
    .unwrap();
    let damaged_root_id = store.put(&damaged_root.encode().unwrap()).unwrap();
    assert!(lookup_in_store(&store, &damaged_root_id, &names, STRICT).is_err());
    assert!(lookup_cached(&mut cache, &damaged_root_id, &names, STRICT).is_err());
}

#[test]
fn lookup_case_aware_exact_folded_ambiguous_and_strict() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |bytes: &[u8]| {
        store
            .put(
                &Blob {
                    content: bytes.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let put_tree = |entries: Vec<KernelTreeEntry>| {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    };

    let upper_blob = put_blob(b"UPPER");
    let mixed_blob = put_blob(b"Mixed");
    let nested_blob = put_blob(b"nested");
    let unicode_blob = put_blob(b"cafe");

    // Single-entry tree for unambiguous case-folded lookup (nested + Unicode).
    let sub_id = put_tree(vec![
        KernelTreeEntry {
            name: b"README.md".to_vec(),
            kind: EntryKind::File,
            target: nested_blob.clone(),
        },
        KernelTreeEntry {
            name: "Caf\u{00e9}.txt".as_bytes().to_vec(),
            kind: EntryKind::File,
            target: unicode_blob.clone(),
        },
    ]);
    let single_root = put_tree(vec![KernelTreeEntry {
        name: b"Docs".to_vec(),
        kind: EntryKind::Directory,
        target: sub_id,
    }]);

    let mut cache = TreeCache::new(&store);
    let folded_path = vec![b"docs".to_vec(), b"readme.md".to_vec()];
    // Strict mode misses case variants.
    assert_eq!(
        lookup_in_store(&store, &single_root, &folded_path, STRICT).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, STRICT).unwrap(),
        None
    );
    // Case-insensitive mode resolves unambiguous folded components.
    assert_eq!(
        lookup_in_store(&store, &single_root, &folded_path, CASE_ONLY).unwrap(),
        Some((EntryKind::File, nested_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, CASE_ONLY).unwrap(),
        Some((EntryKind::File, nested_blob))
    );
    // Unicode simple-uppercase folding via NameFolding::key.
    let unicode_query = vec![b"DOCS".to_vec(), "CAF\u{00c9}.TXT".as_bytes().to_vec()];
    assert_eq!(
        lookup_in_store(&store, &single_root, &unicode_query, CASE_ONLY).unwrap(),
        Some((EntryKind::File, unicode_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &unicode_query, CASE_ONLY).unwrap(),
        Some((EntryKind::File, unicode_blob))
    );
    // Missing path still returns Ok(None).
    assert_eq!(
        lookup_in_store(&store, &single_root, &[b"missing.txt".to_vec()], CASE_ONLY).unwrap(),
        None
    );

    // Colliding siblings: README.md and Readme.md in the same directory.
    let colliding_root = put_tree(vec![
        KernelTreeEntry {
            name: b"README.md".to_vec(),
            kind: EntryKind::File,
            target: upper_blob.clone(),
        },
        KernelTreeEntry {
            name: b"Readme.md".to_vec(),
            kind: EntryKind::File,
            target: mixed_blob.clone(),
        },
    ]);

    // Exact byte match is preferred even when folding is active.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], CASE_ONLY).unwrap(),
        Some((EntryKind::File, upper_blob.clone()))
    );
    assert_eq!(
        lookup_cached(
            &mut cache,
            &colliding_root,
            &[b"Readme.md".to_vec()],
            CASE_ONLY
        )
        .unwrap(),
        Some((EntryKind::File, mixed_blob))
    );

    // Non-exact query colliding with two siblings returns InvalidParams.
    let err =
        lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], CASE_ONLY).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    let err = lookup_cached(
        &mut cache,
        &colliding_root,
        &[b"readme.md".to_vec()],
        CASE_ONLY,
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );

    // Strict mode returns Ok(None) for non-exact query and exact match for exact spelling.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], STRICT).unwrap(),
        None
    );
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], STRICT).unwrap(),
        Some((EntryKind::File, upper_blob))
    );
}

#[test]
fn path_prefix_and_resolve_filter_respect_case_mode_and_ambiguity() {
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src", CASE_ONLY));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src/lib.rs", CASE_ONLY));
    assert!(!path_matches_prefix(b"Src_other/Lib.rs", b"src", CASE_ONLY));
    assert!(!path_matches_prefix(b"Src/Lib.rs", b"src", STRICT));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"Src", STRICT));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"", STRICT));

    let filter = vec![b"src".to_vec(), b"lib.rs".to_vec()];
    assert!(path_matches_prefix_components(
        b"Src/Lib.rs",
        &filter,
        CASE_ONLY
    ));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs",
        &filter,
        STRICT
    ));
    assert!(path_matches_prefix_components(
        b"src/lib.rs",
        &filter,
        STRICT
    ));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs.bak",
        &filter,
        CASE_ONLY
    ));

    let paths: Vec<&[u8]> = vec![b"Docs/README.md", b"Docs/Readme.md", b"Src/Main.rs"];
    // Exact match wins over folded sibling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"Docs/README.md", CASE_ONLY).unwrap(),
        Some(b"Docs/README.md".to_vec())
    );
    // Unambiguous folded match resolves to canonical spelling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", CASE_ONLY).unwrap(),
        Some(b"Src/Main.rs".to_vec())
    );
    // Ambiguous folded match returns InvalidParams.
    let err = resolve_path_filter(paths.iter().copied(), b"docs/readme.md", CASE_ONLY).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    // Strict mode misses case variants.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", STRICT).unwrap(),
        None
    );
}

#[test]
fn unicode_normalization_lookup_prefix_and_ambiguity() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |b: &[u8]| {
        store
            .put(
                &Blob {
                    content: b.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let put_tree = |entries: Vec<KernelTreeEntry>| {
        store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let nfc = "Caf\u{00e9}.txt".as_bytes();
    let nfd = "Cafe\u{0301}.txt".as_bytes();
    let nfd_upper = "CAFE\u{0301}.TXT".as_bytes();
    let blob_a = put_blob(b"a");
    let blob_b = put_blob(b"b");
    let single = put_tree(vec![KernelTreeEntry {
        name: nfc.to_vec(),
        kind: EntryKind::File,
        target: blob_a.clone(),
    }]);
    let mut cache = TreeCache::new(&store);

    for norm in [Normalization::Canonical, Normalization::Hfs] {
        let cs = NameFolding {
            case: false,
            normalization: norm,
        };
        let ci = NameFolding {
            case: true,
            normalization: norm,
        };
        assert_eq!(
            lookup_in_store(&store, &single, &[nfd.to_vec()], cs).unwrap(),
            Some((EntryKind::File, blob_a.clone()))
        );
        assert_eq!(
            lookup_cached(&mut cache, &single, &[nfd.to_vec()], cs).unwrap(),
            Some((EntryKind::File, blob_a.clone()))
        );
        assert_eq!(
            lookup_in_store(&store, &single, &[nfd_upper.to_vec()], cs).unwrap(),
            None
        );
        assert_eq!(
            lookup_in_store(&store, &single, &[nfd_upper.to_vec()], ci).unwrap(),
            Some((EntryKind::File, blob_a.clone()))
        );
        assert!(path_matches_prefix(nfc, nfd, cs));
        assert!(!path_matches_prefix(nfc, nfd_upper, cs));
        assert!(path_matches_prefix(nfc, nfd_upper, ci));
        assert!(path_matches_prefix_components(nfc, &[nfd.to_vec()], cs));
        assert!(path_matches_prefix_components(
            nfc,
            &[nfd_upper.to_vec()],
            ci
        ));
        assert_eq!(
            resolve_path_filter([nfc], nfd, cs).unwrap(),
            Some(nfc.to_vec())
        );
        assert_eq!(
            resolve_path_filter([nfc], nfd_upper, ci).unwrap(),
            Some(nfc.to_vec())
        );
    }

    // Siblings differing only in Unicode normalization: exact wins, non-exact is ambiguous.
    let nfc_a = "\u{00c5}.txt".as_bytes();
    let nfd_a = "A\u{030a}.txt".as_bytes();
    let angstrom = "\u{212b}.txt".as_bytes();
    let colliding = put_tree(vec![
        KernelTreeEntry {
            name: nfc_a.to_vec(),
            kind: EntryKind::File,
            target: blob_a.clone(),
        },
        KernelTreeEntry {
            name: nfd_a.to_vec(),
            kind: EntryKind::File,
            target: blob_b.clone(),
        },
    ]);
    let canon_cs = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    let hfs_ci = NameFolding {
        case: true,
        normalization: Normalization::Hfs,
    };
    assert_eq!(
        lookup_in_store(&store, &colliding, &[nfc_a.to_vec()], canon_cs).unwrap(),
        Some((EntryKind::File, blob_a))
    );
    assert_eq!(
        lookup_in_store(&store, &colliding, &[nfd_a.to_vec()], canon_cs).unwrap(),
        Some((EntryKind::File, blob_b))
    );
    assert!(matches!(
        lookup_in_store(&store, &colliding, &[angstrom.to_vec()], canon_cs),
        Err(CliError::Kernel(KernelError::InvalidParams(_)))
    ));
    assert!(matches!(
        resolve_path_filter([nfc_a, nfd_a], angstrom, canon_cs),
        Err(CliError::Kernel(KernelError::InvalidParams(_)))
    ));
    // Under Hfs (TN1150 excludes U+212B), angstrom does not match; lowercase NFD collides under case: true.
    assert_eq!(
        lookup_in_store(&store, &colliding, &[angstrom.to_vec()], hfs_ci).unwrap(),
        None
    );
    assert!(matches!(
        lookup_in_store(
            &store,
            &colliding,
            &["a\u{030a}.txt".as_bytes().to_vec()],
            hfs_ci
        ),
        Err(CliError::Kernel(KernelError::InvalidParams(_)))
    ));
}

#[cfg(windows)]
#[test]
fn repo_names_accepts_windows_verbatim_and_flipped_drive_prefixes() {
    let f = crate::ops::test_support::fixture();
    let canon = std::fs::canonicalize(f.repo.root()).unwrap();
    let canon_str = canon.to_str().unwrap();
    let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let plain_root = PathBuf::from(plain_str);
    let verbatim_root = PathBuf::from(format!(r"\\?\{plain_str}"));

    let target = verbatim_root.join("src").join("lib.rs");
    let got = repo_names(&plain_root, &plain_root, &target, STRICT).unwrap();
    assert_eq!(got, vec![b"src".to_vec(), b"lib.rs".to_vec()]);

    let mut chars = plain_str.chars();
    if let Some(drive) = chars.next() {
        let flipped = if drive.is_ascii_uppercase() {
            drive.to_ascii_lowercase()
        } else {
            drive.to_ascii_uppercase()
        };
        let rest: String = chars.collect();
        let flipped_target = PathBuf::from(format!("{flipped}{rest}"))
            .join("src")
            .join("lib.rs");
        let got = repo_names(&plain_root, &plain_root, &flipped_target, STRICT).unwrap();
        assert_eq!(got, vec![b"src".to_vec(), b"lib.rs".to_vec()]);

        let escaped = PathBuf::from(format!(r"\\?\{flipped}{rest}"))
            .join("..")
            .join("escape.rs");
        assert!(repo_names(&plain_root, &plain_root, &escaped, CASE_ONLY).is_err());
    }
}

use super::*;

fn names(root: &str, cwd: &str, path: &str) -> Result<Vec<String>, CliError> {
    repo_names(Path::new(root), Path::new(cwd), Path::new(path), false).map(|v| {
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
        let got = repo_names(&repo_root, &repo_root, &other_case_file, true).unwrap();
        assert_eq!(got, vec![b"dir".to_vec(), b"file.rs".to_vec()]);
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, false).is_err());
        let escaped = other_case_root.join("..").join("outside.rs");
        assert!(repo_names(&repo_root, &repo_root, &escaped, true).is_err());
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, true).is_err());
    }

    let sibling = base.join("TreeRoot-other").join("file.rs");
    assert!(repo_names(&repo_root, &repo_root, &sibling, true).is_err());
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
        lookup_cached(&mut cache, &root1_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root2_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    // Empty path returns root without reading store.
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &[], false).unwrap(),
        Some((EntryKind::Directory, root1_id.clone()))
    );
    // Shared intermediate trees and roots are each read at most once.
    assert_eq!(store.count(&root1_id), 1);
    assert_eq!(store.count(&root2_id), 1);
    assert_eq!(store.count(&mid_id), 1);
    assert_eq!(store.count(&leaf_id), 1);

    // Non-tree root returns decode error (matching lookup_in_store).
    assert!(lookup_in_store(&store, &blob, &names, false).is_err());
    assert!(lookup_cached(&mut cache, &blob, &names, false).is_err());

    // Non-tree non-root target returns Ok(None) (matching lookup_in_store).
    let mismatch_root = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: blob.clone(),
    }])
    .unwrap();
    let mismatch_root_id = store.put(&mismatch_root.encode().unwrap()).unwrap();
    assert_eq!(
        lookup_in_store(&store, &mismatch_root_id, &names, false).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &mismatch_root_id, &names, false).unwrap(),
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
    assert!(lookup_in_store(&store, &damaged_root_id, &names, false).is_err());
    assert!(lookup_cached(&mut cache, &damaged_root_id, &names, false).is_err());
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
        lookup_in_store(&store, &single_root, &folded_path, false).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, false).unwrap(),
        None
    );
    // Case-insensitive mode resolves unambiguous folded components.
    assert_eq!(
        lookup_in_store(&store, &single_root, &folded_path, true).unwrap(),
        Some((EntryKind::File, nested_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, true).unwrap(),
        Some((EntryKind::File, nested_blob))
    );
    // Unicode simple-uppercase folding via fold_key.
    let unicode_query = vec![b"DOCS".to_vec(), "CAF\u{00c9}.TXT".as_bytes().to_vec()];
    assert_eq!(
        lookup_in_store(&store, &single_root, &unicode_query, true).unwrap(),
        Some((EntryKind::File, unicode_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &unicode_query, true).unwrap(),
        Some((EntryKind::File, unicode_blob))
    );
    // Missing path still returns Ok(None).
    assert_eq!(
        lookup_in_store(&store, &single_root, &[b"missing.txt".to_vec()], true).unwrap(),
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

    // Exact byte match is preferred even when case_insensitive is true.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], true).unwrap(),
        Some((EntryKind::File, upper_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &colliding_root, &[b"Readme.md".to_vec()], true).unwrap(),
        Some((EntryKind::File, mixed_blob))
    );

    // Non-exact query colliding with two siblings returns InvalidParams.
    let err = lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    let err =
        lookup_cached(&mut cache, &colliding_root, &[b"readme.md".to_vec()], true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );

    // Strict mode returns Ok(None) for non-exact query and exact match for exact spelling.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], false).unwrap(),
        None
    );
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], false).unwrap(),
        Some((EntryKind::File, upper_blob))
    );
}

#[test]
fn path_prefix_and_resolve_filter_respect_case_mode_and_ambiguity() {
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src", true));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src/lib.rs", true));
    assert!(!path_matches_prefix(b"Src_other/Lib.rs", b"src", true));
    assert!(!path_matches_prefix(b"Src/Lib.rs", b"src", false));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"Src", false));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"", false));

    let filter = vec![b"src".to_vec(), b"lib.rs".to_vec()];
    assert!(path_matches_prefix_components(b"Src/Lib.rs", &filter, true));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs",
        &filter,
        false
    ));
    assert!(path_matches_prefix_components(
        b"src/lib.rs",
        &filter,
        false
    ));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs.bak",
        &filter,
        true
    ));

    let paths: Vec<&[u8]> = vec![b"Docs/README.md", b"Docs/Readme.md", b"Src/Main.rs"];
    // Exact match wins over folded sibling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"Docs/README.md", true).unwrap(),
        Some(b"Docs/README.md".to_vec())
    );
    // Unambiguous folded match resolves to canonical spelling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", true).unwrap(),
        Some(b"Src/Main.rs".to_vec())
    );
    // Ambiguous folded match returns InvalidParams.
    let err = resolve_path_filter(paths.iter().copied(), b"docs/readme.md", true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    // Strict mode misses case variants.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", false).unwrap(),
        None
    );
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
    let got = repo_names(&plain_root, &plain_root, &target, false).unwrap();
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
        let got = repo_names(&plain_root, &plain_root, &flipped_target, false).unwrap();
        assert_eq!(got, vec![b"src".to_vec(), b"lib.rs".to_vec()]);

        let escaped = PathBuf::from(format!(r"\\?\{flipped}{rest}"))
            .join("..")
            .join("escape.rs");
        assert!(repo_names(&plain_root, &plain_root, &escaped, true).is_err());
    }
}

#[test]
fn resolve_lexical_handles_windows_drive_relative_root_relative_and_unnormalized_absolute() {
    let segs = |parts: &[&'static str]| -> Vec<LexicalSegment<&'static str>> {
        parts
            .iter()
            .map(|&s| match s {
                "." => LexicalSegment::CurDir,
                ".." => LexicalSegment::ParentDir,
                other => LexicalSegment::Normal(other),
            })
            .collect()
    };

    // Drive-relative on matching drive (`C:src\main.rs` from `C:\repo\sub`),
    // independent of process CWD.
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("C:"),
            Some(b'C'),
            false,
            segs(&["src", "main.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some("C:"),
            segments: vec!["repo", "sub", "src", "main.rs"],
        }
    );

    // Lowercase drive-relative with `..` (`c:..\lib.rs` from `C:\repo\sub`).
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("c:"),
            Some(b'c'),
            false,
            segs(&["..", "lib.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some("C:"),
            segments: vec!["repo", "lib.rs"],
        }
    );

    // Bare drive-relative (`C:` from `C:\repo\sub`) resolves to `cwd`.
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("C:"),
            Some(b'C'),
            false,
            segs(&[]),
        ),
        LexicalResolve::Resolved {
            prefix: Some("C:"),
            segments: vec!["repo", "sub"],
        }
    );

    // Drive-relative against verbatim `cwd` (`\\?\C:\repo\sub` + `C:..\main.rs`).
    assert_eq!(
        resolve_lexical(
            Some(r"\\?\C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("C:"),
            Some(b'C'),
            false,
            segs(&["..", "main.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some(r"\\?\C:"),
            segments: vec!["repo", "main.rs"],
        }
    );

    // Drive-relative on a different drive (`D:src\main.rs` from `C:\repo\sub`).
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("D:"),
            Some(b'D'),
            false,
            segs(&["src", "main.rs"]),
        ),
        LexicalResolve::OtherDrive
    );

    // Windows root-relative (`\repo\src\main.rs` and `\other\..\repo\src\main.rs`).
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            None,
            None,
            true,
            segs(&["other", "..", "repo", "src", "main.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some("C:"),
            segments: vec!["repo", "src", "main.rs"],
        }
    );

    // Unnormalized Windows absolute (`C:\other\..\repo\src\main.rs`).
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo", "sub"]),
            Some("C:"),
            Some(b'C'),
            true,
            segs(&["other", "..", "repo", "src", "main.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some("C:"),
            segments: vec!["repo", "src", "main.rs"],
        }
    );

    // Unnormalized UNC absolute (`\\server\share\other\..\repo\src\main.rs`).
    assert_eq!(
        resolve_lexical(
            Some(r"\\server\share"),
            None,
            segs(&["repo", "sub"]),
            Some(r"\\server\share"),
            None,
            true,
            segs(&["other", "..", "repo", "src", "main.rs"]),
        ),
        LexicalResolve::Resolved {
            prefix: Some(r"\\server\share"),
            segments: vec!["repo", "src", "main.rs"],
        }
    );

    // Escaping above root is rejected.
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo"]),
            Some("C:"),
            Some(b'C'),
            false,
            segs(&["..", "..", "outside.rs"]),
        ),
        LexicalResolve::EscapedRoot
    );
    assert_eq!(
        resolve_lexical(
            Some("C:"),
            Some(b'C'),
            segs(&["repo"]),
            None,
            None,
            true,
            segs(&["..", "repo"]),
        ),
        LexicalResolve::EscapedRoot
    );
}

#[test]
fn repo_path_and_names_accept_unnormalized_absolute_and_validate_entries() {
    let f = crate::ops::test_support::fixture();
    let root = f.repo.root();
    let sub = root.join("sub");
    std::fs::create_dir(&sub).unwrap();

    // Unnormalized absolute path with `..` collapsing into repo root.
    let unnormalized = root
        .parent()
        .unwrap()
        .join("other")
        .join("..")
        .join(root.file_name().unwrap())
        .join("src")
        .join("main.rs");
    assert_eq!(
        repo_names(root, &sub, &unnormalized, false).unwrap(),
        vec![b"src".to_vec(), b"main.rs".to_vec()]
    );
    assert_eq!(
        paths_for_repo(&f.repo, &sub, &[unnormalized, PathBuf::from("..")]).unwrap(),
        vec![b"src/main.rs".to_vec(), Vec::new()]
    );

    // Out-of-repository path returns CliError::InvalidPath with actionable hint (no bug report).
    let err = repo_names(root, root, Path::new("../outside.rs"), false).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::InvalidPath {
                reason: InvalidPathReason::OutsideRepository,
                ..
            }
        ),
        "expected InvalidPath::OutsideRepository, got {err:?}"
    );
    let diag = err.diagnostic();
    assert!(diag.summary.contains("outside the repository"), "{diag:?}");
    assert!(
        !diag.hint.as_deref().unwrap_or("").contains("report a bug"),
        "user path error must not show bug-report hint: {diag:?}"
    );

    // Reserved repository entry names are rejected uniformly.
    for bad in [".ord", ".git", "dir/.ord/config", "ORD~1"] {
        let err = repo_names(root, root, Path::new(bad), false).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::InvalidPath {
                    reason: InvalidPathReason::InvalidTreeEntryName,
                    ..
                }
            ),
            "expected InvalidTreeEntryName for {bad:?}, got {err:?}"
        );
    }

    // HFS+ repository aliases are rejected uniformly.
    for alias in [".g\u{200c}it", ".o\u{feff}rd", "sub/.g\u{200c}it/config"] {
        let err = repo_names(root, root, Path::new(alias), false).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::InvalidPath {
                    reason: InvalidPathReason::RepositoryAlias,
                    ..
                }
            ),
            "expected RepositoryAlias for {alias:?}, got {err:?}"
        );
    }

    // All four InvalidPathReason variants emit actionable user diagnostics without bug-report hints.
    for (raw_path, reason, summary_needle, hint_needle) in [
        (
            "../other\x1b[31m\n.rs",
            InvalidPathReason::OutsideRepository,
            "outside the repository",
            "inside the repository root",
        ),
        (
            "bad-utf8",
            InvalidPathReason::InvalidUnicode,
            "not valid Unicode",
            "UTF-8",
        ),
        (
            ".ord/config",
            InvalidPathReason::InvalidTreeEntryName,
            "tree cannot hold",
            ".ord",
        ),
        (
            ".g\u{200c}it/config",
            InvalidPathReason::RepositoryAlias,
            "repository directory alias",
            ".git",
        ),
    ] {
        let diag = CliError::invalid_path(raw_path, reason).diagnostic();
        assert!(diag.summary.contains(summary_needle), "{diag:?}");
        assert!(!diag.summary.contains(['\x1b', '\n']), "{diag:?}");
        let hint = diag.hint.as_deref().unwrap_or("");
        assert!(hint.contains(hint_needle), "{diag:?}");
        assert!(!hint.contains("report a bug"), "{diag:?}");
    }
}

#[cfg(windows)]
#[test]
fn repo_names_accepts_windows_drive_relative_root_relative_and_unnormalized_absolute() {
    let f = crate::ops::test_support::fixture();
    let canon = std::fs::canonicalize(f.repo.root()).unwrap();
    let canon_str = canon.to_str().unwrap();
    let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let plain_root = PathBuf::from(plain_str);
    let sub = plain_root.join("sub");
    std::fs::create_dir(&sub).unwrap();

    let drive = plain_str.chars().next().unwrap();
    let without_drive = &plain_str[2..]; // starts with `\`

    // Drive-relative path resolved against `sub` (which differs from process CWD).
    let drive_rel = PathBuf::from(format!("{drive}:main.rs"));
    assert_eq!(
        repo_names(&plain_root, &sub, &drive_rel, false).unwrap(),
        vec![b"sub".to_vec(), b"main.rs".to_vec()]
    );
    let lower_drive_rel = PathBuf::from(format!("{}:..\\lib.rs", drive.to_ascii_lowercase()));
    assert_eq!(
        repo_names(&plain_root, &sub, &lower_drive_rel, false).unwrap(),
        vec![b"lib.rs".to_vec()]
    );

    // Root-relative path (`\...\repo\src\main.rs`).
    let root_rel = PathBuf::from(format!(r"{without_drive}\src\main.rs"));
    assert_eq!(
        repo_names(&plain_root, &sub, &root_rel, false).unwrap(),
        vec![b"src".to_vec(), b"main.rs".to_vec()]
    );

    // Unnormalized absolute path (`C:\...\other\..\repo\src\main.rs`).
    let unnormalized = plain_root
        .parent()
        .unwrap()
        .join("other")
        .join("..")
        .join(plain_root.file_name().unwrap())
        .join("src")
        .join("main.rs");
    assert_eq!(
        repo_names(&plain_root, &sub, &unnormalized, false).unwrap(),
        vec![b"src".to_vec(), b"main.rs".to_vec()]
    );
}

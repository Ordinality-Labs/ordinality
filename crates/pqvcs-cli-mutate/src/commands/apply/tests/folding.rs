use std::collections::BTreeMap;

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::super::parser::parse_patch;
use super::super::plan::plan_apply;
use crate::error::CliError;
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, EmptyDirs, TreeCache};

fn setup_memory_wc(files: &[(&[u8], &[u8])]) -> (MemoryStore, ObjectId) {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut entries = BTreeMap::new();
    for &(path, content) in files {
        let blob = store_file(
            &store,
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap();
        entries.insert(
            path.to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob,
            },
        );
    }
    let root = build_tree(&store, &entries).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: root,
        description: Vec::new(),
        time: 0,
    };
    let wc_rev = store.put(&change.encode().unwrap()).unwrap();
    (store, wc_rev)
}

fn flatten_paths(store: &MemoryStore, tree_id: &ObjectId) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut cache = TreeCache::new(store);
    let mut flat = BTreeMap::new();
    cache
        .flatten(tree_id, &mut flat, None, EmptyDirs::Keep)
        .unwrap();
    flat.into_iter()
        .map(|(p, e)| {
            let bytes = match e.kind {
                EntryKind::File | EntryKind::Executable => read_file(store, &e.target).unwrap(),
                _ => Vec::new(),
            };
            (p, bytes)
        })
        .collect()
}

#[test]
fn plan_apply_case_insensitive_modify_create_delete_three_way_reverse_and_ancestors() {
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let (store, wc) =
        setup_memory_wc(&[(b"readme.md", b"hello\n"), (b"src/lib.rs", b"fn a(){}\n")]);

    // 1. Modify README.md updates tracked readme.md in place.
    let mod_patch = parse_patch(
        b"--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n",
        1,
        false,
    )
    .unwrap();
    let plan = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &mod_patch,
        false,
        folding,
        None,
    )
    .unwrap();
    let out = flatten_paths(&store, &plan.target_tree);
    assert_eq!(
        out.get(b"readme.md".as_slice()).map(Vec::as_slice),
        Some(b"world\n".as_slice())
    );
    assert!(!out.contains_key(b"README.md".as_slice()));
    assert_eq!(plan.files[0].path, b"readme.md");

    // 2. Reversing the same case-variant patch reverts tracked readme.md.
    let updated_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: plan.target_tree.clone(),
        description: Vec::new(),
        time: 0,
    };
    let updated_wc = store.put(&updated_change.encode().unwrap()).unwrap();
    let rev_patch = parse_patch(
        b"--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n",
        1,
        true,
    )
    .unwrap();
    let rev_plan = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &updated_wc,
        &rev_patch,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_rev = flatten_paths(&store, &rev_plan.target_tree);
    assert_eq!(
        out_rev.get(b"readme.md".as_slice()).map(Vec::as_slice),
        Some(b"hello\n".as_slice())
    );

    // 3. Creating README.md fails with file already exists; under --3way conflicts on readme.md.
    let create_clash = parse_patch(
        b"--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+duplicate\n",
        1,
        false,
    )
    .unwrap();
    let err = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &create_clash,
        false,
        folding,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("file already exists"), "{err}");

    let plan_3w = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &create_clash,
        true,
        folding,
        None,
    )
    .unwrap();
    assert_eq!(plan_3w.conflicts, vec![b"readme.md".to_vec()]);
    let out_3w = flatten_paths(&store, &plan_3w.target_tree);
    assert!(out_3w.contains_key(b"readme.md".as_slice()));
    assert!(!out_3w.contains_key(b"README.md".as_slice()));

    // 4. Creating SRC/new.rs canonicalizes ancestor directory to src/new.rs.
    let create_nested = parse_patch(
        b"--- /dev/null\n+++ b/SRC/new.rs\n@@ -0,0 +1 @@\n+pub fn b() {}\n",
        1,
        false,
    )
    .unwrap();
    let plan_nested = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &create_nested,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_nested = flatten_paths(&store, &plan_nested.target_tree);
    assert!(out_nested.contains_key(b"src/new.rs".as_slice()));
    assert!(!out_nested.contains_key(b"SRC/new.rs".as_slice()));

    // 5. Deleting README.md removes tracked readme.md.
    let del_patch = parse_patch(
        b"--- a/README.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-hello\n",
        1,
        false,
    )
    .unwrap();
    let plan_del = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &del_patch,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_del = flatten_paths(&store, &plan_del.target_tree);
    assert!(!out_del.contains_key(b"readme.md".as_slice()));

    // 6. Conflicting --3way modify on README.md merges against tracked readme.md.
    let conflict_mod = parse_patch(
        b"--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-other\n+theirs\n",
        1,
        false,
    )
    .unwrap();
    let plan_mod_3w = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &conflict_mod,
        true,
        folding,
        None,
    )
    .unwrap();
    assert_eq!(plan_mod_3w.conflicts, vec![b"readme.md".to_vec()]);
}

#[test]
fn plan_apply_case_only_rename_delete_then_create_and_multi_patch() {
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let (store, wc) = setup_memory_wc(&[(b"readme.md", b"hello\n")]);

    // 1. Case-only rename readme.md -> README.md removes readme.md and writes README.md.
    let rename_patch = parse_patch(
        b"diff --git a/readme.md b/README.md\nsimilarity index 100%\nrename from readme.md\nrename to README.md\n",
        1,
        false,
    )
    .unwrap();
    let plan_ren = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &rename_patch,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_ren = flatten_paths(&store, &plan_ren.target_tree);
    assert!(!out_ren.contains_key(b"readme.md".as_slice()));
    assert_eq!(
        out_ren.get(b"README.md".as_slice()).map(Vec::as_slice),
        Some(b"hello\n".as_slice())
    );

    // 2. Copy onto case variant is rejected as destination already exists.
    let copy_clash = parse_patch(
        b"diff --git a/readme.md b/README.md\nsimilarity index 100%\ncopy from readme.md\ncopy to README.md\n",
        1,
        false,
    )
    .unwrap();
    let copy_err = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &copy_clash,
        false,
        folding,
        None,
    )
    .unwrap_err();
    assert!(
        copy_err
            .to_string()
            .contains("destination file already exists"),
        "{copy_err}"
    );

    // 3. Sequential delete readme.md then create README.md succeeds.
    let del_create = parse_patch(
        b"--- a/readme.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-hello\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+fresh\n",
        1,
        false,
    )
    .unwrap();
    let plan_dc = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &del_create,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_dc = flatten_paths(&store, &plan_dc.target_tree);
    assert!(!out_dc.contains_key(b"readme.md".as_slice()));
    assert_eq!(
        out_dc.get(b"README.md".as_slice()).map(Vec::as_slice),
        Some(b"fresh\n".as_slice())
    );

    // 4. Multi-patch: create Foo.txt then modify foo.txt in one invocation.
    let create_then_mod = parse_patch(
        b"--- /dev/null\n+++ b/Foo.txt\n@@ -0,0 +1 @@\n+v1\n--- a/foo.txt\n+++ b/foo.txt\n@@ -1 +1 @@\n-v1\n+v2\n",
        1,
        false,
    )
    .unwrap();
    let plan_cm = plan_apply(
        None,
        &store,
        HashAlgorithm::Sha384,
        &wc,
        &create_then_mod,
        false,
        folding,
        None,
    )
    .unwrap();
    let out_cm = flatten_paths(&store, &plan_cm.target_tree);
    assert_eq!(
        out_cm.get(b"Foo.txt".as_slice()).map(Vec::as_slice),
        Some(b"v2\n".as_slice())
    );
    assert!(!out_cm.contains_key(b"foo.txt".as_slice()));
}

#[test]
fn plan_apply_ambiguous_siblings_unicode_folding_and_case_sensitive() {
    let ci = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // 1. Ambiguous pre-existing siblings fail with AmbiguousPath; exact match wins.
    let (amb_store, amb_wc) =
        setup_memory_wc(&[(b"readme.md", b"lower\n"), (b"README.md", b"upper\n")]);
    let amb_patch = parse_patch(
        b"--- a/Readme.md\n+++ b/Readme.md\n@@ -1 +1 @@\n-lower\n+new\n",
        1,
        false,
    )
    .unwrap();
    let err = plan_apply(
        None,
        &amb_store,
        HashAlgorithm::Sha384,
        &amb_wc,
        &amb_patch,
        false,
        ci,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::AmbiguousPath(ref p) if p == b"Readme.md"),
        "{err:?}"
    );

    let exact_patch = parse_patch(
        b"--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-upper\n+UPPER\n",
        1,
        false,
    )
    .unwrap();
    let exact_plan = plan_apply(
        None,
        &amb_store,
        HashAlgorithm::Sha384,
        &amb_wc,
        &exact_patch,
        false,
        ci,
        None,
    )
    .unwrap();
    let out_exact = flatten_paths(&amb_store, &exact_plan.target_tree);
    assert_eq!(
        out_exact.get(b"README.md".as_slice()).map(Vec::as_slice),
        Some(b"UPPER\n".as_slice())
    );

    // 2. Unicode normalization (APFS Canonical & HFS+): NFC patch updates NFD tracked file,
    // and NFC create is blocked against NFD tracked file.
    let nfd_name = "cafe\u{301}.txt".as_bytes();
    let nfc_patch = "--- a/caf\u{e9}.txt\n+++ b/caf\u{e9}.txt\n@@ -1 +1 @@\n-old\n+new\n";
    let nfc_create = "--- /dev/null\n+++ b/caf\u{e9}.txt\n@@ -0,0 +1 @@\n+dup\n";
    let (uni_store, uni_wc) = setup_memory_wc(&[(nfd_name, b"old\n")]);
    for norm in [Normalization::Canonical, Normalization::Hfs] {
        let uni_folding = NameFolding {
            case: false,
            normalization: norm,
        };
        let parsed_uni = parse_patch(nfc_patch.as_bytes(), 1, false).unwrap();
        let uni_plan = plan_apply(
            None,
            &uni_store,
            HashAlgorithm::Sha384,
            &uni_wc,
            &parsed_uni,
            false,
            uni_folding,
            None,
        )
        .unwrap();
        let out_uni = flatten_paths(&uni_store, &uni_plan.target_tree);
        assert_eq!(
            out_uni.get(nfd_name).map(Vec::as_slice),
            Some(b"new\n".as_slice())
        );

        let parsed_create = parse_patch(nfc_create.as_bytes(), 1, false).unwrap();
        let dup_err = plan_apply(
            None,
            &uni_store,
            HashAlgorithm::Sha384,
            &uni_wc,
            &parsed_create,
            false,
            uni_folding,
            None,
        )
        .unwrap_err();
        assert!(
            dup_err.to_string().contains("file already exists"),
            "{dup_err}"
        );
    }

    // 3. Case-sensitive repo preserves exact-byte semantics.
    let (cs_store, cs_wc) = setup_memory_wc(&[(b"readme.md", b"hello\n")]);
    let mod_upper = parse_patch(
        b"--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n",
        1,
        false,
    )
    .unwrap();
    let cs_err = plan_apply(
        None,
        &cs_store,
        HashAlgorithm::Sha384,
        &cs_wc,
        &mod_upper,
        false,
        NameFolding::default(),
        None,
    )
    .unwrap_err();
    assert!(
        cs_err.to_string().contains("file does not exist"),
        "{cs_err}"
    );
}

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

use crate::ops::test_support::TestDir;
use crate::wc::portable::{NameFolding, Normalization};

use super::super::journal::WcStateDelta;
use super::super::{reason, Entry, PathState, WcRecord, WcState, FILE_NAME};
use super::{decode_scoped, ScopeNode};

fn id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn normal_rec(n: u8) -> WcRecord {
    WcRecord {
        state: PathState::Normal(Entry {
            kind: EntryKind::File,
            target: id(n),
        }),
        size: 10,
        mtime_ns: 1_000,
        fingerprint: None,
    }
}

fn unmaterialized_dir_rec(n: u8) -> WcRecord {
    WcRecord {
        state: PathState::Unmaterialized {
            entry: Entry {
                kind: EntryKind::Directory,
                target: id(n),
            },
            reason: reason::KIND_MISMATCH.to_vec(),
        },
        size: 0,
        mtime_ns: 0,
        fingerprint: None,
    }
}

#[test]
fn scope_trie_case_insensitive_ascii() {
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let trie = ScopeNode::from_scopes(&[b"Src/SubDir".to_vec()], folding);
    let mut key_buf = Vec::new();

    assert!(trie.matches(b"src/subdir", 1, folding, &mut key_buf));
    assert!(trie.matches(b"SRC/SUBDIR/File.rs", 1, folding, &mut key_buf));
    assert!(trie.matches(b"src", 2, folding, &mut key_buf));
    assert!(!trie.matches(b"src", 1, folding, &mut key_buf));
    assert!(!trie.matches(b"src/subdir-extra/file.rs", 1, folding, &mut key_buf));
    assert!(!trie.matches(b"other/file.rs", 1, folding, &mut key_buf));
}

#[test]
fn scope_trie_unicode_nfd_and_hfs_normalization() {
    // NFC "café" (U+00E9) vs NFD "cafe\u{0301}"
    let nfc_scope = "caf\u{00e9}/sub".as_bytes().to_vec();
    let nfd_path = "cafe\u{0301}/sub/file.txt".as_bytes();
    let nfd_upper_path = "CAFE\u{0301}/SUB/file.txt".as_bytes();
    let nfd_ancestor = "cafe\u{0301}".as_bytes();

    // Canonical NFD, case-sensitive
    let nfd_only = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    let trie_nfd = ScopeNode::from_scopes(std::slice::from_ref(&nfc_scope), nfd_only);
    let mut key_buf = Vec::new();
    assert!(trie_nfd.matches(nfd_path, 1, nfd_only, &mut key_buf));
    assert!(!trie_nfd.matches(nfd_upper_path, 1, nfd_only, &mut key_buf));
    assert!(trie_nfd.matches(nfd_ancestor, 2, nfd_only, &mut key_buf));
    assert!(!trie_nfd.matches(nfd_ancestor, 1, nfd_only, &mut key_buf));

    // Canonical NFD + case-insensitive (APFS)
    let apfs = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let trie_apfs = ScopeNode::from_scopes(std::slice::from_ref(&nfc_scope), apfs);
    assert!(trie_apfs.matches(nfd_path, 1, apfs, &mut key_buf));
    assert!(trie_apfs.matches(nfd_upper_path, 1, apfs, &mut key_buf));

    // HFS+ (case-insensitive + HFS decomposition): normal accented chars match,
    // while TN1150 excluded range U+212B (ANGSTROM SIGN) stays distinct from U+00C5 (Å).
    let hfs = NameFolding {
        case: true,
        normalization: Normalization::Hfs,
    };
    let trie_hfs = ScopeNode::from_scopes(&[nfc_scope], hfs);
    assert!(trie_hfs.matches(nfd_path, 1, hfs, &mut key_buf));
    assert!(trie_hfs.matches(nfd_upper_path, 1, hfs, &mut key_buf));

    let angstrom_scope = "\u{212b}/file".as_bytes().to_vec();
    let aring_path = "\u{00c5}/file".as_bytes();
    let trie_angstrom_apfs = ScopeNode::from_scopes(std::slice::from_ref(&angstrom_scope), apfs);
    let trie_angstrom_hfs = ScopeNode::from_scopes(&[angstrom_scope], hfs);
    assert!(trie_angstrom_apfs.matches(aring_path, 1, apfs, &mut key_buf));
    assert!(!trie_angstrom_hfs.matches(aring_path, 1, hfs, &mut key_buf));
}

#[test]
fn scope_trie_overlapping_scopes_both_orders() {
    let folding = NameFolding::default();
    let mut key_buf = Vec::new();

    for scopes in [
        vec![b"src".to_vec(), b"src/sub".to_vec()],
        vec![b"src/sub".to_vec(), b"src".to_vec()],
    ] {
        let trie = ScopeNode::from_scopes(&scopes, folding);
        assert!(trie.matches(b"src", 1, folding, &mut key_buf));
        assert!(trie.matches(b"src/a.rs", 1, folding, &mut key_buf));
        assert!(trie.matches(b"src/sub/b.rs", 1, folding, &mut key_buf));
        assert!(!trie.matches(b"src-other/a.rs", 1, folding, &mut key_buf));
    }
}

#[test]
fn scope_trie_sibling_boundaries() {
    let folding = NameFolding::default();
    let mut key_buf = Vec::new();

    let trie_a = ScopeNode::from_scopes(&[b"a".to_vec()], folding);
    assert!(trie_a.matches(b"a", 1, folding, &mut key_buf));
    assert!(trie_a.matches(b"a/x", 1, folding, &mut key_buf));
    assert!(!trie_a.matches(b"a-b", 1, folding, &mut key_buf));
    assert!(!trie_a.matches(b"a-b", 2, folding, &mut key_buf));
    assert!(!trie_a.matches(b"a-b/x", 1, folding, &mut key_buf));

    let trie_ab = ScopeNode::from_scopes(&[b"a-b".to_vec()], folding);
    assert!(trie_ab.matches(b"a-b", 1, folding, &mut key_buf));
    assert!(trie_ab.matches(b"a-b/x", 1, folding, &mut key_buf));
    assert!(!trie_ab.matches(b"a", 1, folding, &mut key_buf));
    assert!(!trie_ab.matches(b"a", 2, folding, &mut key_buf));
    assert!(!trie_ab.matches(b"a/x", 1, folding, &mut key_buf));
}

#[test]
fn scope_trie_empty_paths_and_code_2_ancestors() {
    let folding = NameFolding::default();
    let mut key_buf = Vec::new();

    // Empty scope list: nothing matches, even empty path with code == 2.
    let empty_list = ScopeNode::from_scopes(&[], folding);
    assert!(!empty_list.matches(b"", 1, folding, &mut key_buf));
    assert!(!empty_list.matches(b"", 2, folding, &mut key_buf));
    assert!(!empty_list.matches(b"a", 2, folding, &mut key_buf));

    // Scope containing empty path: root.in_scope is true, everything matches.
    let root_scope = ScopeNode::from_scopes(&[b"".to_vec()], folding);
    assert!(root_scope.matches(b"", 1, folding, &mut key_buf));
    assert!(root_scope.matches(b"", 2, folding, &mut key_buf));
    assert!(root_scope.matches(b"any/path", 1, folding, &mut key_buf));

    // Non-empty scope: empty path matches iff code == 2.
    let nested = ScopeNode::from_scopes(&[b"a/b/c".to_vec()], folding);
    assert!(!nested.matches(b"", 1, folding, &mut key_buf));
    assert!(nested.matches(b"", 2, folding, &mut key_buf));
    assert!(nested.matches(b"a", 2, folding, &mut key_buf));
    assert!(!nested.matches(b"a", 1, folding, &mut key_buf));
    assert!(nested.matches(b"a/b", 2, folding, &mut key_buf));
    assert!(!nested.matches(b"a/b", 3, folding, &mut key_buf));
    assert!(nested.matches(b"a/b/c", 1, folding, &mut key_buf));
    assert!(nested.matches(b"a/b/c/d", 1, folding, &mut key_buf));
    assert!(!nested.matches(b"a/b-other", 2, folding, &mut key_buf));
}

#[test]
fn load_scoped_from_optional_respects_folding_ancestors_journal_and_fallbacks() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);

    let mut state = WcState::new(10_000);
    state
        .records
        .insert(b"A".to_vec(), unmaterialized_dir_rec(1));
    state
        .records
        .insert(b"A/B/file.txt".to_vec(), normal_rec(2));
    state
        .records
        .insert(b"a-b/file.txt".to_vec(), normal_rec(3));
    state
        .records
        .insert(b"other/file.txt".to_vec(), normal_rec(4));
    state.save_to(&dir.0).unwrap();

    // Append a journal frame with an in-scope case-folded upsert, an in-scope
    // ancestor code == 2 record, and an out-of-scope upsert.
    let mut updated = WcState::load_from(&base_path).unwrap();
    updated.written_ms = 10_001;
    let delta_upserts = vec![
        (b"a/b/added.txt".to_vec(), normal_rec(5)),
        (b"a/b".to_vec(), unmaterialized_dir_rec(6)),
        (b"outside/ignored.txt".to_vec(), normal_rec(7)),
    ];
    for (p, r) in &delta_upserts {
        updated.records.insert(p.clone(), r.clone());
    }
    updated
        .save_with_delta_to(
            &dir.0,
            Some(&WcStateDelta::Records {
                written_ms: 10_001,
                upserts: delta_upserts,
                deletes: Vec::new(),
                base_tree: None,
                summary_flags: 0,
                base_tree_stats: None,
            }),
        )
        .unwrap();

    let case_fold = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let scoped = WcState::load_scoped_from_optional(&base_path, &[b"a/b".to_vec()], case_fold)
        .unwrap()
        .unwrap();
    assert_eq!(scoped.written_ms, 10_001);
    let kept: Vec<&[u8]> = scoped.records.iter().map(|(p, _)| p).collect();
    assert_eq!(
        kept,
        vec![
            b"A".as_slice(),
            b"A/B/file.txt".as_slice(),
            b"a/b".as_slice(),
            b"a/b/added.txt".as_slice(),
        ]
    );

    // Fallback to full load when path_scope is empty or contains an empty entry.
    let full_empty = WcState::load_scoped_from_optional(&base_path, &[], case_fold)
        .unwrap()
        .unwrap();
    assert_eq!(full_empty.records.len(), updated.records.len());

    let full_with_root =
        WcState::load_scoped_from_optional(&base_path, &[b"a/b".to_vec(), Vec::new()], case_fold)
            .unwrap()
            .unwrap();
    assert_eq!(full_with_root.records.len(), updated.records.len());
}

#[test]
fn scope_trie_reuses_key_buf_without_reallocating_for_ascii_records() {
    let folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let trie = ScopeNode::from_scopes(&[b"Target/Sub/Leaf".to_vec()], folding);

    // Pre-size key_buf beyond the longest component length and confirm neither
    // capacity nor buffer pointer changes across thousands of ASCII matches.
    let mut key_buf = Vec::with_capacity(64);
    let initial_ptr = key_buf.as_ptr();
    let initial_cap = key_buf.capacity();

    let mut state = WcState::new(42);
    for i in 0..2_000u32 {
        let path = format!("dir_{i:04}/sub/file_{i:04}.rs").into_bytes();
        assert!(!trie.matches(&path, 1, folding, &mut key_buf));
        state.records.insert(path, normal_rec((i % 250) as u8));
    }
    state
        .records
        .insert(b"target/sub/leaf/hit.rs".to_vec(), normal_rec(251));

    let encoded = state.encode().unwrap();
    let decoded = decode_scoped(&encoded, &trie, folding, &mut key_buf).unwrap();
    assert_eq!(decoded.records.len(), 1);
    assert!(decoded.records.contains_key(b"target/sub/leaf/hit.rs"));
    assert_eq!(key_buf.as_ptr(), initial_ptr);
    assert_eq!(key_buf.capacity(), initial_cap);
}

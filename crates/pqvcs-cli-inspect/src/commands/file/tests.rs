use std::ops::ControlFlow;

use super::super::file_search::PatternMatcher;
use super::*;

#[test]
fn split_lines_handles_empty_lf_crlf_and_no_trailing_newline() {
    assert!(split_lines(b"").is_empty());
    assert_eq!(split_lines(b"\n"), vec![&b""[..]]);
    assert_eq!(split_lines(b"a\nb\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\r\nb\r\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\nb"), vec![&b"a"[..], &b"b"[..]]);
}

#[test]
fn parse_line_range_validates_bounds() {
    assert_eq!(parse_line_range("1,5").unwrap(), (1, 5));
    assert_eq!(parse_line_range("3,3").unwrap(), (3, 3));
    assert!(parse_line_range("0,5").is_err());
    assert!(parse_line_range("5,3").is_err());
    assert!(parse_line_range("1").is_err());
    assert!(parse_line_range("a,b").is_err());
}

#[test]
fn path_filter_matches_exact_file_and_directory_prefix() {
    let filters = vec![b"src".to_vec()];
    assert!(matches_any_filter(b"src", &filters));
    assert!(matches_any_filter(b"src/lib.rs", &filters));
    assert!(!matches_any_filter(b"src2/lib.rs", &filters));
    assert!(matches_any_filter(b"anything", &[]));
    assert!(matches_any_filter(b"anything", &[Vec::new()]));
}

#[test]
fn search_file_streaming_skips_chunked_binary_and_matches_across_chunks() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();

    // 2 MiB binary file with a NUL byte in the leading 8,192 bytes.
    let mut bin = vec![b'a'; 2 << 20];
    bin[100] = 0;
    let bin_id = store_file(&store, HashAlgorithm::Sha384, &bin, &params).unwrap();
    let matcher = PatternMatcher::compile("a", true, false).unwrap();
    let mut matches = Vec::new();
    search_file_streaming(&store, &bin_id, &matcher, |line_no, line| {
        matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert!(matches.is_empty());
    assert_eq!(
        store.gets.get(),
        2,
        "binary search should fetch only manifest + first chunk"
    );

    // >1 MiB text file with CRLF lines spanning chunk boundaries.
    let mut text = Vec::new();
    for i in 0..100_000usize {
        let line = format!("line-{i:06}-payload\r\n");
        text.extend_from_slice(line.as_bytes());
    }
    assert!(text.len() > (1 << 20));
    let text_id = store_file(&store, HashAlgorithm::Sha384, &text, &params).unwrap();
    let needle = PatternMatcher::compile("line-050000", true, false).unwrap();
    let mut text_matches = Vec::new();
    search_file_streaming(&store, &text_id, &needle, |line_no, line| {
        text_matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert_eq!(text_matches.len(), 1);
    assert_eq!(text_matches[0].0, 50_001);
    assert_eq!(text_matches[0].1, b"line-050000-payload");

    // Early exit (`ControlFlow::Break`) stops reading remaining chunks.
    store.gets.set(0);
    let first_line_needle = PatternMatcher::compile("line-000000", true, false).unwrap();
    let mut found = false;
    stream_text_lines(&store, &text_id, |_line_no, line| {
        if first_line_needle.is_match(line) {
            found = true;
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .unwrap();
    assert!(found);
    assert_eq!(
        store.gets.get(),
        2,
        "early-exit search (-l) should fetch only manifest + first chunk"
    );
}

#[test]
fn highlight_search_line_escapes_control_bytes_before_ansi_wrapping() {
    let raw = b"pre \x1b[32mMATCH\x07 post";
    let matcher = PatternMatcher::compile("MATCH", true, false).unwrap();
    let colored = highlight_search_line(raw, &matcher, Style::colored());
    assert_eq!(colored, "pre \\x1b[32m\x1b[1;31mMATCH\x1b[0m\\x07 post");
    let plain = highlight_search_line(raw, &matcher, Style::plain());
    assert_eq!(plain, "pre \\x1b[32mMATCH\\x07 post");

    // Control characters inside the matched span itself are escaped before SGR wrapping.
    let ctrl_matcher = PatternMatcher::compile("\x1b\\[32m", false, false).unwrap();
    let ctrl_colored = highlight_search_line(raw, &ctrl_matcher, Style::colored());
    assert_eq!(
        ctrl_colored,
        "pre \x1b[1;31m\\x1b[32m\x1b[0mMATCH\\x07 post"
    );

    // Zero-length regex produces no empty ANSI wrappers.
    let zero_matcher = PatternMatcher::compile("^", false, false).unwrap();
    let zero_colored = highlight_search_line(b"hello", &zero_matcher, Style::colored());
    assert_eq!(zero_colored, "hello");
    assert!(!zero_colored.as_bytes().contains(&0x1b));
}

#[test]
fn single_pass_match_and_highlight_spans_matches_highlight_search_line() {
    let cases: &[(&str, bool, &[u8], bool)] = &[
        ("MATCH", true, b"pre \x1b[32mMATCH\x07 post", true),
        ("\x1b\\[32m", false, b"pre \x1b[32mMATCH\x07 post", true),
        (r"(foo|bar)\d+", false, b"xx foo12 and bar345 yy", true),
        (r"(foo|bar)\d+", false, b"no match on this line", false),
        ("^", false, b"hello", true),
        ("a*", false, b"bbb", true),
        ("a*", false, b"baab", true),
        (r"\b", false, b"word", true),
        (r"\b", false, b"---", false),
    ];

    let mut spans = Vec::new();
    for &(pattern, fixed, line, expect_match) in cases {
        let matcher = PatternMatcher::compile(pattern, fixed, false).unwrap();
        let mut scratch = matcher.new_scratch();
        let matched = matcher.match_and_find_spans(line, &mut scratch, &mut spans);
        assert_eq!(matched, expect_match, "pattern={pattern:?} line={line:?}");
        if matched {
            assert_eq!(
                super::search::highlight_spans(line, &spans, Style::colored()),
                highlight_search_line(line, &matcher, Style::colored()),
                "colored output mismatch for pattern={pattern:?} line={line:?}"
            );
            assert_eq!(
                super::search::highlight_spans(line, &spans, Style::plain()),
                highlight_search_line(line, &matcher, Style::plain()),
                "plain output mismatch for pattern={pattern:?} line={line:?}"
            );
        } else {
            assert!(spans.is_empty());
        }
    }
}

mod dag_tests {
    use std::cell::RefCell;
    use std::collections::HashSet;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{ChangeId, TreeEntry as KernelTreeEntry};
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    struct PerObjectCountingStore {
        inner: MemoryStore,
        gets: RefCell<HashMap<ObjectId, usize>>,
    }

    impl PerObjectCountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                gets: RefCell::new(HashMap::new()),
            }
        }

        fn count(&self, id: &ObjectId) -> usize {
            self.gets.borrow().get(id).copied().unwrap_or(0)
        }
    }

    impl ObjectStore for PerObjectCountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    fn put_blob(store: &PerObjectCountingStore, content: &[u8]) -> ObjectId {
        store_file(
            store,
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn put_tree(
        store: &PerObjectCountingStore,
        entries: &[(&[u8], EntryKind, &ObjectId)],
    ) -> ObjectId {
        let mut tree_entries: Vec<KernelTreeEntry> = entries
            .iter()
            .map(|(name, kind, target)| KernelTreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree::new(tree_entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    }

    fn put_change(
        store: &PerObjectCountingStore,
        id_byte: u8,
        parents: &[&ObjectId],
        tree: &ObjectId,
        time: u64,
    ) -> ObjectId {
        let change = Change {
            id: ChangeId([id_byte; 16]),
            parents: parents.iter().map(|p| (*p).clone()).collect(),
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("rev-{id_byte}").into_bytes(),
            time,
        };
        store.put(&change.encode().unwrap()).unwrap()
    }

    #[test]
    fn blame_dag_early_exit_does_not_load_ancestors_beyond_attributing_commit() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"a".to_vec(), b"b".to_vec(), b"target.txt".to_vec()];

        let mut revs = Vec::new();
        let mut prev_rev: Option<ObjectId> = None;
        for i in 0u8..12 {
            let content = if i == 11 {
                b"tip rewritten line 1\nline 2\n".to_vec()
            } else {
                format!("old line 1 at {i}\nline 2\n").into_bytes()
            };
            let blob = put_blob(&store, &content);
            let leaf = put_tree(&store, &[(b"target.txt", EntryKind::File, &blob)]);
            let mid = put_tree(&store, &[(b"b", EntryKind::Directory, &leaf)]);
            let root = put_tree(&store, &[(b"a", EntryKind::Directory, &mid)]);
            let parents: Vec<&ObjectId> = prev_rev.iter().collect();
            let rev = put_change(&store, i + 1, &parents, &root, 1_000 + u64::from(i) * 10);
            prev_rev = Some(rev.clone());
            revs.push(rev);
        }

        let tip = revs.last().unwrap();
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            tip,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..1,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(tip.clone())]);
        // Only tip (rev 11) and its direct parent (rev 10) should be loaded.
        assert_eq!(store.count(&revs[11]), 1);
        assert_eq!(store.count(&revs[10]), 1);
        for older in &revs[..10] {
            assert_eq!(
                store.count(older),
                0,
                "ancestor before attributing commit's parent must not be read"
            );
        }
    }

    #[test]
    fn blame_dag_reads_each_visited_change_and_unchanged_tree_at_most_once() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"dir".to_vec(), b"sub".to_vec(), b"target.txt".to_vec()];

        // Commit 1 introduces target.txt under dir/sub/target.txt.
        let b1 = put_blob(&store, b"line one\nline two\n");
        let shared_sub = put_tree(&store, &[(b"target.txt", EntryKind::File, &b1)]);
        let shared_dir = put_tree(&store, &[(b"sub", EntryKind::Directory, &shared_sub)]);
        let root1 = put_tree(&store, &[(b"dir", EntryKind::Directory, &shared_dir)]);
        let r1 = put_change(&store, 1, &[], &root1, 1_000);

        // Commits 2..=6 touch an unrelated root file while reusing `shared_dir` and `shared_sub`.
        let mut revs = vec![r1.clone()];
        let mut roots = vec![root1.clone()];
        for i in 2u8..=6 {
            let other_blob = put_blob(&store, format!("other {i}\n").as_bytes());
            let root = put_tree(
                &store,
                &[
                    (b"dir", EntryKind::Directory, &shared_dir),
                    (b"other.txt", EntryKind::File, &other_blob),
                ],
            );
            let parent = revs.last().unwrap();
            let rev = put_change(&store, i, &[parent], &root, 1_000 + u64::from(i) * 10);
            revs.push(rev);
            roots.push(root);
        }

        let tip = revs.last().unwrap();
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            tip,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..2,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(r1.clone()), Some(r1.clone())]);

        // Every visited Change and root Tree is read at most once.
        for rev in &revs {
            assert_eq!(store.count(rev), 1, "visited Change read more than once");
        }
        for root in &roots {
            assert_eq!(store.count(root), 1, "root Tree read more than once");
        }
        // Unchanged intermediate trees shared across all 6 commits are each read exactly once.
        assert_eq!(store.count(&shared_dir), 1);
        assert_eq!(store.count(&shared_sub), 1);
    }

    #[test]
    fn blame_dag_handles_diamond_merge_with_reversed_timestamps() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"merged.txt".to_vec()];

        // Skewed/reversed timestamps:
        //   r_root (t=900) -> r_base (t=800)
        //   r_base -> r_a (t=100), r_b (t=400)
        //   r_merge (t=500) has parents [r_a, r_b]
        //
        // Because r_b (400) > r_a (100), r_b pops first and forwards to r_base (800).
        // Because r_base (800) > r_a (100), r_base pops BEFORE r_a!
        // Later r_a pops and forwards new lines to r_base, which must be re-enqueued
        // and process only those newly arrived lines.
        let root_blob = put_blob(&store, b"from root A\nfrom root B\n");
        let root_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &root_blob)]);
        let r_root = put_change(&store, 1, &[], &root_tree, 900);

        let base_blob = put_blob(&store, b"from root A\nfrom base\nfrom root B\n");
        let base_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &base_blob)]);
        let r_base = put_change(&store, 2, &[&r_root], &base_tree, 800);

        let a_blob = put_blob(&store, b"from root A\nfrom branch A\nfrom base\n");
        let a_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &a_blob)]);
        let r_a = put_change(&store, 3, &[&r_base], &a_tree, 100);

        let b_blob = put_blob(&store, b"from base\nfrom branch B\nfrom root B\n");
        let b_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &b_blob)]);
        let r_b = put_change(&store, 4, &[&r_base], &b_tree, 400);

        let m_blob = put_blob(
            &store,
            b"from root A\nfrom branch A\nfrom base\nfrom branch B\nfrom root B\nfrom merge\n",
        );
        let m_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &m_blob)]);
        let r_merge = put_change(&store, 5, &[&r_a, &r_b], &m_tree, 500);

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r_merge,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..6,
        )
        .unwrap();

        assert_eq!(
            blamed,
            vec![
                Some(r_root.clone()),
                Some(r_a.clone()),
                Some(r_base.clone()),
                Some(r_b.clone()),
                Some(r_root.clone()),
                Some(r_merge.clone()),
            ]
        );
        // Even though r_base was popped twice, its Change and Tree were read only once.
        assert_eq!(store.count(&r_base), 1);
        assert_eq!(store.count(&base_tree), 1);
        assert_eq!(store.count(&r_root), 1);
    }

    #[test]
    fn blame_dag_terminates_on_revision_cycle_and_falls_back_to_target_rev() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"cycle.txt".to_vec()];

        let blob = put_blob(&store, b"cyclic line\n");
        let tree = put_tree(&store, &[(b"cycle.txt", EntryKind::File, &blob)]);

        // Construct a synthetic 2-cycle via a custom store overlay where r1 -> r2 -> r1.
        let r1_placeholder = put_change(&store, 1, &[], &tree, 100);
        let r2 = put_change(&store, 2, &[&r1_placeholder], &tree, 200);
        let r1_cyclic = Change {
            id: ChangeId([1; 16]),
            parents: vec![r2.clone()],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: b"cyclic".to_vec(),
            time: 100,
        };
        let r1_cyclic_bytes = r1_cyclic.encode().unwrap();

        struct CyclicStore<'a> {
            inner: &'a PerObjectCountingStore,
            override_id: ObjectId,
            override_bytes: Vec<u8>,
        }

        impl ObjectStore for CyclicStore<'_> {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }
            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                if id == &self.override_id {
                    Ok(self.override_bytes.clone())
                } else {
                    self.inner.get(id)
                }
            }
            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let cyclic_store = CyclicStore {
            inner: &store,
            override_id: r1_placeholder.clone(),
            override_bytes: r1_cyclic_bytes,
        };

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&cyclic_store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &cyclic_store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r2,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..1,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(r2)]);
    }

    #[test]
    fn blame_dag_runs_coalesces_unchanged_prefix_and_suffix_spans() {
        let store = PerObjectCountingStore::new();
        let b1 = put_blob(&store, b"a\nb\nc\nd\ne\nf\n");
        let t1 = put_tree(&store, &[(b"big.txt", EntryKind::File, &b1)]);
        let r1 = put_change(&store, 1, &[], &t1, 1_000);
        let b2 = put_blob(&store, b"a\nb\nc\nD-edited\ne\nf\n");
        let t2 = put_tree(&store, &[(b"big.txt", EntryKind::File, &b2)]);
        let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let names = vec![b"big.txt".to_vec()];

        let runs = blame_dag_runs(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r2,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..6,
            &BlameOptions::default(),
        )
        .unwrap();

        // Expect exactly 3 coalesced runs: [0..3) -> r1, [3..4) -> r2, [4..6) -> r1.
        assert_eq!(runs.runs().len(), 3);
        assert_eq!(runs.runs()[0].start, 0);
        assert_eq!(runs.runs()[0].len, 3);
        assert_eq!(runs.revs()[runs.runs()[0].rev_idx], r1);
        assert_eq!(runs.runs()[1].start, 3);
        assert_eq!(runs.runs()[1].len, 1);
        assert_eq!(runs.revs()[runs.runs()[1].rev_idx], r2);
        assert_eq!(runs.runs()[2].start, 4);
        assert_eq!(runs.runs()[2].len, 2);
        assert_eq!(runs.revs()[runs.runs()[2].rev_idx], r1);

        // Verify zero-allocation line helpers match split_lines across edge cases.
        for sample in [&b""[..], b"\n", b"a\nb\n", b"a\r\nb\r\n", b"a\nb"] {
            let expected = split_lines(sample);
            assert_eq!(count_blame_lines(sample), expected.len());
            let streamed: Vec<&[u8]> = iter_blame_lines(sample).collect();
            assert_eq!(streamed, expected);
        }
    }

    #[test]
    fn blame_dag_runs_follows_exact_and_fuzzy_chained_renames_and_tracks_orig_path() {
        let store = PerObjectCountingStore::new();

        // r1: old.txt with 4 lines.
        let b1 = put_blob(&store, b"alpha\nbeta\ngamma\ndelta\n");
        let t1 = put_tree(&store, &[(b"old.txt", EntryKind::File, &b1)]);
        let r1 = put_change(&store, 1, &[], &t1, 1_000);

        // r2: exact rename old.txt -> mid.txt.
        let t2 = put_tree(&store, &[(b"mid.txt", EntryKind::File, &b1)]);
        let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

        // r3: fuzzy rename mid.txt -> sub/new.txt with one line edited (75% similarity).
        let b3 = put_blob(&store, b"alpha\nBETA-EDITED\ngamma\ndelta\n");
        let sub_tree = put_tree(&store, &[(b"new.txt", EntryKind::File, &b3)]);
        let t3 = put_tree(&store, &[(b"sub", EntryKind::Directory, &sub_tree)]);
        let r3 = put_change(&store, 3, &[&r2], &t3, 3_000);

        let names = vec![b"sub".to_vec(), b"new.txt".to_vec()];
        let run_blame = |threshold: Option<u8>| {
            let mut change_cache = HashMap::new();
            let mut tree_cache = TreeCache::new(&store);
            let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
            let opts = BlameOptions {
                find_renames: threshold,
                ..BlameOptions::default()
            };
            blame_dag_runs(
                &store,
                &mut change_cache,
                &mut tree_cache,
                &mut blob_cache,
                &r3,
                BlamePath {
                    names: &names,
                    folding: crate::wc::portable::NameFolding::default(),
                },
                0..4,
                &opts,
            )
            .unwrap()
        };

        // With 50% threshold, lines 0, 2, 3 trace back through mid.txt -> old.txt to r1;
        // line 1 stays at r3 with orig_path == None.
        let runs = run_blame(Some(50));
        let mut by_line: Vec<(ObjectId, Option<Vec<u8>>)> = Vec::new();
        for run in runs.runs() {
            let rev = runs.revs()[run.rev_idx].clone();
            let orig = runs.orig_path(run.rev_idx).map(|p| p.to_vec());
            for _ in 0..run.len {
                by_line.push((rev.clone(), orig.clone()));
            }
        }
        assert_eq!(
            by_line,
            vec![
                (r1.clone(), Some(b"old.txt".to_vec())),
                (r3.clone(), None),
                (r1.clone(), Some(b"old.txt".to_vec())),
                (r1.clone(), Some(b"old.txt".to_vec())),
            ]
        );

        // With 95% threshold, the 75% fuzzy rename mid.txt -> sub/new.txt is NOT followed.
        let strict_runs = run_blame(Some(95));
        assert_eq!(strict_runs.runs().len(), 1);
        assert_eq!(strict_runs.revs()[strict_runs.runs()[0].rev_idx], r3);
        assert_eq!(strict_runs.orig_path(strict_runs.runs()[0].rev_idx), None);

        // With rename detection disabled (None), all lines stop at r3.
        let disabled_runs = run_blame(None);
        assert_eq!(disabled_runs.runs().len(), 1);
        assert_eq!(disabled_runs.revs()[disabled_runs.runs()[0].rev_idx], r3);
    }

    #[test]
    fn blame_dag_runs_ignore_all_space_attributes_whitespace_edits_to_parent() {
        let store = PerObjectCountingStore::new();

        let b1 = put_blob(&store, b"fn main() {\n    let x = 1;\n}\n");
        let t1 = put_tree(&store, &[(b"ws.rs", EntryKind::File, &b1)]);
        let r1 = put_change(&store, 1, &[], &t1, 1_000);

        // r2 changes only indentation/spaces on line 2, and changes content on line 3.
        let b2 = put_blob(&store, b"fn main() {\n\t\tlet   x=1;\n} // end\n");
        let t2 = put_tree(&store, &[(b"ws.rs", EntryKind::File, &b2)]);
        let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

        let names = vec![b"ws.rs".to_vec()];
        let run_blame = |ignore_all_space: bool| {
            let mut change_cache = HashMap::new();
            let mut tree_cache = TreeCache::new(&store);
            let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
            let opts = BlameOptions {
                ignore_all_space,
                ..BlameOptions::default()
            };
            let runs = blame_dag_runs(
                &store,
                &mut change_cache,
                &mut tree_cache,
                &mut blob_cache,
                &r2,
                BlamePath {
                    names: &names,
                    folding: crate::wc::portable::NameFolding::default(),
                },
                0..3,
                &opts,
            )
            .unwrap();
            let mut out = Vec::new();
            for run in runs.runs() {
                for _ in 0..run.len {
                    out.push(runs.revs()[run.rev_idx].clone());
                }
            }
            out
        };

        assert_eq!(run_blame(false), vec![r1.clone(), r2.clone(), r2.clone()]);
        assert_eq!(run_blame(true), vec![r1.clone(), r1, r2]);
    }

    #[test]
    fn blame_dag_runs_ignore_revs_forwards_edits_splits_collapses_and_root_fallback() {
        let store = PerObjectCountingStore::new();

        // r1: base lines
        let b1 = put_blob(
            &store,
            b"keep1\nold_a\nsep\nold_b1\nold_b2\nold_b3\nkeep2\n",
        );
        let t1 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b1)]);
        let r1 = put_change(&store, 1, &[], &t1, 1_000);

        // r2: edits old_a so we can verify 1->3 split forwards all 3 lines to r2,
        // and edits old_b2 so we can verify 3->1 collapse forwards to old_b1 (r1).
        let b2 = put_blob(
            &store,
            b"keep1\nold_a_r2\nsep\nold_b1\nold_b2_r2\nold_b3\nkeep2\n",
        );
        let t2 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b2)]);
        let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

        // r3 (ignored):
        // - splits old_a_r2 (1 line) -> new_a1, new_a2, new_a3 (3 lines)
        // - collapses old_b1..old_b3 (3 lines) -> merged_b (1 line)
        // - pure insertion after keep2 -> pure_ins (forwards to adjacent parent line keep2)
        let b3 = put_blob(
            &store,
            b"keep1\nnew_a1\nnew_a2\nnew_a3\nsep\nmerged_b\nkeep2\npure_ins\n",
        );
        let t3 = put_tree(&store, &[(b"fmt.txt", EntryKind::File, &b3)]);
        let r3 = put_change(&store, 3, &[&r2], &t3, 3_000);

        let names = vec![b"fmt.txt".to_vec()];
        let mut ignore_revs = HashSet::new();
        ignore_revs.insert(r3.clone());
        let opts = BlameOptions {
            ignore_revs,
            ..BlameOptions::default()
        };

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let runs = blame_dag_runs(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r3,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..8,
            &opts,
        )
        .unwrap();

        let mut attributed = Vec::new();
        for run in runs.runs() {
            for _ in 0..run.len {
                attributed.push(runs.revs()[run.rev_idx].clone());
            }
        }
        assert_eq!(
            attributed,
            vec![
                r1.clone(), // keep1
                r2.clone(), // new_a1 -> old_a_r2
                r2.clone(), // new_a2 -> old_a_r2
                r2,         // new_a3 -> old_a_r2
                r1.clone(), // sep
                r1.clone(), // merged_b -> old_b1
                r1.clone(), // keep2
                r1.clone(), // pure_ins -> adjacent keep2
            ]
        );

        // Ignoring the root commit itself has no parent to forward to, so lines stay at r1.
        let mut root_ignore = HashSet::new();
        root_ignore.insert(r1.clone());
        let root_opts = BlameOptions {
            ignore_revs: root_ignore,
            ..BlameOptions::default()
        };
        let root_runs = blame_dag_runs(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r1,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..7,
            &root_opts,
        )
        .unwrap();
        assert_eq!(root_runs.runs().len(), 1);
        assert_eq!(root_runs.revs()[root_runs.runs()[0].rev_idx], r1);
    }

    #[test]
    fn blame_dag_runs_handles_diamond_merge_across_rename() {
        let store = PerObjectCountingStore::new();

        // r_base: old.txt
        let b_base = put_blob(&store, b"base1\nbase2\nbase3\n");
        let t_base = put_tree(&store, &[(b"old.txt", EntryKind::File, &b_base)]);
        let r_base = put_change(&store, 1, &[], &t_base, 1_000);

        // Branch A: renames old.txt -> new.txt and edits line 2.
        let b_a = put_blob(&store, b"base1\nbranch_a\nbase3\n");
        let t_a = put_tree(&store, &[(b"new.txt", EntryKind::File, &b_a)]);
        let r_a = put_change(&store, 2, &[&r_base], &t_a, 2_000);

        // Branch B: keeps old.txt and edits line 3.
        let b_b = put_blob(&store, b"base1\nbase2\nbranch_b\n");
        let t_b = put_tree(&store, &[(b"old.txt", EntryKind::File, &b_b)]);
        let r_b = put_change(&store, 3, &[&r_base], &t_b, 3_000);

        // Merge: new.txt combines both edits.
        let b_m = put_blob(&store, b"base1\nbranch_a\nbranch_b\n");
        let t_m = put_tree(&store, &[(b"new.txt", EntryKind::File, &b_m)]);
        let r_merge = put_change(&store, 4, &[&r_a, &r_b], &t_m, 4_000);

        let names = vec![b"new.txt".to_vec()];
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let opts = BlameOptions {
            find_renames: Some(50),
            ..BlameOptions::default()
        };

        let runs = blame_dag_runs(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r_merge,
            BlamePath {
                names: &names,
                folding: crate::wc::portable::NameFolding::default(),
            },
            0..3,
            &opts,
        )
        .unwrap();

        let mut by_line = Vec::new();
        for run in runs.runs() {
            let rev = runs.revs()[run.rev_idx].clone();
            let orig = runs.orig_path(run.rev_idx).map(|p| p.to_vec());
            for _ in 0..run.len {
                by_line.push((rev.clone(), orig.clone()));
            }
        }
        assert_eq!(
            by_line,
            vec![
                (r_base, Some(b"old.txt".to_vec())),
                (r_a, None),
                (r_b, Some(b"old.txt".to_vec())),
            ]
        );
    }
}

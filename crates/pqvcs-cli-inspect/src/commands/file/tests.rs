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

    fn put_blob(store: &impl ObjectStore, content: &[u8]) -> ObjectId {
        store_file(
            store,
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn put_tree(store: &impl ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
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
        store: &impl ObjectStore,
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
    fn blame_dag_with_options_follows_rename_with_edits_and_tracks_origin_path() {
        let store = PerObjectCountingStore::new();
        let orig = b"line 1\nline 2\nline 3\nline 4\nline 5\nline 6\n";
        let edited = b"line 1\nline 2\nline 3\nline 4\nline 5\nline 6\nadded after rename\n";
        let b1 = put_blob(&store, orig);
        let t1 = put_tree(&store, &[(b"old.rs", EntryKind::File, &b1)]);
        let r1 = put_change(&store, 1, &[], &t1, 1_000);

        let b2 = put_blob(&store, edited);
        let t2 = put_tree(&store, &[(b"new.rs", EntryKind::File, &b2)]);
        let r2 = put_change(&store, 2, &[&r1], &t2, 2_000);

        let names = vec![b"new.rs".to_vec()];
        let folding = crate::wc::portable::NameFolding::default();

        // With rename following enabled (50% threshold): lines 0..6 -> r1 at old.rs, line 6 -> r2 at new.rs.
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let runs = blame_dag_runs_with_options(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r2,
            BlamePath {
                names: &names,
                folding,
            },
            0..7,
            BlameOptions {
                find_renames: Some(50),
                ..BlameOptions::default()
            },
        )
        .unwrap();

        assert_eq!(runs.runs().len(), 2);
        assert_eq!(runs.runs()[0].start, 0);
        assert_eq!(runs.runs()[0].len, 6);
        assert_eq!(runs.revs()[runs.runs()[0].rev_idx], r1);
        assert_eq!(
            runs.origin_path(runs.runs()[0].rev_idx),
            Some(&b"old.rs"[..])
        );
        assert_eq!(runs.runs()[1].start, 6);
        assert_eq!(runs.runs()[1].len, 1);
        assert_eq!(runs.revs()[runs.runs()[1].rev_idx], r2);
        assert_eq!(
            runs.origin_path(runs.runs()[1].rev_idx),
            Some(&b"new.rs"[..])
        );

        // With --no-follow (find_renames: None): all lines attributed to r2.
        let mut change_cache2 = HashMap::new();
        let mut tree_cache2 = TreeCache::new(&store);
        let mut blob_cache2 = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let static_runs = blame_dag_runs_with_options(
            &store,
            &mut change_cache2,
            &mut tree_cache2,
            &mut blob_cache2,
            &r2,
            BlamePath {
                names: &names,
                folding,
            },
            0..7,
            BlameOptions {
                find_renames: None,
                ..BlameOptions::default()
            },
        )
        .unwrap();
        assert_eq!(static_runs.runs().len(), 1);
        assert_eq!(static_runs.revs()[static_runs.runs()[0].rev_idx], r2);

        // With -M 99 (higher than actual similarity): stops at rename commit r2.
        let mut change_cache3 = HashMap::new();
        let mut tree_cache3 = TreeCache::new(&store);
        let mut blob_cache3 = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let strict_runs = blame_dag_runs_with_options(
            &store,
            &mut change_cache3,
            &mut tree_cache3,
            &mut blob_cache3,
            &r2,
            BlamePath {
                names: &names,
                folding,
            },
            0..7,
            BlameOptions {
                find_renames: Some(99),
                ..BlameOptions::default()
            },
        )
        .unwrap();
        assert_eq!(strict_runs.runs().len(), 1);
        assert_eq!(strict_runs.revs()[strict_runs.runs()[0].rev_idx], r2);
    }

    #[test]
    fn blame_dag_with_options_handles_merge_with_old_and_new_paths() {
        let store = PerObjectCountingStore::new();
        // Base has old.rs with lines 1..4
        let b_base = put_blob(&store, b"base 1\nbase 2\nbase 3\nbase 4\n");
        let t_base = put_tree(&store, &[(b"old.rs", EntryKind::File, &b_base)]);
        let r_base = put_change(&store, 1, &[], &t_base, 1_000);

        // Parent 1 renames old.rs -> new.rs and adds a line at the end.
        let b_p1 = put_blob(&store, b"base 1\nbase 2\nbase 3\nbase 4\nfrom p1\n");
        let t_p1 = put_tree(&store, &[(b"new.rs", EntryKind::File, &b_p1)]);
        let r_p1 = put_change(&store, 2, &[&r_base], &t_p1, 2_000);

        // Parent 2 edits old.rs (keeps old path) and adds a line at the top.
        let b_p2 = put_blob(&store, b"from p2\nbase 1\nbase 2\nbase 3\nbase 4\n");
        let t_p2 = put_tree(&store, &[(b"old.rs", EntryKind::File, &b_p2)]);
        let r_p2 = put_change(&store, 3, &[&r_base], &t_p2, 3_000);

        // Merge commit combines both into new.rs.
        let b_merge = put_blob(
            &store,
            b"from p2\nbase 1\nbase 2\nbase 3\nbase 4\nfrom p1\n",
        );
        let t_merge = put_tree(&store, &[(b"new.rs", EntryKind::File, &b_merge)]);
        let r_merge = put_change(&store, 4, &[&r_p1, &r_p2], &t_merge, 4_000);

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        let names = vec![b"new.rs".to_vec()];
        let runs = blame_dag_runs_with_options(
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
            BlameOptions {
                find_renames: Some(50),
                ..BlameOptions::default()
            },
        )
        .unwrap();

        let mut per_line = vec![None; 6];
        for run in runs.runs() {
            for off in 0..run.len {
                per_line[run.start + off] = Some(runs.revs()[run.rev_idx].clone());
            }
        }
        assert_eq!(per_line[0], Some(r_p2));
        assert_eq!(per_line[1], Some(r_base.clone()));
        assert_eq!(per_line[2], Some(r_base.clone()));
        assert_eq!(per_line[3], Some(r_base.clone()));
        assert_eq!(per_line[4], Some(r_base));
        assert_eq!(per_line[5], Some(r_p1));
    }

    #[test]
    fn annotate_json_preserves_signer_across_rename_and_emits_optional_origin_path() {
        use pqvcs_kernel::crypto::{KeyPair, Profile};
        use pqvcs_kernel::history::View;
        use pqvcs_kernel::json::{
            parse_with_options, DuplicateKeyPolicy, LeadingZeroPolicy, NumberMode, ParseOptions,
            SurrogatePolicy,
        };
        use pqvcs_kernel::record::op_type;

        use crate::commands::file::annotate_with_listing_options;
        use crate::commands::log::Listing;
        use crate::keys::Signer;
        use crate::ops::record;
        use crate::ops::test_support::{fixture, init};

        let json_opts = ParseOptions {
            max_depth: 16,
            duplicate_keys: DuplicateKeyPolicy::Overwrite,
            surrogates: SurrogatePolicy::Reject,
            leading_zeros: LeadingZeroPolicy::Allow,
            numbers: NumberMode::I64Only,
        };

        let mut f = fixture();
        let root = init(&mut f);
        let bob = Signer::Device(KeyPair::generate(Profile::Default).unwrap());

        // Alice creates src/session.rs.
        let b1 = put_blob(f.repo.store(), b"line 1\nline 2\nline 3\nline 4\nline 5\n");
        let src_t1 = put_tree(f.repo.store(), &[(b"session.rs", EntryKind::File, &b1)]);
        let t1 = put_tree(f.repo.store(), &[(b"src", EntryKind::Directory, &src_t1)]);
        let r1 = put_change(f.repo.store(), 10, &[&root], &t1, 10_000);
        let v1 = View::new(r1.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v1,
            std::slice::from_ref(&r1),
            None,
        )
        .unwrap();

        // Bob renames src/session.rs -> src/auth/session.rs and adds a 6th line.
        let b2 = put_blob(
            f.repo.store(),
            b"line 1\nline 2\nline 3\nline 4\nline 5\nbob line 6\n",
        );
        let auth_t2 = put_tree(f.repo.store(), &[(b"session.rs", EntryKind::File, &b2)]);
        let src_t2 = put_tree(f.repo.store(), &[(b"auth", EntryKind::Directory, &auth_t2)]);
        let t2 = put_tree(f.repo.store(), &[(b"src", EntryKind::Directory, &src_t2)]);
        let r2 = put_change(f.repo.store(), 11, &[&r1], &t2, 20_000);
        let v2 = View::new(r2.clone(), vec![(b"main".to_vec(), r2.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &bob,
            op_type::SNAPSHOT,
            &v2,
            std::slice::from_ref(&r2),
            None,
        )
        .unwrap();

        let alice_key = f.device.key().key_id();
        let mut listing = Listing::open(&f.repo, &f.idx, |_| Some(alice_key)).unwrap();
        let names = vec![b"src".to_vec(), b"auth".to_vec(), b"session.rs".to_vec()];

        // Default (follow renames): lines 1..=5 attributed to Alice at src/session.rs; line 6 to Bob with no origin_path.
        let json_out = annotate_with_listing_options(
            &f.repo,
            &f.idx,
            &mut listing,
            &names,
            None,
            None,
            true,
            BlameOptions {
                find_renames: Some(50),
                ..BlameOptions::default()
            },
        )
        .unwrap();
        let parsed = parse_with_options(&json_out, json_opts).unwrap();
        let lines = parsed.as_object().unwrap()["data"].as_object().unwrap()["lines"]
            .as_array()
            .unwrap();
        assert_eq!(lines.len(), 6);
        for line in &lines[0..5] {
            let obj = line.as_object().unwrap();
            assert_eq!(obj["revision"].as_str().unwrap(), hex::encode(r1.digest()));
            assert!(obj["signer"].as_str().unwrap().starts_with("you "));
            assert_eq!(obj["origin_path"].as_str(), Some("src/session.rs"));
        }
        let line6 = lines[5].as_object().unwrap();
        assert_eq!(
            line6["revision"].as_str().unwrap(),
            hex::encode(r2.digest())
        );
        assert!(line6["signer"]
            .as_str()
            .unwrap()
            .starts_with("other device "));
        assert!(
            line6.get("origin_path").is_none(),
            "lines originating at the current path must omit origin_path"
        );

        // --no-follow: all 6 lines attributed to Bob at r2 with no origin_path.
        let no_follow_json = annotate_with_listing_options(
            &f.repo,
            &f.idx,
            &mut listing,
            &names,
            None,
            None,
            true,
            BlameOptions {
                find_renames: None,
                ..BlameOptions::default()
            },
        )
        .unwrap();
        let parsed_nf = parse_with_options(&no_follow_json, json_opts).unwrap();
        let lines_nf = parsed_nf.as_object().unwrap()["data"].as_object().unwrap()["lines"]
            .as_array()
            .unwrap();
        assert_eq!(lines_nf.len(), 6);
        for line in lines_nf {
            let obj = line.as_object().unwrap();
            assert_eq!(obj["revision"].as_str().unwrap(), hex::encode(r2.digest()));
            assert!(obj.get("origin_path").is_none());
        }
    }

    mod options;
}

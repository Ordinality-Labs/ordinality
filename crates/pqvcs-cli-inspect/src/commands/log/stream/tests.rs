use std::cell::Cell;
use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::super::diff::PatchRenderMode;
use super::super::super::log_graph::RenderOptions;
use super::super::{Listing, LogFormat, RevisionQuery};
use crate::ops::record;
use crate::ops::test_support::{fixture, init};

struct CountingStore<'a, S: ObjectStore> {
    inner: &'a S,
    change_reads: Cell<usize>,
}

impl<S: ObjectStore> ObjectStore for CountingStore<'_, S> {
    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let bytes = self.inner.get(id)?;
        if Change::decode(&bytes).is_ok() {
            self.change_reads
                .set(self.change_reads.get().saturating_add(1));
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn base_query<'a>(limit: usize, revision: Option<&'a str>) -> RevisionQuery<'a> {
    RevisionQuery {
        limit,
        revision,
        revset_aliases: None,
        all: false,
        no_graph: false,
        format: LogFormat::Text,
        render_options: RenderOptions::ascii_plain(),
        grep: None,
        diff_filter: None,
        author: None,
        template: None,
        since_ms: None,
        until_ms: None,
        stat: false,
        name_status: false,
        patch: false,
        patch_mode: PatchRenderMode::Raw,
        reverse: false,
        follow: false,
        find_renames: None,
        json: false,
        paths: &[],
    }
}

#[test]
fn lazy_revset_and_early_pipe_close_stop_decoding_older_commits() {
    let mut f = fixture();
    let mut parent = init(&mut f);
    let mut chain = vec![parent.clone()];
    let empty_tree = f
        .repo
        .store()
        .put(&pqvcs_kernel::history::Tree::empty().encode().unwrap())
        .unwrap();
    for i in 1..40u64 {
        let tag = if i % 2 == 0 { "even" } else { "odd" };
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: format!("rev-{i:03} {tag}").into_bytes(),
            time: 10_000 + i * 1_000,
        };
        let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        chain.push(rev.clone());
        parent = rev;
    }
    let head = chain.last().unwrap().clone();
    let v = View::new(head.clone(), vec![(b"main".to_vec(), head.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&head),
        None,
    )
    .unwrap();

    // 1. `ancestors(@)` with `-n 5` uses the lazy frontier and stops after 5 Change reads.
    let counting = CountingStore {
        inner: f.repo.store(),
        change_reads: Cell::new(0),
    };
    let mut listing = Listing::open_with_store(&f.repo, &counting, &f.idx, |_| None).unwrap();
    let out = listing
        .revisions(&base_query(5, Some("ancestors(@)")))
        .unwrap();
    assert_eq!(out.lines().count(), 5);
    assert_eq!(
        counting.change_reads.get(),
        5,
        "lazy ancestors(@) -n 5 should decode exactly 5 commits"
    );

    // 2. `-r main -n 5` also uses the lazy frontier and stops after 5 Change reads.
    let counting_main = CountingStore {
        inner: f.repo.store(),
        change_reads: Cell::new(0),
    };
    let mut listing_main =
        Listing::open_with_store(&f.repo, &counting_main, &f.idx, |_| None).unwrap();
    let main_out = listing_main
        .revisions(&base_query(5, Some("main")))
        .unwrap();
    assert_eq!(main_out.lines().count(), 5);
    assert_eq!(
        counting_main.change_reads.get(),
        5,
        "lazy -r main -n 5 should decode exactly 5 commits"
    );

    // 3. Lazy range `main~5..main` stops at lower bound without walking older commits.
    let counting_range = CountingStore {
        inner: f.repo.store(),
        change_reads: Cell::new(0),
    };
    let mut listing_range =
        Listing::open_with_store(&f.repo, &counting_range, &f.idx, |_| None).unwrap();
    let range_out = listing_range
        .revisions(&base_query(usize::MAX, Some("main~5..main")))
        .unwrap();
    assert_eq!(range_out.lines().count(), 5);
    assert!(
        counting_range.change_reads.get() <= 10,
        "lazy range main~5..main should not decode 40 commits (decoded {})",
        counting_range.change_reads.get()
    );

    // 4. Lazy filtered revset `ancestors(@) & description(even)` with `-n 3` stops early.
    let counting_filter = CountingStore {
        inner: f.repo.store(),
        change_reads: Cell::new(0),
    };
    let mut listing_filter =
        Listing::open_with_store(&f.repo, &counting_filter, &f.idx, |_| None).unwrap();
    let filter_out = listing_filter
        .revisions(&base_query(3, Some("ancestors(@) & description(even)")))
        .unwrap();
    assert_eq!(filter_out.lines().count(), 3);
    assert!(
        counting_filter.change_reads.get() <= 8,
        "lazy filtered revset should stop early (decoded {})",
        counting_filter.change_reads.get()
    );

    // 5. Unbounded `ord log` stopping early on BrokenPipe (emit returning Ok(false))
    //    after 4 chunks stops walking history immediately.
    let counting_pipe = CountingStore {
        inner: f.repo.store(),
        change_reads: Cell::new(0),
    };
    let mut listing_pipe =
        Listing::open_with_store(&f.repo, &counting_pipe, &f.idx, |_| None).unwrap();
    let mut emitted = 0usize;
    listing_pipe
        .stream_revisions(&base_query(usize::MAX, None), &mut |_chunk| {
            emitted += 1;
            Ok(emitted < 4)
        })
        .unwrap();
    assert_eq!(emitted, 4);
    assert!(
        counting_pipe.change_reads.get() <= 6,
        "early pipe stop should not decode full 40-commit history (decoded {})",
        counting_pipe.change_reads.get()
    );

    // 6. Eager fallback (`heads()`) still works accurately.
    let mut listing_eager = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let heads_out = listing_eager
        .revisions(&RevisionQuery {
            revset_aliases: Some(&BTreeMap::new()),
            ..base_query(usize::MAX, Some("heads()"))
        })
        .unwrap();
    assert_eq!(heads_out.lines().count(), 1);
}

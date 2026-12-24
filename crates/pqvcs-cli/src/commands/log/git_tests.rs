use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitObjectType, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;

use super::*;
use crate::ops::record;
use crate::ops::test_support::*;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn store_commit(
    f: &Fixture,
    revision: &ObjectId,
    body: Vec<u8>,
    origin: Origin,
) -> (pqvcs_kernel::git::GitId, ObjectId) {
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let commit = GitCommitRecord::new(git.clone(), body, revision.clone(), origin, vec![]).unwrap();
    let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
    (git, id)
}

fn hostile_commit_body() -> Vec<u8> {
    let mut body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor ".to_vec();
    body.extend_from_slice(b"Bad \x1bName <bad@example.invalid> 0 +0000\ncommitter ");
    body.extend_from_slice(b"C\xffD <cd@example.invalid> 0 +0000\n\nmessage\n");
    body
}

fn plain_commit_body(message: &str) -> Vec<u8> {
    format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
         author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n\n{message}\n"
    )
    .into_bytes()
}

fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
    let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
}

#[test]
fn git_revision_rows_show_prefix_and_unverified_claims() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([7; 16]), None, b"imported revision");
    let (git, commit) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
    let refs = vec![(b"refs/heads/main".to_vec(), git.clone())];
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        refs,
        vec![commit],
        vec![rev.clone()],
    )
    .unwrap();
    let imported_view = view(&wc, Some(&rev));
    record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);

    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let change = listing.change(&rev).unwrap();
    let row = listing.revision_row(&rev, &change).unwrap();
    assert!(
        row.contains(&format!("git:{}", hex_prefix(git.bytes(), HEX_PREFIX))),
        "{row}"
    );
    assert!(
        row.contains("git author Bad \\x1bName <bad@example.invalid> 0 +0000 (unverified)"),
        "{row}"
    );
    assert!(
        row.contains("git committer C\\xffD <cd@example.invalid> 0 +0000 (unverified)"),
        "{row}"
    );
    assert!(row.ends_with("imported revision"), "{row}");
}

#[test]
fn git_operation_rows_show_counts_and_ref_changes_since_previous_sync() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([8; 16]), None, b"imported revision");
    let (old_git, old_commit) = store_commit(&f, &rev, plain_commit_body("old"), Origin::Observed);
    let imported = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), old_git.clone())],
        vec![old_commit],
        vec![rev.clone()],
    )
    .unwrap();
    let imported_view = view(&wc, Some(&rev));
    record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &imported);

    let (new_git, new_commit) = store_commit(&f, &rev, plain_commit_body("new"), Origin::Exported);
    let exported = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), new_git),
            (b"refs/heads/topic".to_vec(), old_git),
        ],
        vec![new_commit],
        vec![],
    )
    .unwrap();
    record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &exported);

    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let rows = listing
        .operations(&OpsQuery {
            limit: 10,
            op_type: None,
            author: None,
            since_ms: None,
            until_ms: None,
            reverse: false,
        })
        .unwrap();
    assert!(rows.contains("git import  other device"), "{rows}");
    assert!(
        rows.contains("imported 1 commit; ref changes since previous sync: HEAD, refs/heads/main"),
        "{rows}"
    );
    assert!(rows.contains("git export  other device"), "{rows}");
    assert!(
        rows.contains(
            "exported 1 commit; ref changes since previous sync: refs/heads/main, refs/heads/topic"
        ),
        "{rows}"
    );
    assert!(!rows.contains("exported 1 commit; changed refs:"), "{rows}");
}

#[test]
fn author_filter_matches_unverified_git_author_and_verified_signer() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([9; 16]), None, b"imported revision");
    let (git, commit) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
    let refs = vec![(b"refs/heads/main".to_vec(), git)];
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        refs,
        vec![commit],
        vec![rev.clone()],
    )
    .unwrap();
    let imported_view = view(&wc, Some(&rev));
    record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);

    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    // Matches unverified Git author email via both revset `author(...)` and `--author`.
    let by_revset = listing
        .revisions(&RevisionQuery {
            limit: 10,
            revision: Some("author(\"bad@example.invalid\")"),
            revset_aliases: None,
            all: false,
            no_graph: true,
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
            reverse: false,
            paths: &[],
        })
        .unwrap();
    assert!(by_revset.contains("imported revision"), "{by_revset}");
    assert_eq!(by_revset.lines().count(), 1, "{by_revset}");

    let by_flag = listing
        .revisions(&RevisionQuery {
            limit: 10,
            revision: None,
            revset_aliases: None,
            all: true,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: Some("bad@example.invalid"),
            template: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
        })
        .unwrap();
    assert_eq!(by_flag, by_revset);

    // Matches verified signer label ("other device").
    let by_signer = listing
        .revisions(&RevisionQuery {
            limit: 10,
            revision: Some("author(\"other device\")"),
            revset_aliases: None,
            all: false,
            no_graph: true,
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
            reverse: false,
            paths: &[],
        })
        .unwrap();
    assert!(by_signer.contains("imported revision"), "{by_signer}");
}

struct CountingStore<'a, S> {
    inner: &'a S,
    reads: std::cell::RefCell<HashMap<ObjectId, usize>>,
}

impl<'a, S: ObjectStore> CountingStore<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            reads: std::cell::RefCell::new(HashMap::new()),
        }
    }

    fn count(&self, id: &ObjectId) -> usize {
        self.reads.borrow().get(id).copied().unwrap_or(0)
    }
}

impl<S: ObjectStore> ObjectStore for CountingStore<'_, S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        *self.reads.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn store_tree_with_file(repo: &Repo, name: &[u8], content: &[u8]) -> ObjectId {
    let blob_id = repo
        .store()
        .put(
            &pqvcs_kernel::object::Blob {
                content: content.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let tree = pqvcs_kernel::history::Tree::new(vec![pqvcs_kernel::history::TreeEntry {
        name: name.to_vec(),
        kind: pqvcs_kernel::history::EntryKind::File,
        target: blob_id,
    }])
    .unwrap();
    repo.store().put(&tree.encode().unwrap()).unwrap()
}

fn revision_with_tree(
    repo: &Repo,
    parents: Vec<ObjectId>,
    tree: ObjectId,
    description: &[u8],
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree,
        description: description.to_vec(),
        time,
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

#[test]
fn file_annotate_performs_zero_git_record_reads() {
    let mut f = fixture();
    let wc = init(&mut f);
    let tree = store_tree_with_file(&f.repo, b"note.txt", b"hello\nworld\n");
    let rev = revision_with_tree(&f.repo, vec![wc], tree, b"add note", 1_000);
    let (git, commit_id) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), git)],
        vec![commit_id.clone()],
        vec![rev.clone()],
    )
    .unwrap();
    let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    let imported_view = view(&rev, Some(&rev));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &imported_view,
        std::slice::from_ref(&sync_id),
        None,
    )
    .unwrap();

    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let out = crate::commands::file::annotate_with_listing(
        &f.repo,
        &f.idx,
        &mut listing,
        &[b"note.txt".to_vec()],
        None,
        None,
        false,
    )
    .unwrap();
    assert!(out.contains("hello"), "{out}");
    assert!(out.contains("world"), "{out}");
    assert_eq!(counted.count(&sync_id), 0);
    assert_eq!(counted.count(&commit_id), 0);
}

#[test]
fn log_and_who_read_each_git_record_at_most_once() {
    let mut f = fixture();
    let _wc = init(&mut f);
    let tree = store_tree_with_file(&f.repo, b"seen.txt", b"line 1\n");
    let rev = revision_with_tree(&f.repo, vec![], tree, b"imported note", 1_000);
    let (old_git, old_commit) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
    let imported = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), old_git.clone())],
        vec![old_commit.clone()],
        vec![rev.clone()],
    )
    .unwrap();
    let import_sync_id = f.repo.store().put(&imported.encode().unwrap()).unwrap();
    let imported_view = view(&rev, Some(&rev));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &imported_view,
        std::slice::from_ref(&import_sync_id),
        None,
    )
    .unwrap();

    let (new_git, new_commit) =
        store_commit(&f, &rev, plain_commit_body("exported"), Origin::Exported);
    let exported = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), new_git),
            (b"refs/heads/topic".to_vec(), old_git),
        ],
        vec![new_commit.clone()],
        vec![],
    )
    .unwrap();
    let export_sync_id = f.repo.store().put(&exported.encode().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_EXPORT,
        &imported_view,
        std::slice::from_ref(&export_sync_id),
        None,
    )
    .unwrap();

    let git_ids = [&import_sync_id, &export_sync_id, &old_commit, &new_commit];

    // 1. `ord log` (revisions) reads each Git record at most once, and 0 times on open.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    for id in git_ids {
        assert_eq!(counted.count(id), 0, "Listing::open must not read Git data");
    }
    let log_out = listing
        .revisions(&RevisionQuery {
            limit: 5,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: Some("bad@example.invalid"),
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert!(log_out.contains("(unverified)"), "{log_out}");
    assert!(log_out.contains("imported note"), "{log_out}");
    for id in git_ids {
        assert_eq!(counted.count(id), 1, "log read git object more than once");
    }

    // 2. `ord log --ops` reads each Git record at most once.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let ops_out = listing
        .operations(&OpsQuery {
            limit: 10,
            op_type: None,
            author: None,
            since_ms: None,
            until_ms: None,
            reverse: false,
        })
        .unwrap();
    assert!(ops_out.contains("git import"), "{ops_out}");
    assert!(ops_out.contains("git export"), "{ops_out}");
    for id in git_ids {
        assert_eq!(
            counted.count(id),
            1,
            "log --ops read git object more than once"
        );
    }

    // 3. `ord who` reads each Git record at most once.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let who_out = crate::commands::who::path_report_with_listing(
        &f.repo,
        &f.idx,
        &mut listing,
        &[b"seen.txt".to_vec()],
        None,
        5,
    )
    .unwrap();
    assert!(who_out.contains("added "), "{who_out}");
    assert!(who_out.contains("(unverified)"), "{who_out}");
    for id in git_ids {
        assert_eq!(counted.count(id), 1, "who read git object more than once");
    }
}

#[test]
fn bounded_log_decodes_each_visited_change_once_and_stops_early() {
    let mut f = fixture();
    let root_wc = init(&mut f);
    let empty_tree = f
        .repo
        .store()
        .put(
            &pqvcs_kernel::history::Tree::new(vec![])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();

    let a_v95 = store_tree_with_file(&f.repo, b"a.txt", b"v95\n");
    let a_v99 = store_tree_with_file(&f.repo, b"a.txt", b"v99\n");

    let mut chain = Vec::with_capacity(100);
    let mut parent = root_wc;
    for i in 0..100u64 {
        let tree = if i == 99 {
            a_v99.clone()
        } else if i >= 95 {
            a_v95.clone()
        } else {
            empty_tree.clone()
        };
        let desc = if i % 5 == 0 {
            format!("rev-{i:03} milestone")
        } else {
            format!("rev-{i:03}")
        };
        let rev = revision_with_tree(
            &f.repo,
            vec![parent],
            tree,
            desc.as_bytes(),
            10_000 + i * 1_000,
        );
        chain.push(rev.clone());
        parent = rev;
    }
    let head = chain.last().unwrap().clone();
    let mid_branch = chain[50].clone();
    let v = View::new(head.clone(), vec![(b"mid".to_vec(), mid_branch)]).unwrap();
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

    // 1. Default `ord log -n 5` with ASCII graph decodes exactly 5 Change objects.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let out = listing
        .revisions(&RevisionQuery {
            limit: 5,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: false,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert!(lines[0].contains("rev-099"), "{out}");
    assert!(lines[4].contains("rev-095"), "{out}");
    let mut decoded_changes = 0usize;
    for rev in &chain {
        let c = counted.count(rev);
        assert!(c <= 1, "Change decoded {c} times");
        decoded_changes += c;
    }
    assert_eq!(decoded_changes, 5, "should stop after 5 Change reads");

    // 2. `ord log --all -n 5 --no-graph` reads only the frontier (5 head revs + mid branch root).
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let all_out = listing
        .revisions(&RevisionQuery {
            limit: 5,
            revision: None,
            revset_aliases: None,
            all: true,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert_eq!(all_out.lines().count(), 5, "{all_out}");
    let mut decoded_changes = 0usize;
    for rev in &chain {
        let c = counted.count(rev);
        assert!(c <= 1, "Change decoded {c} times");
        decoded_changes += c;
    }
    assert_eq!(decoded_changes, 6);

    // 3. `ord log -n 2 --grep milestone` stops well before scanning all 100 revisions.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let grep_out = listing
        .revisions(&RevisionQuery {
            limit: 2,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: Some("milestone"),
            diff_filter: None,
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert_eq!(grep_out.lines().count(), 2, "{grep_out}");
    assert!(grep_out.contains("rev-095 milestone"), "{grep_out}");
    assert!(grep_out.contains("rev-090 milestone"), "{grep_out}");
    let mut decoded_changes = 0usize;
    for rev in &chain {
        let c = counted.count(rev);
        assert!(c <= 1, "Change decoded {c} times");
        decoded_changes += c;
    }
    assert_eq!(decoded_changes, 10);

    // 4. `ord log -n 2 a.txt` stops early and preserves effective parent graph edges.
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let path_filter = [vec![b"a.txt".to_vec()]];
    let path_out = listing
        .revisions(&RevisionQuery {
            limit: 2,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: false,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &path_filter,
            template: None,
        })
        .unwrap();
    assert_eq!(path_out.lines().count(), 2, "{path_out}");
    assert!(path_out.contains("rev-099"), "{path_out}");
    assert!(path_out.contains("rev-095"), "{path_out}");
    let mut decoded_changes = 0usize;
    for rev in &chain {
        let c = counted.count(rev);
        assert!(c <= 1, "Change decoded {c} times");
        decoded_changes += c;
    }
    assert!(
        decoded_changes <= 6,
        "expected <= 6 Change reads, got {decoded_changes}"
    );

    // 5. Custom `-r` revset reuses the Change cache (each Change decoded at most once).
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let revset_out = listing
        .revisions(&RevisionQuery {
            limit: 10,
            revision: Some("mid..@"),
            revset_aliases: None,
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert_eq!(revset_out.lines().count(), 10, "{revset_out}");
    assert!(revset_out.contains("rev-099"), "{revset_out}");
    for rev in &chain {
        let c = counted.count(rev);
        assert!(c <= 1, "custom revset decoded Change {c} times");
    }

    // 6. `ord log -n 2 -S v95` stops early once 2 matching revisions are found.
    let pickaxe = DiffFilter::compile(Some("v95"), None).unwrap();
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let pickaxe_out = listing
        .revisions(&RevisionQuery {
            limit: 2,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: pickaxe.as_ref(),
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert_eq!(pickaxe_out.lines().count(), 2, "{pickaxe_out}");
    assert!(pickaxe_out.contains("rev-099"), "{pickaxe_out}");
    assert!(pickaxe_out.contains("rev-095"), "{pickaxe_out}");
    let decoded_pickaxe: usize = chain.iter().map(|rev| counted.count(rev)).sum();
    assert!(
        decoded_pickaxe <= 6,
        "expected <= 6 Change reads for bounded -S, got {decoded_pickaxe}"
    );

    // 7. `ord log -n 2 -G "v9[59]"` stops early once 2 matching revisions are found.
    let regex_filter = DiffFilter::compile(None, Some("v9[59]")).unwrap();
    let counted = CountingStore::new(f.repo.store());
    let mut listing = Listing::open_with_store(&f.repo, &counted, &f.idx, |_| None).unwrap();
    let regex_out = listing
        .revisions(&RevisionQuery {
            limit: 2,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: regex_filter.as_ref(),
            author: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            reverse: false,
            paths: &[],
            template: None,
        })
        .unwrap();
    assert_eq!(regex_out.lines().count(), 2, "{regex_out}");
    assert!(regex_out.contains("rev-099"), "{regex_out}");
    assert!(regex_out.contains("rev-095"), "{regex_out}");
    let decoded_regex: usize = chain.iter().map(|rev| counted.count(rev)).sum();
    assert!(
        decoded_regex <= 6,
        "expected <= 6 Change reads for bounded -G, got {decoded_regex}"
    );
}

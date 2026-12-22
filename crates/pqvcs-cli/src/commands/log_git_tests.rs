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
    let row = listing.revision_row(&rev, &change);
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
    let rows = listing.operations(&OpsQuery {
        limit: 10,
        op_type: None,
        author: None,
        since_ms: None,
        until_ms: None,
        reverse: false,
    });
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
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            author: None,
            template: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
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
            all: true,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            author: Some("bad@example.invalid"),
            template: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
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
            all: false,
            no_graph: true,
            format: LogFormat::Text,
            render_options: RenderOptions::ascii_plain(),
            grep: None,
            author: None,
            template: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            reverse: false,
            paths: &[],
        })
        .unwrap();
    assert!(by_signer.contains("imported revision"), "{by_signer}");
}

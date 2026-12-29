use std::fs;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, revision, view, Fixture};
use pqvcs_cli_git::git::mapping::{
    cache_path, full_cache_read_count, header_cache_read_count, load, open_cache_reader,
    page_cache_read_count, reset_cache_read_counts, write_cache, CacheCorrupt,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
    Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn store_commit(
    f: &Fixture,
    revision: &ObjectId,
    message: &str,
    origin: Origin,
) -> (GitId, ObjectId) {
    let body = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
         author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n\n{message}\n"
    )
    .into_bytes();
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let commit = GitCommitRecord::new(git.clone(), body, revision.clone(), origin, vec![]).unwrap();
    let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
    (git, id)
}

fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
    let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
}

#[test]
fn v3_random_access_reader_resolves_remote_branches_and_logarithmic_point_lookups() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([81; 16]), None, b"rev");
    let (git, rec) = store_commit(&f, &rev, "commit", Origin::Observed);
    let v = view(&wc, Some(&rev));
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), git.clone()),
            (b"refs/remotes/origin/main".to_vec(), git.clone()),
        ],
        vec![rec.clone()],
        vec![rev.clone()],
    )
    .unwrap();
    record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);

    let mut large = load(&f.repo, &f.idx).unwrap();
    let alg = f.repo.config().hash;
    let mut sample_revs = Vec::new();
    let mut sample_gits = Vec::new();
    for i in 0u32..10_000 {
        let mut git_bytes = [0u8; 20];
        git_bytes[..4].copy_from_slice(&i.to_le_bytes());
        git_bytes[4] = 0x99;
        let git_id = GitId::new(FORMAT, &git_bytes).unwrap();
        let rev_id = ObjectId::of_encoded(alg, format!("v3-rev-{i}").as_bytes());
        let rec_id = ObjectId::of_encoded(alg, format!("v3-rec-{i}").as_bytes());
        let commit = GitCommitRecord::new(
            git_id.clone(),
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nv3\n".to_vec(),
            rev_id.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        large.add_commit(&rec_id, &commit);
        if i % 1_000 == 0 {
            sample_revs.push((rev_id, git_id.clone(), rec_id.clone()));
            sample_gits.push((git_id, rec_id));
        }
    }
    let (_, last_sync_id) = f.idx.git_sync_entries().last().unwrap();
    write_cache(&f.repo, 1, last_sync_id, &large).unwrap();

    // Opening the reader reads only the header and exposes remote branches.
    reset_cache_read_counts();
    let mut reader = open_cache_reader(&f.repo, &f.idx, None)
        .unwrap()
        .expect("v3 cache reader should open");
    assert_eq!(header_cache_read_count(), 1);
    assert_eq!(full_cache_read_count(), 0);
    assert_eq!(page_cache_read_count(), 0);
    assert_eq!(
        reader.remote_branches().get(b"origin/main".as_slice()),
        Some(&rev)
    );
    assert_eq!(reader.sync_point(), &sync);

    // 10 point lookups in a 10,000-commit table (313 pages) touch only logarithmic pages.
    for (rev_id, expected_git, expected_rec) in &sample_revs {
        let entry = reader
            .lookup_by_revision(rev_id)
            .unwrap()
            .expect("revision should be present");
        assert_eq!(&entry.git_id, expected_git);
        assert_eq!(&entry.commit_record_id, expected_rec);
        assert!(entry.has_observed_record);
    }
    assert_eq!(full_cache_read_count(), 0);
    let rev_pages = page_cache_read_count();
    assert!(
        rev_pages > 0 && rev_pages < 100,
        "expected logarithmic page reads for 10 lookups out of 313 pages, got {rev_pages}"
    );

    // Missing revision returns Ok(None).
    let missing_rev = ObjectId::of_encoded(alg, b"definitely-not-in-cache");
    assert_eq!(reader.lookup_by_revision(&missing_rev).unwrap(), None);

    // Point lookups by GitId also verify touched pages without full-cache reads.
    for (git_id, expected_rec) in &sample_gits {
        let entry = reader
            .lookup_by_git(git_id)
            .unwrap()
            .expect("git id should be present");
        assert_eq!(&entry.commit_record_id, expected_rec);
    }
    assert_eq!(full_cache_read_count(), 0);
}

#[test]
fn v3_preserves_observed_commit_record_across_reexport_and_detects_page_corruption() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([82; 16]), None, b"imported rev");
    let (obs_git, obs_rec) = store_commit(&f, &rev, "original import", Origin::Observed);
    let v = view(&wc, Some(&rev));
    let sync1 = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(obs_git.clone()),
        vec![],
        vec![obs_rec.clone()],
        vec![rev.clone()],
    )
    .unwrap();
    record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync1);
    let _ = load(&f.repo, &f.idx).unwrap();

    // Append a re-export of the same revision and incrementally update the v3 cache.
    let (exp_git, exp_rec) = store_commit(&f, &rev, "reexported commit", Origin::Exported);
    let sync2 = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(exp_git.clone()),
        vec![],
        vec![exp_rec.clone()],
        vec![],
    )
    .unwrap();
    record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync2);
    let _ = load(&f.repo, &f.idx).unwrap();

    // by_rev points to latest git_id (exp_git) while preserving obs_rec for observed identity.
    let mut reader = open_cache_reader(&f.repo, &f.idx, None)
        .unwrap()
        .expect("v3 cache reader should open");
    let by_rev = reader
        .lookup_by_revision(&rev)
        .unwrap()
        .expect("rev should be present");
    assert_eq!(by_rev.git_id, exp_git);
    assert_eq!(by_rev.commit_record_id, obs_rec);
    assert!(by_rev.has_observed_record);

    // by_git retains both historical and re-exported Git commit records.
    assert_eq!(
        reader
            .lookup_by_git(&obs_git)
            .unwrap()
            .unwrap()
            .commit_record_id,
        obs_rec
    );
    assert_eq!(
        reader
            .lookup_by_git(&exp_git)
            .unwrap()
            .unwrap()
            .commit_record_id,
        exp_rec
    );

    // Flipping a bit in the last byte (by_git page digest) triggers CacheCorrupt on lookup.
    let path = cache_path(&f.repo);
    let good = fs::read(&path).unwrap();
    let mut corrupt = good.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    fs::write(&path, &corrupt).unwrap();
    let mut reader = open_cache_reader(&f.repo, &f.idx, None)
        .unwrap()
        .expect("header is still intact");
    assert_eq!(reader.lookup_by_git(&exp_git), Err(CacheCorrupt));
    // Strictly read-only: corrupted file is not modified.
    assert_eq!(fs::read(&path).unwrap(), corrupt);
}

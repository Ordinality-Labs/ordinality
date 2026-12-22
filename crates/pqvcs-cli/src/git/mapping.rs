//! The relation between Git commits and ord revisions.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{colocate, validate};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::CliError;

/// The mapping and most recent sync point, replayed from the operation log.
#[derive(Debug)]
pub struct Mapping {
    by_git: HashMap<GitId, ObjectId>,
    by_rev: HashMap<ObjectId, GitId>,
    records: HashMap<GitId, ObjectId>,
    sync_point: Option<GitSyncRecord>,
}

impl Mapping {
    /// An empty mapping, before any Operation's Git_Commit_Records are replayed.
    pub(crate) fn empty() -> Self {
        Self {
            by_git: HashMap::new(),
            by_rev: HashMap::new(),
            records: HashMap::new(),
            sync_point: None,
        }
    }

    /// Adds one Git_Commit_Record object to the replayed mapping.
    pub(crate) fn add_commit(&mut self, commit_id: &ObjectId, commit: &GitCommitRecord) {
        self.by_git
            .insert(commit.id.clone(), commit.revision.clone());
        self.by_rev
            .insert(commit.revision.clone(), commit.id.clone());
        self.records.insert(commit.id.clone(), commit_id.clone());
    }

    /// The Revision recorded for a Git commit, including older exports.
    pub fn revision_for_git(&self, git: &GitId) -> Option<&ObjectId> {
        self.by_git.get(git)
    }

    /// Every recorded Git commit and its Revision, including older exports.
    pub fn commits(&self) -> impl Iterator<Item = (&GitId, &ObjectId)> {
        self.by_git.iter()
    }

    /// The most recently recorded Git commit for a Revision.
    pub fn git_for_revision(&self, revision: &ObjectId) -> Option<&GitId> {
        self.by_rev.get(revision)
    }

    /// The Object_ID of the most recent Git_Commit_Record for a Git commit.
    pub fn commit_record(&self, git: &GitId) -> Option<&ObjectId> {
        self.records.get(git)
    }

    /// The Git_Sync_Record of the most recent git import or export.
    pub fn sync_point(&self) -> Option<&GitSyncRecord> {
        self.sync_point.as_ref()
    }
}

/// Replays `syncs` in order from `store`, validating each Git sync and commit
/// record against the shared bridge invariants while building a [`Mapping`]
/// and invoking `on_commit` for each decoded `GitCommitRecord` and `on_sync`
/// for each decoded `GitSyncRecord` alongside the previous sync (if any).
pub(crate) fn replay_syncs<'a, T, S: ObjectStore>(
    repo: &Repo,
    store: &S,
    syncs: impl IntoIterator<Item = (T, u64, &'a ObjectId)>,
    mut on_commit: impl FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
    mut on_sync: impl FnMut(T, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
) -> Result<Mapping, CliError> {
    let mut mapping = Mapping::empty();
    let mut expected_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    let mut claims: HashMap<GitId, ObjectId> = HashMap::new();
    for (tag, op_type, sync_id) in syncs {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        validate::check_object_format(
            &mut expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let mut sync_git_ids = HashSet::new();
        let mut decoded_commits = Vec::with_capacity(sync.commits.len());
        for commit_id in &sync.commits {
            let bytes = store.get(commit_id)?;
            let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(commit.id.clone());
            decoded_commits.push(commit);
        }
        validate::validate_sync_revisions(op_type, &sync, &decoded_commits)
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let expected_origin = validate::expected_origin(op_type);
        for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
            let change =
                Change::decode(&store.get(&commit.revision)?).map_err(KernelError::from)?;
            let validated = validate::validate_commit_record(
                commit_id,
                commit,
                &mut expected_format,
                expected_origin,
                &change,
                &mapping,
                &claims,
            )
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
            validate::validate_parent_order(
                &validated.non_boundary_parents,
                &sync_git_ids,
                &mapping,
            )
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
            claims.insert(commit.id.clone(), commit.revision.clone());
            mapping.add_commit(commit_id, commit);
            on_commit(&sync, commit_id, commit)?;
        }
        on_sync(tag, mapping.sync_point(), &sync)?;
        mapping.sync_point = Some(sync);
    }
    Ok(mapping)
}

/// Loads the mapping from recorded Git sync operations.
///
/// shortcut: O(git operations) object reads per command; cache in .sor/git/ if
/// logs grow past ~10k syncs.
pub fn load(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_prefix(repo, idx, idx.git_sync_entries().len())
}

/// Loads and validates the first `count` Git sync operations from `idx`.
pub(crate) fn load_prefix(repo: &Repo, idx: &OpIndex, count: usize) -> Result<Mapping, CliError> {
    replay_syncs(
        repo,
        repo.store(),
        idx.git_sync_entries()
            .iter()
            .take(count)
            .map(|(op_type, id)| ((), *op_type, id)),
        |_, _, _| Ok(()),
        |(), _, _| Ok(()),
    )
}

#[cfg(test)]
mod tests {
    mod git_tests {
        use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
        use pqvcs_kernel::history::{ChangeId, View};
        use pqvcs_kernel::record::op_type;

        use super::super::*;
        use crate::ops::record;
        use crate::ops::test_support::*;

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
            let revision = revision.clone();
            let commit = GitCommitRecord::new(git.clone(), body, revision, origin, vec![]).unwrap();
            let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
            (git, id)
        }

        fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
            let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
            record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
        }

        #[test]
        fn replay_keeps_old_git_ids_and_prefers_the_newest_export() {
            let mut f = fixture();
            let wc = init(&mut f);
            assert!(load(&f.repo, &f.idx).unwrap().sync_point().is_none());

            let rev = revision(&f.repo, ChangeId([1; 16]), None, b"revision");
            let imported_view = view(&wc, Some(&rev));
            let (older, older_record) = store_commit(&f, &rev, "original commit", Origin::Observed);
            let imported = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(older.clone()),
                vec![],
                vec![older_record.clone()],
                vec![rev.clone()],
            )
            .unwrap();
            let import_op = record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &imported);
            let (newer, newer_record) = store_commit(&f, &rev, "rebuilt commit", Origin::Exported);
            let exported = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(newer.clone()),
                vec![],
                vec![newer_record.clone()],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &exported);
            assert_eq!(load(&f.repo, &f.idx).unwrap().sync_point(), Some(&exported));

            let refs = vec![(b"refs/heads/main".to_vec(), newer.clone())];
            let latest = GitSyncRecord::new(
                FORMAT,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                refs,
                vec![],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &latest);
            undo(&mut f, &import_op);

            let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
            let mapping = load(&f.repo, &replayed).unwrap();
            assert_eq!(mapping.git_for_revision(&rev), Some(&newer));
            assert_eq!(mapping.revision_for_git(&older), Some(&rev));
            assert_eq!(mapping.revision_for_git(&newer), Some(&rev));
            assert_eq!(mapping.commit_record(&older), Some(&older_record));
            assert_eq!(mapping.commit_record(&newer), Some(&newer_record));
            assert_eq!(mapping.sync_point(), Some(&latest));
        }

        #[test]
        fn replay_rejects_one_git_id_claimed_by_two_revisions() {
            let mut f = fixture();
            let wc = init(&mut f);
            for tag in [1, 2] {
                let rev = revision(&f.repo, ChangeId([tag; 16]), None, b"revision");
                let (git, commit) = store_commit(&f, &rev, "one commit", Origin::Observed);
                let imported_view = view(&wc, Some(&rev));
                let sync = GitSyncRecord::new(
                    FORMAT,
                    HeadState::Detached(git),
                    vec![],
                    vec![commit],
                    vec![rev],
                )
                .unwrap();
                record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);
            }
            assert!(matches!(load(&f.repo, &f.idx), Err(CliError::GitData(_))));
        }
    }
}

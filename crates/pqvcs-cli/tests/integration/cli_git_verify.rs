//! CLI examples for offline verification of the Git bridge records.

mod tests {
    use std::fs;
    use std::process::Output;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::record::LocalOperationRecord;
    use pqvcs_kernel::store::ObjectStore;

    use crate::cli_git_colocate::{ok, sor_command};
    use crate::common::Sor;
    use crate::git_common::{git, ENV_LOCK};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn mixed_git_history(sor: &Sor) {
        ok(sor_command(sor, &["init"]));
        fs::write(sor.work().join("exported.txt"), b"exported\n").unwrap();
        ok(sor_command(sor, &["save", "-m", "exported save"]));
        fs::write(sor.work().join("imported.txt"), b"imported\n").unwrap();
        let add = git(sor, ["add", "imported.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(sor, ["commit", "-q", "-m", "observed git commit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(sor_command(sor, &["git", "sync"]));
    }

    fn move_git_away(sor: &Sor) {
        fs::rename(sor.work().join(".git"), sor.dir().join("git-away")).unwrap();
    }

    fn observed_commit(sor: &Sor) -> (usize, ObjectId) {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        for (op, stored) in index.ops().iter().zip(index.records()) {
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            let Some(sync_id) = record.outputs.get(1) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()) else {
                continue;
            };
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                if commit.origin == Origin::Observed {
                    return (op.position, commit_id.clone());
                }
            }
        }
        panic!("no observed Git commit record");
    }

    #[test]
    fn verify_passes_offline_after_git_is_removed() {
        let _lock = env_lock();
        let sor = Sor::new("git-verify-offline-pass");
        mixed_git_history(&sor);
        let online = ok(sor_command(&sor, &["verify"]));
        assert!(stdout(&online).starts_with("verified "), "{online:?}");

        move_git_away(&sor);
        let offline = ok(sor_command(&sor, &["verify"]));
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
        assert_eq!(stdout(&online), stdout(&offline));
    }

    #[test]
    fn verify_without_git_fails_at_the_first_operation_naming_a_missing_bridge_object() {
        let _lock = env_lock();
        let sor = Sor::new("git-verify-missing-object");
        mixed_git_history(&sor);
        let (position, commit_id) = observed_commit(&sor);
        {
            let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
            let path = repo.store().object_path(&commit_id);
            assert!(path.is_file(), "{path:?}");
            fs::remove_file(path).unwrap();
        }
        move_git_away(&sor);

        let out = sor_command(&sor, &["verify"]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(
            err.contains(&format!("verification failed at operation {position}:")),
            "{err}"
        );
        assert!(
            err.contains(&format!("missing object {}", commit_id.render())),
            "{err}"
        );
    }
}

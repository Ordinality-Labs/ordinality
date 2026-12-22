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

    use crate::cli_git_colocate::{ok, ord_command};
    use crate::common::OrdHarness;
    use crate::git_common::git;

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn mixed_git_history(ord: &OrdHarness) {
        ok(ord_command(ord, &["init"]));
        fs::write(ord.work().join("exported.txt"), b"exported\n").unwrap();
        ok(ord_command(ord, &["save", "-m", "exported save"]));
        fs::write(ord.work().join("imported.txt"), b"imported\n").unwrap();
        let add = git(ord, ["add", "imported.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(ord, ["commit", "-q", "-m", "observed git commit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(ord_command(ord, &["git", "sync"]));
    }

    fn move_git_away(ord: &OrdHarness) {
        fs::rename(ord.work().join(".git"), ord.dir().join("git-away")).unwrap();
    }

    fn observed_commit(ord: &OrdHarness) -> (usize, ObjectId) {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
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
        let ord = OrdHarness::new("git-verify-offline-pass");
        mixed_git_history(&ord);
        let online = ok(ord_command(&ord, &["verify"]));
        assert!(stdout(&online).starts_with("verified "), "{online:?}");

        move_git_away(&ord);
        let offline = ok(ord_command(&ord, &["verify"]));
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
        assert_eq!(stdout(&online), stdout(&offline));
    }

    #[test]
    fn verify_without_git_fails_at_the_first_operation_naming_a_missing_bridge_object() {
        let ord = OrdHarness::new("git-verify-missing-object");
        mixed_git_history(&ord);
        let (position, commit_id) = observed_commit(&ord);
        {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let path = repo.store().object_path(&commit_id);
            assert!(path.is_file(), "{path:?}");
            fs::remove_file(path).unwrap();
        }
        move_git_away(&ord);

        let out = ord_command(&ord, &["verify"]).output().unwrap();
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

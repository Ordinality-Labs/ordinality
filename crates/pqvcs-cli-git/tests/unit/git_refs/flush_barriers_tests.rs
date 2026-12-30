use super::{
    commit_file, file_sync_log, find_git, git_ok, init_scratch, test_config, transaction,
    ObjectFormat, RefStorage, RefUpdate,
};
#[cfg(all(debug_assertions, unix))]
use super::{fs, CliError};

#[cfg(all(debug_assertions, unix))]
#[test]
fn flush_barriers_propagates_phase1_error_with_path_and_skips_phase2() {
    use pqvcs_cli_git::git::refs::barriers::{barrier_event_log, BarrierEvent};
    use pqvcs_cli_git::git::refs::flush_barriers;
    use std::os::unix::fs::PermissionsExt;

    let scratch = init_scratch("flush-barriers-phase1-err");
    let first = commit_file(&scratch, "x", "first");
    let hex_id = hex::encode(first.bytes());
    let ref_names: Vec<String> = (0..6usize)
        .map(|i| {
            let name = format!("refs/heads/err{i}");
            git_ok(&scratch, &["update-ref", &name, &hex_id]);
            name
        })
        .collect();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let bad_path = scratch.git_dir().join("refs/heads/err3");
    let orig_mode = fs::metadata(&bad_path).unwrap().permissions().mode();
    fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o444)).unwrap();

    #[cfg(target_os = "linux")]
    pqvcs_cli_git::git::refs::barriers::syncfs_hook::fail_with_errno(
        rustix::io::Errno::NOSYS.raw_os_error(),
    );
    barrier_event_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();

    let result = flush_barriers(&cfg, &git, ref_names.iter().map(String::as_bytes), false);
    fs::set_permissions(&bad_path, fs::Permissions::from_mode(orig_mode)).unwrap();
    #[cfg(target_os = "linux")]
    pqvcs_cli_git::git::refs::barriers::syncfs_hook::reset();

    if let Err(err) = result {
        assert!(matches!(&err, CliError::Io { path, .. } if path == &bad_path));
        assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
        assert!(!barrier_event_log::take()
            .iter()
            .any(|e| matches!(e, BarrierEvent::DirFlush(_))));
    }
}

#[test]
fn flush_barriers_multi_ref_batch_preserves_packed_refs_snapshot_skipping() {
    let scratch = init_scratch("flush-packed-refs-multi-batch");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    for i in 0..6usize {
        git_ok(
            &scratch,
            &["branch", &format!("b{i}"), &hex::encode(second.bytes())],
        );
    }
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_path = scratch.git_dir().join("packed-refs");
    assert!(packed_path.is_file());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let updates: Vec<RefUpdate> = (0..6usize)
        .map(|i| RefUpdate {
            name: format!("refs/heads/b{i}").into_bytes(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        })
        .collect();

    file_sync_log::take();
    transaction(&cfg, &git, &updates, None, "multi-ref pure update").unwrap();
    let synced = file_sync_log::take();
    for i in 0..6usize {
        assert!(synced.contains(&scratch.git_dir().join(format!("refs/heads/b{i}"))));
    }
    assert!(!synced.contains(&packed_path));
}

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

use super::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-loose-writer-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn loose_path(objects: &Path, id: &GitId) -> PathBuf {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at(2);
    objects.join(shard).join(name)
}

fn count_temp_files(objects: &Path) -> usize {
    let Ok(shards) = fs::read_dir(objects) else {
        return 0;
    };
    let mut count = 0usize;
    for shard in shards.flatten() {
        let Ok(entries) = fs::read_dir(shard.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("tmp_obj_"))
            {
                count += 1;
            }
        }
    }
    count
}

#[test]
fn staged_objects_are_readable_before_flush_and_cleaned_up_on_drop() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let body = b"staged loose blob payload\n".repeat(32);
    let id = writer.write(GitObjectType::Blob, &body).unwrap();

    // Not yet published at the final shard path.
    assert!(!loose_path(&objects, &id).exists());
    assert_eq!(count_temp_files(&objects), 1);

    // Recognized and readable from the staging area before flush.
    assert_eq!(writer.staged_type(&id), Some(GitObjectType::Blob));
    assert_eq!(
        writer.read_staged(&id).unwrap(),
        Some((GitObjectType::Blob, body))
    );

    // Dropping without flush removes all uncommitted temporary files.
    drop(writer);
    assert!(!loose_path(&objects, &id).exists());
    assert_eq!(count_temp_files(&objects), 0);
}

#[test]
fn staged_object_deduplication_writes_once_per_batch() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let body = b"duplicate blob payload".repeat(16);
    let first = writer.write(GitObjectType::Blob, &body).unwrap();
    for _ in 0..5 {
        let again = writer.write(GitObjectType::Blob, &body).unwrap();
        assert_eq!(again, first);
    }

    // Only a single temporary file is staged despite 6 write calls.
    assert_eq!(count_temp_files(&objects), 1);

    #[cfg(target_os = "linux")]
    {
        sync_data_hook::reset();
        syncfs_hook::reset();
        let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    }

    writer.flush().unwrap();

    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            sync_data_hook::take_count(),
            1,
            "deduplicated batch of 1 unique object should use 1 sync_data"
        );
        assert_eq!(
            syncfs_hook::take_count(),
            0,
            "deduplicated batch below threshold should not call syncfs"
        );
    }

    assert!(loose_path(&objects, &first).exists());
    assert_eq!(count_temp_files(&objects), 0);
    assert_eq!(writer.staged_type(&first), None);
}

#[test]
fn deflate_compresses_compressible_payloads_significantly() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha256);

    let body = b"compressible line of source code for git loose object\n".repeat(100);
    let id = writer.write(GitObjectType::Blob, &body).unwrap();
    writer.flush().unwrap();

    let raw = fs::read(loose_path(&objects, &id)).unwrap();
    assert!(
        raw.len() * 10 < body.len(),
        "expected >10x compression on repetitive text, got {} vs {} bytes",
        raw.len(),
        body.len()
    );
    // Valid RFC 1950 zlib header (deflate method 8, 32K window).
    assert_eq!(raw[0], 0x78);
}

#[cfg(target_os = "linux")]
#[test]
fn small_batch_uses_targeted_sync_data_and_deepest_first_dir_flush() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let mut ids = Vec::new();
    for i in 0..3u8 {
        let body = format!("small batch object {i}\n").into_bytes();
        ids.push(writer.write(GitObjectType::Blob, &body).unwrap());
    }
    assert_eq!(count_temp_files(&objects), 3);

    sync_data_hook::reset();
    syncfs_hook::reset();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    writer.flush().unwrap();

    assert_eq!(sync_data_hook::take_count(), 3);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(count_temp_files(&objects), 0);

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let objects_pos = flushed
        .iter()
        .position(|p| p == &objects)
        .expect("objects dir must be flushed");
    let parent_pos = flushed
        .iter()
        .position(|p| p == &scratch.0)
        .expect("objects parent dir must be flushed");
    assert!(
        objects_pos < parent_pos,
        "created parent dirs must be flushed deepest-first: {flushed:?}"
    );
    for id in &ids {
        let path = loose_path(&objects, id);
        assert!(path.exists());
        let shard = path.parent().unwrap().to_path_buf();
        assert!(flushed.contains(&shard), "shard {shard:?} not flushed");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn large_batch_uses_two_phase_syncfs_without_per_shard_fsync() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha256);

    let mut ids = Vec::new();
    for i in 0..8u8 {
        let body = format!("large batch object {i}\n").into_bytes();
        ids.push(writer.write(GitObjectType::Blob, &body).unwrap());
    }
    assert_eq!(count_temp_files(&objects), 8);
    for id in &ids {
        assert!(!loose_path(&objects, id).exists());
    }

    sync_data_hook::reset();
    syncfs_hook::reset();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    writer.flush().unwrap();

    assert_eq!(sync_data_hook::take_count(), 0);
    assert_eq!(syncfs_hook::take_count(), 2);
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "large batch syncfs must not issue per-shard flush_dir calls"
    );
    assert_eq!(count_temp_files(&objects), 0);
    for id in &ids {
        assert!(loose_path(&objects, id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn failed_small_batch_sync_data_preserves_state_for_retry_and_cleans_on_drop() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let id1 = writer.write(GitObjectType::Blob, b"first").unwrap();
    let id2 = writer.write(GitObjectType::Blob, b"second").unwrap();

    sync_data_hook::fail_on_call(1);
    let err = writer.flush().unwrap_err();
    assert!(matches!(err, CliError::Io { .. }));

    // Neither object may be published when phase 1 sync_data fails.
    assert!(!loose_path(&objects, &id1).exists());
    assert!(!loose_path(&objects, &id2).exists());
    assert_eq!(count_temp_files(&objects), 2);

    // Dropping without retry cleans up both temporary staging files.
    drop(writer);
    assert_eq!(count_temp_files(&objects), 0);

    // Now test retry after a phase-1 sync_data failure succeeds.
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let id3 = writer.write(GitObjectType::Blob, b"third").unwrap();
    sync_data_hook::fail_on_call(0);
    assert!(writer.flush().is_err());
    assert!(!loose_path(&objects, &id3).exists());

    sync_data_hook::reset();
    writer.flush().unwrap();
    assert!(loose_path(&objects, &id3).exists());
    assert_eq!(count_temp_files(&objects), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn failed_large_batch_syncfs_preserves_durability_invariant_and_supports_retry() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");

    // Failure on phase-1 syncfs: nothing published, drop cleans up temp files.
    {
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let ids: Vec<_> = (0..4u8)
            .map(|i| {
                writer
                    .write(GitObjectType::Blob, format!("p1-fail-{i}").as_bytes())
                    .unwrap()
            })
            .collect();
        syncfs_hook::fail_on_call(0);
        assert!(writer.flush().is_err());
        for id in &ids {
            assert!(
                !loose_path(&objects, id).exists(),
                "must not publish before phase-1 syncfs succeeds"
            );
        }
        assert_eq!(count_temp_files(&objects), 4);
    }
    assert_eq!(count_temp_files(&objects), 0);

    // Failure on phase-2 syncfs: retry completes the second syncfs barrier.
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let ids: Vec<_> = (0..4u8)
        .map(|i| {
            writer
                .write(GitObjectType::Blob, format!("p2-fail-{i}").as_bytes())
                .unwrap()
        })
        .collect();
    syncfs_hook::fail_on_call(1);
    assert!(writer.flush().is_err());
    for id in &ids {
        assert!(loose_path(&objects, id).exists());
    }
    assert_eq!(count_temp_files(&objects), 0);

    syncfs_hook::reset();
    writer.flush().unwrap();
    assert_eq!(
        syncfs_hook::take_count(),
        1,
        "retry after phase-2 failure must complete the post-publish syncfs"
    );
}

#[test]
fn pre_existing_object_is_never_overwritten_and_existing_dir_is_flushed() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let body = b"immutable loose object";
    let id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body);
    let target = loose_path(&objects, &id);
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"sentinel").unwrap();

    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    assert_eq!(writer.write(GitObjectType::Blob, body).unwrap(), id);
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    writer.flush().unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"sentinel");
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(flushed.contains(&target.parent().unwrap().to_path_buf()));
}

#[test]
fn bounded_parallel_executes_all_items_and_propagates_errors() {
    let items: Vec<usize> = (0..32).collect();
    let seen = std::sync::atomic::AtomicUsize::new(0);
    run_bounded_parallel(&items, |_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), items.len());

    let err = run_bounded_parallel(&items, |&value| {
        if value == 5 {
            Err(CliError::io(Path::new("."), io::Error::other("injected")))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(matches!(err, CliError::Io { .. }));
}

#[cfg(target_os = "linux")]
#[test]
fn loose_writer_falls_back_when_syncfs_returns_enosys_or_eperm() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

        let count = LINUX_SYNCFS_THRESHOLD;
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let body = format!("fallback-{errno}-{i}");
            ids.push(writer.write(GitObjectType::Blob, body.as_bytes()).unwrap());
        }

        let _ = pqvcs_cli_core::repo::dir_flush_log::take();
        sync_data_hook::reset();
        syncfs_hook::fail_with_errno(errno);

        writer.flush().unwrap();

        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), count);
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        assert!(
            flushed.contains(&objects),
            "fallback must flush touched directories"
        );
        assert_eq!(count_temp_files(&objects), 0);
        for id in &ids {
            assert!(loose_path(&objects, id).is_file());
        }
    }
}

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::objects::loose::run_bounded_parallel;
#[cfg(target_os = "linux")]
use pqvcs_cli_git::git::objects::loose::{sync_data_hook, syncfs_hook, LINUX_SYNCFS_THRESHOLD};
use pqvcs_cli_git::git::objects::zlib::{
    adler32_update, decode_loose_zlib_bytes, read_loose_zlib, write_stored_zlib_unbuffered,
    write_stored_zlib_with_buf, StoredZlibWriter, ADLER_MODULUS, ADLER_NMAX,
    MAX_LOOSE_INFLATE_COMPRESSED_BYTES, ZLIB_BUFFER_CAP,
};
use pqvcs_cli_git::git::objects::{
    commit_body, read_cat_file_header, read_cat_file_response, tree_body, GitTreeEntry,
    LooseWriter, NewCommit, CAT_FILE_HEADER_LIMIT, CAT_FILE_OBJECT_LIMIT,
};
use pqvcs_kernel::chunk::{store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{git_object_id, parse_commit_body, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::MemoryStore;

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-objects-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

struct Scratch(PathBuf);

fn reference_adler32(data: &[u8]) -> u32 {
    let mut first = 1u32;
    let mut second = 0u32;
    for &byte in data {
        first = first
            .wrapping_add(u32::from(byte))
            .wrapping_rem(ADLER_MODULUS);
        second = second.wrapping_add(first).wrapping_rem(ADLER_MODULUS);
    }
    (second << 16) | first
}

#[test]
fn cat_file_rejects_malformed_and_truncated_output() {
    let id = "1234567890abcdef1234567890abcdef12345678";
    for output in [
        String::new(),
        "x".repeat(CAT_FILE_HEADER_LIMIT),
        format!("{id} missing"),
        format!("{id}\n"),
        format!("{id} missing extra\n"),
        format!("{} missing\n", "0".repeat(id.len())),
        format!("{id} unknown 0\n\n"),
        format!("{id} blob +1\nx\n"),
        format!("{id} blob 1 extra\nx\n"),
        format!("{id} blob 18446744073709551616\n"),
        format!("{id} blob 5\nhi\n"),
        format!("{id} blob 2\nhi"),
        format!("{id} blob 1\nhi\n"),
    ] {
        assert!(
            matches!(
                read_cat_file_response(&mut output.as_bytes(), id.as_bytes()),
                Err(CliError::GitData(_))
            ),
            "accepted {output:?}"
        );
    }

    let oversized = format!("{id} blob {}\nbody", CAT_FILE_OBJECT_LIMIT + 1);
    let mut input = oversized.as_bytes();
    assert!(matches!(
        read_cat_file_response(&mut input, id.as_bytes()),
        Err(CliError::GitData(
            "invalid or oversized cat-file object size"
        ))
    ));
    assert_eq!(input, b"body");
}

#[test]
fn cat_file_header_enforces_exact_boundary_limits_and_alignment() {
    let max_body = vec![b'a'; CAT_FILE_HEADER_LIMIT - 1];
    let mut at_limit = max_body.clone();
    at_limit.push(b'\n');
    at_limit.extend_from_slice(b"next");
    let mut input = at_limit.as_slice();
    assert_eq!(read_cat_file_header(&mut input).unwrap(), max_body);
    assert_eq!(input, b"next");

    let exact_limit_no_nl = vec![b'b'; CAT_FILE_HEADER_LIMIT];
    let mut input = exact_limit_no_nl.as_slice();
    assert!(matches!(
        read_cat_file_header(&mut input),
        Err(CliError::GitData("cat-file header exceeds size limit"))
    ));

    let mut over_limit_with_nl = vec![b'c'; CAT_FILE_HEADER_LIMIT];
    over_limit_with_nl.push(b'\n');
    let mut input = over_limit_with_nl.as_slice();
    assert!(matches!(
        read_cat_file_header(&mut input),
        Err(CliError::GitData("cat-file header exceeds size limit"))
    ));

    for truncated in [
        Vec::new(),
        b"truncated".to_vec(),
        vec![b'd'; CAT_FILE_HEADER_LIMIT - 1],
    ] {
        let mut input = truncated.as_slice();
        assert!(
            matches!(
                read_cat_file_header(&mut input),
                Err(CliError::GitData("incomplete cat-file header"))
            ),
            "unexpected result for truncated header of len {}",
            truncated.len()
        );
    }
}

#[test]
fn cat_file_does_not_consume_the_next_response() {
    let id = "1234567890abcdef1234567890abcdef12345678";
    let next = format!("{id} missing\n");
    let mut output = format!("{id} tag 3\n").into_bytes();
    output.extend_from_slice(b"\0\n\xff\n");
    output.extend_from_slice(next.as_bytes());
    let mut input = output.as_slice();
    assert_eq!(
        read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
        Some((GitObjectType::Tag, b"\0\n\xff".to_vec()))
    );
    assert_eq!(input, next.as_bytes());
    assert_eq!(
        read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
        None
    );
    assert!(input.is_empty());
}

#[test]
fn loose_object_directory_entries_are_flushed_in_one_batch() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let body = b"batched object";
    writer.write(GitObjectType::Blob, body).unwrap();
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "object publication must defer its directory barrier"
    );

    writer.flush().unwrap();

    let hex = hex::encode(git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body).bytes());
    let shard = objects.join(&hex[..2]);
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushed.contains(&objects),
        "new shard entry was not flushed in {flushed:?}"
    );
    assert!(
        flushed.contains(&shard),
        "object entry was not flushed in {flushed:?}"
    );
}

#[test]
fn cat_file_response_presizes_body_buffer() {
    let id = "1234567890abcdef1234567890abcdef12345678";

    let empty_payload = format!("{id} blob 0\n\n");
    let mut empty_input = empty_payload.as_bytes();
    let (ty, empty_body) = read_cat_file_response(&mut empty_input, id.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(ty, GitObjectType::Blob);
    assert!(empty_body.is_empty());
    assert!(empty_input.is_empty());

    let data = vec![b'z'; 65_536];
    let mut payload = format!("{id} blob {}\n", data.len()).into_bytes();
    payload.extend_from_slice(&data);
    payload.push(b'\n');
    let mut input = payload.as_slice();
    let (ty, body) = read_cat_file_response(&mut input, id.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(ty, GitObjectType::Blob);
    assert_eq!(body, data);
    assert!(body.capacity() >= data.len());
    assert!(input.is_empty());
}

fn loose_path(objects: &Path, id: &GitId) -> PathBuf {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at(2);
    objects.join(shard).join(name)
}

fn collect_temp_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(collect_temp_files(&path));
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("tmp_obj_"))
        {
            found.push(path);
        }
    }
    found
}

#[test]
fn loose_writer_drop_cleans_up_uncommitted_temp_files() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let ids: Vec<GitId> = {
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let ids: Vec<GitId> = (0..6u32)
            .map(|i| {
                writer
                    .write(GitObjectType::Blob, format!("unflushed-{i}").as_bytes())
                    .unwrap()
            })
            .collect();
        assert_eq!(collect_temp_files(&objects).len(), 6);
        ids
    };

    assert!(
        collect_temp_files(&objects).is_empty(),
        "Drop must remove uncommitted tmp_obj_* files"
    );
    for id in &ids {
        assert!(!loose_path(&objects, id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn loose_writer_large_batch_uses_two_phase_syncfs() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    pqvcs_cli_core::repo::dir_flush_log::take();
    sync_data_hook::reset();
    syncfs_hook::reset();

    let count = LINUX_SYNCFS_THRESHOLD + 2;
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let body = format!("large-batch-object-{i}");
        ids.push(writer.write(GitObjectType::Blob, body.as_bytes()).unwrap());
    }

    assert!(
        writer.all_staged_handles_released(),
        "large batches must release retained file handles once threshold is reached"
    );

    writer.flush().unwrap();

    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
    assert!(collect_temp_files(&objects).is_empty());
    for id in &ids {
        assert!(loose_path(&objects, id).is_file());
    }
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

        let count = LINUX_SYNCFS_THRESHOLD + 8;
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let body = format!("fallback-{errno}-{i}");
            ids.push(writer.write(GitObjectType::Blob, body.as_bytes()).unwrap());
        }

        pqvcs_cli_core::repo::dir_flush_log::take();
        sync_data_hook::reset();
        syncfs_hook::fail_with_errno(errno);

        writer.flush().unwrap();

        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), count);
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        assert!(
            flushed.contains(&objects),
            "fallback must flush created parent objects dir: {flushed:?}"
        );
        assert!(collect_temp_files(&objects).is_empty());
        for id in &ids {
            let path = loose_path(&objects, id);
            assert!(path.is_file());
            let shard = path.parent().unwrap().to_path_buf();
            assert!(
                flushed.contains(&shard),
                "fallback must flush touched shard dir {shard:?} in {flushed:?}"
            );
        }
    }
}

#[test]
fn loose_writer_handles_duplicate_objects_in_batch_and_on_disk() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let body = b"duplicate blob body";

    let first = writer.write(GitObjectType::Blob, body).unwrap();
    let second = writer.write(GitObjectType::Blob, body).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        collect_temp_files(&objects).len(),
        1,
        "in-batch duplicate must not create a second temp file"
    );

    writer.flush().unwrap();
    let path = loose_path(&objects, &first);
    assert!(path.is_file());
    assert!(collect_temp_files(&objects).is_empty());
    let valid_bytes = fs::read(&path).unwrap();

    // A subsequent write of the same valid object must skip staging and preserve it.
    let third = writer.write(GitObjectType::Blob, body).unwrap();
    assert_eq!(third, first);
    assert!(collect_temp_files(&objects).is_empty());
    writer.flush().unwrap();
    assert_eq!(fs::read(&path).unwrap(), valid_bytes);
}

#[test]
fn loose_writer_replaces_zero_length_and_corrupt_colliding_objects_and_preserves_valid() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    // 1. Zero-length colliding loose file is atomically replaced on retry.
    let zero_body = b"recovered from zero-length crash file";
    let zero_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, zero_body);
    let zero_path = loose_path(&objects, &zero_id);
    fs::create_dir_all(zero_path.parent().unwrap()).unwrap();
    fs::write(&zero_path, b"").unwrap();

    assert_eq!(
        writer.write(GitObjectType::Blob, zero_body).unwrap(),
        zero_id
    );
    assert_eq!(collect_temp_files(&objects).len(), 1);
    writer.flush().unwrap();
    assert!(collect_temp_files(&objects).is_empty());
    assert_eq!(
        read_loose_zlib(&zero_path).unwrap(),
        (GitObjectType::Blob, zero_body.to_vec())
    );

    // 2. Corrupt garbage colliding loose file is atomically replaced on retry.
    let garbage_body = b"recovered from corrupt garbage bytes";
    let garbage_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, garbage_body);
    let garbage_path = loose_path(&objects, &garbage_id);
    fs::create_dir_all(garbage_path.parent().unwrap()).unwrap();
    fs::write(&garbage_path, b"not valid zlib data").unwrap();

    assert_eq!(
        writer.write(GitObjectType::Blob, garbage_body).unwrap(),
        garbage_id
    );
    assert_eq!(collect_temp_files(&objects).len(), 1);
    writer.flush().unwrap();
    assert!(collect_temp_files(&objects).is_empty());
    assert_eq!(
        read_loose_zlib(&garbage_path).unwrap(),
        (GitObjectType::Blob, garbage_body.to_vec())
    );

    // 3. Valid zlib stream with wrong object ID is treated as corrupt and replaced.
    let mismatch_body = b"expected blob payload";
    let mismatch_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, mismatch_body);
    let mismatch_path = loose_path(&objects, &mismatch_id);
    fs::create_dir_all(mismatch_path.parent().unwrap()).unwrap();
    let mut wrong_zlib = Vec::new();
    write_stored_zlib_unbuffered(&mut wrong_zlib, b"blob 5\0", b"wrong").unwrap();
    fs::write(&mismatch_path, &wrong_zlib).unwrap();

    assert_eq!(
        writer.write(GitObjectType::Blob, mismatch_body).unwrap(),
        mismatch_id
    );
    assert_eq!(collect_temp_files(&objects).len(), 1);
    writer.flush().unwrap();
    assert!(collect_temp_files(&objects).is_empty());
    assert_eq!(
        read_loose_zlib(&mismatch_path).unwrap(),
        (GitObjectType::Blob, mismatch_body.to_vec())
    );

    // 4. Existing loose file larger than MAX_LOOSE_INFLATE_COMPRESSED_BYTES is preserved
    //    without treating the in-process inflate size limit as corruption.
    let large_body =
        vec![b'L'; usize::try_from(MAX_LOOSE_INFLATE_COMPRESSED_BYTES).unwrap() + 1024];
    let large_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, &large_body);
    let large_path = loose_path(&objects, &large_id);
    fs::create_dir_all(large_path.parent().unwrap()).unwrap();
    let sentinel_len = usize::try_from(MAX_LOOSE_INFLATE_COMPRESSED_BYTES).unwrap() + 1;
    fs::write(&large_path, vec![0x78u8; sentinel_len]).unwrap();

    assert_eq!(
        writer.write(GitObjectType::Blob, &large_body).unwrap(),
        large_id
    );
    assert!(
        collect_temp_files(&objects).is_empty(),
        "existing loose object above inflate size limit must not be replaced"
    );
    writer.flush().unwrap();
    assert_eq!(
        fs::metadata(&large_path).unwrap().len(),
        u64::try_from(sentinel_len).unwrap()
    );
}

#[test]
fn chunked_adler32_matches_reference_across_boundaries() {
    let sizes = [
        0usize,
        1,
        2,
        ADLER_NMAX - 1,
        ADLER_NMAX,
        ADLER_NMAX + 1,
        ADLER_NMAX * 2,
        ADLER_NMAX * 2 + 7,
        usize::from(u16::MAX),
        usize::from(u16::MAX) + 1,
        150_000,
    ];
    for size in sizes {
        // Worst-case all-0xff bytes to exercise the RFC 1950 NMAX overflow boundary.
        let max_payload = vec![0xffu8; size];
        let (first, second) = adler32_update(1, 0, &max_payload);
        assert_eq!(
            (second << 16) | first,
            reference_adler32(&max_payload),
            "0xff mismatch at len {size}"
        );

        // Non-uniform payload.
        let varied: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
        let (first, second) = adler32_update(1, 0, &varied);
        assert_eq!(
            (second << 16) | first,
            reference_adler32(&varied),
            "varied mismatch at len {size}"
        );
    }
}

#[test]
fn buffered_stored_zlib_uses_single_write_for_small_objects_and_matches_unbuffered() {
    struct CountingWriter {
        writes: usize,
        bytes: Vec<u8>,
    }
    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut scratch = Vec::new();
    for body in [
        Vec::new(),
        b"a".to_vec(),
        vec![0xffu8; ADLER_NMAX],
        vec![b'x'; 16 * 1024],
        (0..140_000usize).map(|i| (i & 0xff) as u8).collect(),
    ] {
        let header = format!("blob {}\0", body.len());
        let mut expected = Vec::new();
        write_stored_zlib_unbuffered(&mut expected, header.as_bytes(), &body).unwrap();

        let mut counting = CountingWriter {
            writes: 0,
            bytes: Vec::new(),
        };
        write_stored_zlib_with_buf(&mut counting, header.as_bytes(), &body, &mut scratch).unwrap();
        assert_eq!(counting.bytes, expected);
        if expected.len() <= ZLIB_BUFFER_CAP {
            assert_eq!(
                counting.writes,
                1,
                "small object of len {} should complete in 1 write",
                body.len()
            );
        }
    }
}

#[test]
fn batched_writer_supports_staged_reads_before_flush_in_both_formats() {
    let large: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), format);

        let small_id = writer.write(GitObjectType::Blob, b"hello staged").unwrap();
        let large_id = writer.write(GitObjectType::Blob, &large).unwrap();
        let tree_bytes = tree_body(&[GitTreeEntry {
            mode: 0o100644,
            name: b"file.txt".to_vec(),
            id: small_id.clone(),
        }])
        .unwrap();
        let tree_id = writer.write(GitObjectType::Tree, &tree_bytes).unwrap();

        // Writing the same object twice while staged is a no-op.
        assert_eq!(
            writer.write(GitObjectType::Blob, b"hello staged").unwrap(),
            small_id
        );

        // Staged objects are not yet published to their final paths.
        assert!(!loose_path(&objects, &small_id).exists());
        assert!(!loose_path(&objects, &large_id).exists());
        assert!(!loose_path(&objects, &tree_id).exists());

        // Read-your-own-writes works before flush.
        assert_eq!(writer.contains_staged(&small_id), Some(GitObjectType::Blob));
        assert_eq!(writer.contains_staged(&tree_id), Some(GitObjectType::Tree));
        assert_eq!(
            writer.read_staged(&small_id).unwrap(),
            Some((GitObjectType::Blob, b"hello staged".to_vec()))
        );
        assert_eq!(
            writer.read_staged(&large_id).unwrap(),
            Some((GitObjectType::Blob, large.clone()))
        );
        assert_eq!(
            writer.read_staged(&tree_id).unwrap(),
            Some((GitObjectType::Tree, tree_bytes.clone()))
        );

        writer.flush().unwrap();

        // After flush, objects are published and no temp files remain.
        assert!(loose_path(&objects, &small_id).exists());
        assert!(loose_path(&objects, &large_id).exists());
        assert!(loose_path(&objects, &tree_id).exists());
        assert!(collect_temp_files(&objects).is_empty());
        assert_eq!(writer.contains_staged(&small_id), None);
        assert_eq!(writer.read_staged(&small_id).unwrap(), None);
    }
}

#[test]
fn batched_writer_already_exists_during_hard_link_is_idempotent() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let body = b"concurrent object";
    let id = writer.write(GitObjectType::Blob, body).unwrap();
    let target = loose_path(&objects, &id);
    assert!(!target.exists());

    // Simulate a concurrent writer publishing the final path before flush().
    fs::write(&target, b"existing-sentinel").unwrap();

    writer.flush().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"existing-sentinel");
    assert!(collect_temp_files(&objects).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_phase1_sync_failure_prevents_publication_below_and_at_threshold() {
    // Below threshold: sync_data failure on staged file prevents publishing any file.
    {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let below_count = LINUX_SYNCFS_THRESHOLD - 1;
        let ids: Vec<GitId> = (0..below_count)
            .map(|i| {
                writer
                    .write(GitObjectType::Blob, format!("below-{i}").as_bytes())
                    .unwrap()
            })
            .collect();

        sync_data_hook::fail_on_call(below_count.saturating_sub(1));
        let err = writer.flush().unwrap_err();
        assert!(matches!(err, CliError::Io { .. }));
        sync_data_hook::reset();

        for id in &ids {
            assert!(!loose_path(&objects, id).exists());
        }
        assert!(collect_temp_files(&objects).is_empty());
    }

    // At/above threshold: single post-publish syncfs failure returns Io error
    // and leaves no temp files behind.
    {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        for i in 0..LINUX_SYNCFS_THRESHOLD {
            writer
                .write(GitObjectType::Blob, format!("above-{i}").as_bytes())
                .unwrap();
        }

        sync_data_hook::reset();
        syncfs_hook::fail_on_call(0);
        let err = writer.flush().unwrap_err();
        assert!(matches!(err, CliError::Io { .. }));
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(collect_temp_files(&objects).is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_batched_flush_uses_sync_data_below_threshold_and_two_syncfs_at_threshold() {
    // Below threshold: uses sync_data, 0 syncfs calls.
    {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let count = LINUX_SYNCFS_THRESHOLD - 1;
        for i in 0..count {
            writer
                .write(GitObjectType::Blob, format!("small-batch-{i}").as_bytes())
                .unwrap();
        }
        sync_data_hook::reset();
        syncfs_hook::reset();
        writer.flush().unwrap();
        assert_eq!(sync_data_hook::take_count(), count);
        assert_eq!(syncfs_hook::take_count(), 0);
        assert!(collect_temp_files(&objects).is_empty());
    }

    // At/above threshold: uses 1 post-publish syncfs call and 0 sync_data calls.
    {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        for i in 0..(LINUX_SYNCFS_THRESHOLD + 4) {
            writer
                .write(GitObjectType::Blob, format!("large-batch-{i}").as_bytes())
                .unwrap();
        }
        sync_data_hook::reset();
        syncfs_hook::reset();
        writer.flush().unwrap();
        assert_eq!(sync_data_hook::take_count(), 0);
        assert_eq!(syncfs_hook::take_count(), 1);
        assert!(collect_temp_files(&objects).is_empty());
    }
}

#[test]
fn run_bounded_parallel_processes_all_items_and_propagates_errors() {
    let items: Vec<usize> = (0..32).collect();
    let sum = AtomicUsize::new(0);
    run_bounded_parallel(&items, |&n| -> Result<(), &'static str> {
        sum.fetch_add(n, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(sum.load(Ordering::Relaxed), (0..32).sum::<usize>());

    let err = run_bounded_parallel(&items, |&n| -> Result<(), usize> {
        if n == 7 {
            return Err(7);
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err, 7);
}

#[test]
fn commit_body_detects_crlf_and_mixed_trailer_paragraph_breaks() {
    let format = ObjectFormat::Sha256;
    let tree = git_object_id(format, GitObjectType::Tree, b"");
    let signer = KeyId::from_slice(&[0x12; 48]).unwrap();
    let signer_hex = hex::encode(signer.as_bytes());
    let run = vec![0xab; 16];
    let run_hex = hex::encode(&run);

    let make = |message: &[u8], ord_signer: Option<KeyId>, ord_agent_run: Option<Vec<u8>>| {
        let body = commit_body(&NewCommit {
            tree: tree.clone(),
            parents: Vec::new(),
            name: b"Ord Test".to_vec(),
            email: b"test@ord.invalid".to_vec(),
            time_ms: 1_700_000_000_000,
            change_id: ChangeId([0xab; 16]),
            message: message.to_vec(),
            ord_signer,
            ord_agent_run,
        })
        .unwrap();
        parse_commit_body(format, &body).unwrap().message.to_vec()
    };

    // CRLF message with existing trailer block appends directly without extra blank line.
    assert_eq!(
        make(
            b"Add feature\r\n\r\nSigned-off-by: Alice <a@example.com>\r\n",
            Some(signer),
            None
        ),
        format!(
            "Add feature\r\n\r\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n"
        )
        .into_bytes()
    );
    // CRLF message with all provenance trailers already present is preserved byte-for-byte.
    let already_crlf =
        format!("Agent edit\r\n\r\nOrd-Signer: {signer_hex}\r\nOrd-Agent-Run: {run_hex}\r\n");
    assert_eq!(
        make(already_crlf.as_bytes(), Some(signer), Some(run.clone())),
        already_crlf.into_bytes()
    );
    // CRLF message with one existing provenance trailer appends only the missing trailer.
    let partial_crlf = format!("Agent edit\r\n\r\nOrd-Signer: {signer_hex}\r\n");
    assert_eq!(
        make(partial_crlf.as_bytes(), Some(signer), Some(run.clone())),
        format!("Agent edit\r\n\r\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n")
            .into_bytes()
    );
    // Mixed LF/CRLF blank lines before a trailer block are detected as paragraph breaks.
    assert_eq!(
        make(
            b"Add feature\r\n\nSigned-off-by: Alice <a@example.com>\r\n",
            Some(signer),
            None
        ),
        format!(
            "Add feature\r\n\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n"
        )
        .into_bytes()
    );
    assert_eq!(
        make(
            b"Add feature\n\r\nSigned-off-by: Alice <a@example.com>\n",
            Some(signer),
            None
        ),
        format!(
            "Add feature\n\r\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n"
        )
        .into_bytes()
    );
    // Multiple consecutive CRLF blank lines before a trailer block are handled.
    assert_eq!(
        make(
            b"Add feature\r\n\r\n\r\nSigned-off-by: Alice <a@example.com>\r\n",
            Some(signer),
            None
        ),
        format!(
            "Add feature\r\n\r\n\r\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n"
        )
        .into_bytes()
    );
    // Single-paragraph trailer-only message with CRLF endings appends without extra blank line.
    assert_eq!(
        make(
            format!("Signed-off-by: Alice <a@example.com>\r\nOrd-Signer: {signer_hex}\r\n")
                .as_bytes(),
            Some(signer),
            Some(run)
        ),
        format!(
            "Signed-off-by: Alice <a@example.com>\r\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n"
        )
        .into_bytes()
    );
    // When provenance trailers are disabled, CRLF message is preserved byte-for-byte.
    let disabled_crlf = b"Add feature\r\n\r\nSigned-off-by: Alice <a@example.com>\r\n";
    assert_eq!(make(disabled_crlf, None, None), disabled_crlf.to_vec());
}

#[test]
fn stored_zlib_writer_handles_empty_boundary_and_multiblock_streams() {
    let header_for = |len: usize| format!("blob {len}\0").into_bytes();
    let max_block = usize::from(u16::MAX);
    let exact_one_block_body_len = max_block.saturating_sub(header_for(max_block).len());
    let cases = [
        0usize,
        17,
        exact_one_block_body_len,
        exact_one_block_body_len.saturating_add(1),
        max_block.saturating_mul(2).saturating_add(313),
    ];

    for len in cases {
        let header = header_for(len);
        let body: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i.wrapping_mul(131).wrapping_add(7)) & 0xff).unwrap())
            .collect();
        let mut writer = StoredZlibWriter::new(Vec::new(), &header).unwrap();
        let mut offset = 0usize;
        let step_sizes = [1usize, 13, 4_096, 65_535, 70_000, 509];
        let mut step_idx = 0usize;
        while offset < body.len() {
            let step = step_sizes[step_idx % step_sizes.len()];
            step_idx = step_idx.saturating_add(1);
            let end = offset.saturating_add(step).min(body.len());
            writer.write_all(&body[offset..end]).unwrap();
            offset = end;
        }
        let encoded = writer.finish().unwrap();
        let (ty, decoded) = decode_loose_zlib_bytes(&encoded, usize::MAX).unwrap();
        assert_eq!(ty, GitObjectType::Blob, "type mismatch for len {len}");
        assert_eq!(decoded, body, "decoded payload mismatch for len {len}");
    }
}

fn count_temp_files(root: &Path) -> usize {
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count = count.saturating_add(count_temp_files(&path));
        } else if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("tmp_obj_"))
        {
            count = count.saturating_add(1);
        }
    }
    count
}

#[test]
fn loose_writer_streams_multichunk_manifest_dedups_and_cleans_up_on_io_error() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payload_len = usize::try_from(CHUNK_THRESHOLD)
        .unwrap()
        .saturating_add(256 * 1024);
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(i >> 8)) & 0xff).unwrap())
        .collect();
    let manifest_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &payload,
        &ChunkerParams::default(),
    )
    .unwrap();

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let scratch = Scratch::new();
        let objects_dir = scratch.0.join("objects");
        let writer = LooseWriter::new(objects_dir.clone(), format);

        // 1. Stream multi-chunk FileManifest and verify GitId parity.
        let expected_id = git_object_id(format, GitObjectType::Blob, &payload);
        let streamed_id = writer.write_blob_from_store(&store, &manifest_id).unwrap();
        assert_eq!(streamed_id, expected_id);
        assert_eq!(
            writer.contains_staged(&streamed_id),
            Some(GitObjectType::Blob)
        );
        assert_eq!(count_temp_files(&objects_dir), 1);

        // 2. Deduplication while already staged removes the second temp file.
        let dup_staged_id = writer.write_blob_from_store(&store, &manifest_id).unwrap();
        assert_eq!(dup_staged_id, expected_id);
        assert_eq!(count_temp_files(&objects_dir), 1);

        // 3. Flush publishes the object and leaves zero temp files.
        writer.flush().unwrap();
        assert_eq!(count_temp_files(&objects_dir), 0);

        let hex = hex::encode(streamed_id.bytes());
        let loose_path = objects_dir.join(&hex[..2]).join(&hex[2..]);
        let published_bytes = fs::read(&loose_path).unwrap();
        let (ty, decoded) = decode_loose_zlib_bytes(&published_bytes, usize::MAX).unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert_eq!(decoded, payload);

        // 4. Deduplication when already published on disk does not overwrite or leak temp files.
        let dup_disk_id = writer.write_blob_from_store(&store, &manifest_id).unwrap();
        assert_eq!(dup_disk_id, expected_id);
        assert_eq!(writer.contains_staged(&dup_disk_id), None);
        assert_eq!(count_temp_files(&objects_dir), 0);
        writer.flush().unwrap();

        // 5. I/O failure mid-stream removes the staged temp file.
        let err = writer
            .write_stream(GitObjectType::Blob, 1024, |w| {
                w.write_all(&[0xab; 128])
                    .map_err(|source| CliError::io(&objects_dir, source))?;
                Err(CliError::io(
                    &objects_dir,
                    io::Error::other("injected stream read failure"),
                ))
            })
            .unwrap_err();
        assert!(matches!(err, CliError::Io { .. }));
        assert_eq!(
            count_temp_files(&objects_dir),
            0,
            "temp file leaked after mid-stream I/O error"
        );
    }
}

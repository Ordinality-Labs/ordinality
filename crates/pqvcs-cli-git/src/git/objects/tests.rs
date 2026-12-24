use super::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!("sor-git-objects-{random}"));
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
    pqvcs_cli_core::repo::dir_flush_log::take();
    sync_data_hook::reset();

    let id = writer.write(GitObjectType::Blob, body).unwrap();
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "object publication must defer its directory barrier"
    );
    assert_eq!(
        sync_data_hook::take_count(),
        0,
        "write() must not sync per object"
    );
    assert!(
        !loose_path(&objects, &id).exists(),
        "write() must stage temporary files rather than hard-linking immediately"
    );
    assert_eq!(writer.contains_staged(&id), Some(GitObjectType::Blob));
    assert_eq!(
        writer.read_staged(&id).unwrap(),
        Some((GitObjectType::Blob, body.to_vec()))
    );

    writer.flush().unwrap();

    assert!(loose_path(&objects, &id).is_file());
    assert!(collect_temp_files(&objects).is_empty());
    assert_eq!(sync_data_hook::take_count(), 1);

    let hex = hex::encode(id.bytes());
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

    // Replace with sentinel to prove a subsequent write does not overwrite an existing object.
    fs::write(&path, b"existing sentinel").unwrap();
    let third = writer.write(GitObjectType::Blob, body).unwrap();
    assert_eq!(third, first);
    assert!(collect_temp_files(&objects).is_empty());
    writer.flush().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"existing sentinel");
}

#[test]
fn loose_writer_drop_cleans_up_uncommitted_temp_files() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let ids = {
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let a = writer.write(GitObjectType::Blob, b"unflushed-a").unwrap();
        let b = writer.write(GitObjectType::Blob, b"unflushed-b").unwrap();
        assert_eq!(collect_temp_files(&objects).len(), 2);
        [a, b]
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
        writer
            .state
            .borrow()
            .staged
            .iter()
            .all(|item| item.file.is_none()),
        "large batches must release retained file handles once threshold is reached"
    );

    writer.flush().unwrap();

    assert_eq!(syncfs_hook::take_count(), 2);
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

        let count = LINUX_SYNCFS_THRESHOLD;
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
            "fallback must flush touched directories"
        );
        assert!(collect_temp_files(&objects).is_empty());
        for id in &ids {
            assert!(loose_path(&objects, id).is_file());
        }
    }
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

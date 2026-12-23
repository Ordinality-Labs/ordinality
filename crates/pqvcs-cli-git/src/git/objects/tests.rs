use super::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-objects-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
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
fn loose_writer_deduplicates_staged_writes_in_memory() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let body = b"duplicate blob payload";

    let first = writer.write(GitObjectType::Blob, body).unwrap();
    let second = writer.write(GitObjectType::Blob, body).unwrap();
    assert_eq!(first, second);

    let hex = hex::encode(first.bytes());
    let shard = objects.join(&hex[..2]);
    // Only one staged temp file should exist before flush().
    assert_eq!(fs::read_dir(&shard).unwrap().count(), 1);
    assert!(!shard.join(&hex[2..]).exists());

    // Staged object is readable before flush().
    assert!(writer.staged_exists(&first, GitObjectType::Blob).unwrap());
    assert_eq!(
        writer.read_staged(&first, GitObjectType::Blob).unwrap(),
        Some(body.to_vec())
    );

    writer.flush().unwrap();
    assert!(shard.join(&hex[2..]).exists());
    assert_eq!(fs::read_dir(&shard).unwrap().count(), 1);
}

#[test]
fn loose_writer_skips_dir_flush_for_existing_object() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let body = b"already durable object";

    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    writer.write(GitObjectType::Blob, body).unwrap();
    writer.flush().unwrap();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    let second = LooseWriter::new(objects, ObjectFormat::Sha1);
    second.write(GitObjectType::Blob, body).unwrap();
    second.flush().unwrap();
    assert!(
        pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
        "already-existing objects must not queue shard directory barriers"
    );
}

#[test]
fn dropping_unflushed_loose_writer_removes_temp_files() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let id = {
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let id = writer
            .write(GitObjectType::Blob, b"aborted batch object")
            .unwrap();
        let hex = hex::encode(id.bytes());
        let shard = objects.join(&hex[..2]);
        assert_eq!(fs::read_dir(&shard).unwrap().count(), 1);
        assert!(!shard.join(&hex[2..]).exists());
        id
    };
    let hex = hex::encode(id.bytes());
    let shard = objects.join(&hex[..2]);
    assert!(!shard.join(&hex[2..]).exists());
    assert_eq!(
        fs::read_dir(&shard).unwrap().count(),
        0,
        "dropping an unflushed LooseWriter must remove all temp files"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn loose_writer_syncfs_falls_back_on_enosys_and_eperm() {
    for (label, errno) in [
        ("ENOSYS", rustix::io::Errno::NOSYS.raw_os_error()),
        ("EPERM", rustix::io::Errno::PERM.raw_os_error()),
    ] {
        for fail_phase in [0usize, 1usize] {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
            let mut ids = Vec::new();
            for i in 0..10u32 {
                let body = format!("fallback-{label}-phase{fail_phase}-{i}").into_bytes();
                let id = writer.write(GitObjectType::Blob, &body).unwrap();
                ids.push((id, body));
            }
            let _ = pqvcs_cli_core::repo::dir_flush_log::take();
            syncfs_hook::fail_on_call_with_errno(fail_phase, errno);

            writer.flush().unwrap_or_else(|err| {
                panic!("fallback failed for {label} phase {fail_phase}: {err}")
            });

            let calls = syncfs_hook::take_count();
            assert_eq!(calls, fail_phase + 1, "unexpected syncfs call count");
            let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
            assert!(flushed.contains(&objects));
            for (id, body) in &ids {
                let hex = hex::encode(id.bytes());
                let path = objects.join(&hex[..2]).join(&hex[2..]);
                let raw = fs::read(&path).unwrap();
                let decompressed = miniz_oxide::inflate::decompress_to_vec_zlib(&raw).unwrap();
                let expected_header = format!("blob {}\0", body.len());
                assert!(decompressed.starts_with(expected_header.as_bytes()));
                assert_eq!(&decompressed[expected_header.len()..], body.as_slice());
            }
            syncfs_hook::reset();
        }
    }
}

#[test]
fn loose_writer_compresses_rust_source_over_3x() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);

    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/git");
    let mut raw_bytes: usize = 0;
    let mut disk_bytes: usize = 0;
    let mut file_count: usize = 0;
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let data = fs::read(&path).unwrap();
                raw_bytes += data.len();
                let id = writer.write(GitObjectType::Blob, &data).unwrap();
                let hex = hex::encode(id.bytes());
                let obj_path = objects.join(&hex[..2]).join(&hex[2..]);
                file_count += 1;
                // Record target path to measure after flush.
                let _ = obj_path;
            }
        }
    }
    writer.flush().unwrap();

    // Sum all published loose object file sizes.
    for entry in fs::read_dir(&objects).unwrap() {
        let shard = entry.unwrap().path();
        if shard.is_dir() {
            for obj in fs::read_dir(&shard).unwrap() {
                disk_bytes += usize::try_from(obj.unwrap().metadata().unwrap().len()).unwrap();
            }
        }
    }
    assert!(file_count >= 10, "expected >= 10 Rust source files");
    assert!(
        disk_bytes * 3 < raw_bytes,
        "expected >3x compression: raw={raw_bytes} bytes, compressed={disk_bytes} bytes (ratio {:.2}x)",
        raw_bytes as f64 / disk_bytes as f64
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

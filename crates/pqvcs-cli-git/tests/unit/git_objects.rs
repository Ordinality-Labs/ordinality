use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{git_object_id, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;
use std::fs::{self};
use std::path::PathBuf;

use pqvcs_cli_git::git::objects::*;

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!("sor-git-objects-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

struct Scratch(PathBuf);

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

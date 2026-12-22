use std::process::Command;

use pqvcs_kernel::chunk::{store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::git::parse_commit_body;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{check_object, ObjectKind};
use pqvcs_kernel::store::MemoryStore;

use super::*;
use crate::git::binary::test_support::{isolate_git_env, EnvGuard};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path = std::env::temp_dir().join(format!("sor-git-objects-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let mut command = Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_REPLACE_REF_BASE",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_CONFIG",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_DEFAULT_HASH",
            "GIT_DEFAULT_REF_FORMAT",
            "GIT_TEMPLATE_DIR",
            "ORD_AGENT_KEY",
            "ORD_AGENT_RUN",
        ] {
            command.env_remove(var);
        }
        let output = command
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("XDG_CONFIG_HOME", self.0.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("PQVCS_KEY_DIR", self.0.join("keys"))
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "Sor Test")
            .env("GIT_AUTHOR_EMAIL", "test@ord.invalid")
            .env("GIT_COMMITTER_NAME", "Sor Test")
            .env("GIT_COMMITTER_EMAIL", "test@ord.invalid")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
        output.stdout
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn loose_object_directory_entries_are_flushed_in_one_batch() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
    let body = b"batched object";
    writer.write(GitObjectType::Blob, body).unwrap();
    assert!(
        crate::repo::dir_flush_log::take().is_empty(),
        "object publication must defer its directory barrier"
    );

    writer.flush().unwrap();

    let hex = hex::encode(git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body).bytes());
    let shard = objects.join(&hex[..2]);
    let flushed = crate::repo::dir_flush_log::take();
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
fn large_loose_blob_spans_stored_blocks_and_git_reads_it() {
    let body = (u8::MIN..=u8::MAX).collect::<Vec<_>>().repeat(600);
    for (format, init_flag) in [
        (ObjectFormat::Sha1, "--object-format=sha1"),
        (ObjectFormat::Sha256, "--object-format=sha256"),
    ] {
        let scratch = Scratch::new();
        let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
        let objects = scratch.0.join(".git").join("objects");
        let writer = LooseWriter::new(objects.clone(), format);
        let id = writer.write(GitObjectType::Blob, &body).unwrap();
        let hex = hex::encode(id.bytes());
        assert_eq!(scratch.git(&["cat-file", "blob", &hex]), body);
        let _ = scratch.git(&["fsck", "--strict"]);

        let (shard, name) = hex.split_at(2);
        let dir = objects.join(shard);
        let raw = fs::read(dir.join(name)).unwrap();
        let mut blocks = raw.strip_prefix(&[0x78, 0x01]).unwrap();
        let mut count = 0;
        loop {
            let [flag, len_lo, len_hi, nlen_lo, nlen_hi] = *blocks.first_chunk::<5>().unwrap();
            assert!(flag <= 1);
            let len = u16::from_le_bytes([len_lo, len_hi]);
            assert_eq!(u16::from_le_bytes([nlen_lo, nlen_hi]), !len);
            blocks = &blocks[5 + usize::from(len)..];
            count += 1;
            if flag == 1 {
                break;
            }
        }
        assert!(count >= 3);
        assert_eq!(blocks.len(), 4);
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }
}

#[test]
fn cat_file_reuses_one_batch_for_loose_objects_in_both_formats() {
    let large = (u8::MIN..=u8::MAX).collect::<Vec<_>>().repeat(600);
    for (format, init_flag) in [
        (ObjectFormat::Sha1, "--object-format=sha1"),
        (ObjectFormat::Sha256, "--object-format=sha256"),
    ] {
        let scratch = Scratch::new();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &scratch.0);
        env.remove("ORD_GIT");
        let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
        let writer = LooseWriter::new(scratch.0.join(".git").join("objects"), format);
        let empty_id = writer.write(GitObjectType::Blob, b"").unwrap();
        let large_id = writer.write(GitObjectType::Blob, &large).unwrap();
        let tree = tree_body(&[
            GitTreeEntry {
                mode: 0o100644,
                name: b"empty".to_vec(),
                id: empty_id.clone(),
            },
            GitTreeEntry {
                mode: 0o100644,
                name: b"large".to_vec(),
                id: large_id.clone(),
            },
        ])
        .unwrap();
        let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
        let commit = commit_body(&NewCommit {
            tree: tree_id.clone(),
            parents: Vec::new(),
            name: b"Sor Test".to_vec(),
            email: b"test@ord.invalid".to_vec(),
            time_ms: 1_700_000_000_000,
            change_id: ChangeId([0xab; 16]),
            message: b"batch round trip\n".to_vec(),
            ord_signer: None,
            ord_agent_run: None,
        })
        .unwrap();
        let commit_id = writer.write(GitObjectType::Commit, &commit).unwrap();
        let missing_id = git_object_id(format, GitObjectType::Blob, b"not written");

        let git = Git::find(&scratch.0).unwrap();
        let mut cat_file = CatFile::start(&git).unwrap();
        assert_eq!(
            cat_file.read(&empty_id).unwrap(),
            Some((GitObjectType::Blob, Vec::new()))
        );
        assert_eq!(cat_file.read(&missing_id).unwrap(), None);
        assert_eq!(
            cat_file.read(&commit_id).unwrap(),
            Some((GitObjectType::Commit, commit))
        );
        assert_eq!(
            cat_file.read(&tree_id).unwrap(),
            Some((GitObjectType::Tree, tree))
        );
        let (ty, body) = cat_file.read(&large_id).unwrap().unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert_eq!(body, large);
        assert_eq!(cat_file.read(&missing_id).unwrap(), None);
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

#[cfg(unix)]
#[test]
fn cat_file_reports_truncated_child_body_as_git_data() {
    use crate::git::binary::test_support::fake_git;

    let scratch = Scratch::new();
    let fake = fake_git(
        &scratch.0,
        "git",
        r#"#!/bin/sh
for arg in "$@"; do
if [ "$arg" = version ]; then
    printf 'git version 2.34.0\n'
    exit 0
fi
done
IFS= read -r id || exit 1
printf '%s blob 5\nhi' "$id"
"#,
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let git = Git::find(&scratch.0).unwrap();
    let mut cat_file = CatFile::start(&git).unwrap();
    let id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"hello");
    assert!(matches!(
        cat_file.read(&id),
        Err(CliError::GitData("truncated cat-file object body"))
    ));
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
fn cat_file_check_detects_loose_packed_and_missing_objects() {
    for (format, init_flag) in [
        (ObjectFormat::Sha1, "--object-format=sha1"),
        (ObjectFormat::Sha256, "--object-format=sha256"),
    ] {
        let scratch = Scratch::new();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &scratch.0);
        env.remove("ORD_GIT");
        let _ = scratch.git(&["init", "--quiet", "--template=", init_flag]);
        let objects = scratch.0.join(".git").join("objects");
        let writer = LooseWriter::new(objects.clone(), format);
        let blob_id = writer
            .write(GitObjectType::Blob, b"packed sibling")
            .unwrap();
        let tree = tree_body(&[GitTreeEntry {
            mode: 0o100644,
            name: b"sibling".to_vec(),
            id: blob_id.clone(),
        }])
        .unwrap();
        let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
        let commit = commit_body(&NewCommit {
            tree: tree_id.clone(),
            parents: Vec::new(),
            name: b"Sor Test".to_vec(),
            email: b"test@ord.invalid".to_vec(),
            time_ms: 1_700_000_000_000,
            change_id: ChangeId([0xcd; 16]),
            message: b"pack check\n".to_vec(),
            ord_signer: None,
            ord_agent_run: None,
        })
        .unwrap();
        let commit_id = writer.write(GitObjectType::Commit, &commit).unwrap();
        let missing_id = git_object_id(format, GitObjectType::Blob, b"never written");
        let _ = scratch.git(&[
            "update-ref",
            "refs/heads/main",
            &hex::encode(commit_id.bytes()),
        ]);

        let git = Git::find(&scratch.0).unwrap();
        let mut checker = CatFileCheck::start(&git).unwrap();
        assert_eq!(checker.check(&blob_id).unwrap(), Some(GitObjectType::Blob));
        assert_eq!(checker.check(&tree_id).unwrap(), Some(GitObjectType::Tree));
        assert_eq!(
            checker.check(&commit_id).unwrap(),
            Some(GitObjectType::Commit)
        );
        assert_eq!(checker.check(&missing_id).unwrap(), None);
        drop(checker);

        let _ = scratch.git(&["gc", "--prune=now", "--quiet"]);
        let blob_hex = hex::encode(blob_id.bytes());
        let (shard, name) = blob_hex.split_at(2);
        assert!(
            !objects.join(shard).join(name).exists(),
            "expected git gc to pack loose blob"
        );

        let mut checker = CatFileCheck::start(&git).unwrap();
        assert_eq!(checker.check(&blob_id).unwrap(), Some(GitObjectType::Blob));
        assert_eq!(checker.check(&tree_id).unwrap(), Some(GitObjectType::Tree));
        assert_eq!(
            checker.check(&commit_id).unwrap(),
            Some(GitObjectType::Commit)
        );
        assert_eq!(checker.check(&missing_id).unwrap(), None);
    }
}

#[test]
fn loose_write_never_replaces_an_existing_path() {
    let scratch = Scratch::new();
    let objects = scratch.0.join("objects");
    let format = ObjectFormat::Sha1;
    let body = b"hello";
    let id = git_object_id(format, GitObjectType::Blob, body);
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at(2);
    let dir = objects.join(shard);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, b"already present").unwrap();

    let writer = LooseWriter::new(objects, format);
    assert_eq!(writer.write(GitObjectType::Blob, body).unwrap(), id);
    assert_eq!(fs::read(path).unwrap(), b"already present");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

#[test]
fn tree_order_compares_directories_with_a_trailing_slash() {
    let format = ObjectFormat::Sha1;
    let dir = git_object_id(format, GitObjectType::Tree, b"");
    let blob = git_object_id(format, GitObjectType::Blob, b"");
    let entries = [
        GitTreeEntry {
            mode: 0o100644,
            name: b"a0".to_vec(),
            id: blob.clone(),
        },
        GitTreeEntry {
            mode: 0o040000,
            name: b"a".to_vec(),
            id: dir.clone(),
        },
        GitTreeEntry {
            mode: 0o100644,
            name: b"a.txt".to_vec(),
            id: blob.clone(),
        },
    ];
    let body = tree_body(&entries).unwrap();
    let mut expected = b"100644 a.txt\0".to_vec();
    expected.extend_from_slice(blob.bytes());
    expected.extend_from_slice(b"40000 a\0");
    expected.extend_from_slice(dir.bytes());
    expected.extend_from_slice(b"100644 a0\0");
    expected.extend_from_slice(blob.bytes());
    assert_eq!(body, expected);
    let parsed = parse_tree(format, &body).unwrap();
    assert_eq!(parsed[0].name, b"a.txt");
    assert_eq!(parsed[1].name, b"a");
    assert_eq!(parsed[1].mode, 0o040000);
    assert_eq!(parsed[1].id, dir);
    assert_eq!(parsed[2].name, b"a0");
}

#[test]
fn malformed_tree_body_returns_git_data() {
    let malformed: &[&[u8]] = &[
        b"100644",
        b"100648 name\0",
        b"+100644 name\0",
        b"40000000000 name\0",
        b"100644 name",
        b"100644 \0",
        b"100644 directory/name\0",
        b"100644 name\0short ID",
    ];
    for &body in malformed {
        assert!(matches!(
            parse_tree(ObjectFormat::Sha1, body),
            Err(CliError::GitData(_))
        ));
    }
}

#[test]
fn parse_tree_accepts_unmapped_modes_and_raw_names() {
    let format = ObjectFormat::Sha256;
    let id = git_object_id(format, GitObjectType::Blob, b"foreign");
    let mut body = b"0100640 .sor\xff\0".to_vec();
    body.extend_from_slice(id.bytes());
    let parsed = parse_tree(format, &body).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].mode, 0o100640);
    assert_eq!(parsed[0].name, b".sor\xff");
    assert_eq!(parsed[0].id, id);
}

#[test]
fn commit_keeps_parent_order_and_exact_message_with_sor_change() {
    let format = ObjectFormat::Sha256;
    let commit = NewCommit {
        tree: git_object_id(format, GitObjectType::Tree, b""),
        parents: [b"first", b"other"]
            .into_iter()
            .map(|body| git_object_id(format, GitObjectType::Commit, body))
            .collect(),
        name: b"Sor Test".to_vec(),
        email: b"test@ord.invalid".to_vec(),
        time_ms: 1_700_000_000_123,
        change_id: ChangeId([0xab; 16]),
        message: b"raw message\xff".to_vec(),
        ord_signer: None,
        ord_agent_run: None,
    };
    let body = commit_body(&commit).unwrap();
    let parsed = parse_commit_body(format, &body).unwrap();
    assert_eq!(parsed.tree, commit.tree);
    assert_eq!(parsed.parents, commit.parents);
    let expected_identity = b"Sor Test <test@ord.invalid> 1700000000 +0000";
    assert_eq!(parsed.author, expected_identity);
    assert_eq!(parsed.committer, expected_identity);
    assert_eq!(parsed.committer_time, Some(1_700_000_000));
    assert_eq!(parsed.sor_change, Some(commit.change_id));
    assert_eq!(parsed.message, commit.message);
}

#[test]
fn commit_identity_rejects_empty_and_header_breaking_bytes() {
    let format = ObjectFormat::Sha256;
    let tree = git_object_id(format, GitObjectType::Tree, b"");
    let valid_name = b"Sor Test".to_vec();
    let valid_email = b"test@ord.invalid".to_vec();
    let invalid_fields: Vec<Vec<u8>> = [
        b"".as_slice(),
        b"bad\0field",
        b"bad\nfield",
        b"bad\rfield",
        b"bad<field",
        b"bad>field",
    ]
    .into_iter()
    .map(Vec::from)
    .collect();

    for invalid in invalid_fields {
        for (name, email) in [
            (invalid.clone(), valid_email.clone()),
            (valid_name.clone(), invalid.clone()),
        ] {
            let commit = NewCommit {
                tree: tree.clone(),
                parents: Vec::new(),
                name,
                email,
                time_ms: 0,
                change_id: ChangeId([0xab; 16]),
                message: Vec::new(),
                ord_signer: None,
                ord_agent_run: None,
            };
            assert!(
                matches!(
                    commit_body(&commit),
                    Err(CliError::GitData("commit identity"))
                ),
                "accepted invalid identity field {invalid:?}"
            );
        }
    }
}

#[test]
fn commit_rejects_a_parent_in_a_different_object_format() {
    let tree = git_object_id(ObjectFormat::Sha256, GitObjectType::Tree, b"");
    let parent = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"parent");
    let commit = NewCommit {
        tree,
        parents: vec![parent],
        name: b"Sor Test".to_vec(),
        email: b"test@ord.invalid".to_vec(),
        time_ms: 0,
        change_id: ChangeId([0xab; 16]),
        message: Vec::new(),
        ord_signer: None,
        ord_agent_run: None,
    };
    assert!(matches!(
        commit_body(&commit),
        Err(CliError::GitData("commit parent object format"))
    ));
}

#[test]
fn commit_appends_provenance_trailers_with_standard_spacing_and_deduplication() {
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

    // Normal message gets a blank line before trailers.
    assert_eq!(
        make(b"Add feature\n", Some(signer), None),
        format!("Add feature\n\nOrd-Signer: {signer_hex}\n").into_bytes()
    );
    // Agent revision includes both Ord-Signer and Ord-Agent-Run.
    assert_eq!(
        make(b"Agent edit", Some(signer), Some(run.clone())),
        format!("Agent edit\n\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n").into_bytes()
    );
    // Existing trailer block appends directly without extra blank line.
    assert_eq!(
        make(
            b"Add feature\n\nSigned-off-by: Alice <a@example.com>\n",
            Some(signer),
            None
        ),
        format!("Add feature\n\nSigned-off-by: Alice <a@example.com>\nOrd-Signer: {signer_hex}\n")
            .into_bytes()
    );
    // Re-exporting a message that already contains the trailers does not duplicate them.
    let already = format!("Agent edit\n\nOrd-Signer: {signer_hex}\nOrd-Agent-Run: {run_hex}\n");
    assert_eq!(
        make(already.as_bytes(), Some(signer), Some(run)),
        already.into_bytes()
    );
    // Empty message gets trailers directly.
    assert_eq!(
        make(b"", Some(signer), None),
        format!("Ord-Signer: {signer_hex}\n").into_bytes()
    );
}

#[test]
fn tree_body_rejects_invalid_names_mixed_formats_and_oversized_modes() {
    let sha1 = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"sha1");
    let sha256 = git_object_id(ObjectFormat::Sha256, GitObjectType::Blob, b"sha256");
    for (entries, error) in [
        (
            vec![GitTreeEntry {
                mode: 0o100644,
                name: b"directory/name".to_vec(),
                id: sha1.clone(),
            }],
            "tree entry name",
        ),
        (
            vec![GitTreeEntry {
                mode: 0o100644,
                name: Vec::new(),
                id: sha1.clone(),
            }],
            "tree entry name",
        ),
        (
            vec![
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"sha1".to_vec(),
                    id: sha1.clone(),
                },
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"sha256".to_vec(),
                    id: sha256.clone(),
                },
            ],
            "tree entry object format",
        ),
        (
            vec![GitTreeEntry {
                mode: u64::from(u32::MAX) + 1,
                name: b"oversized".to_vec(),
                id: sha1.clone(),
            }],
            "tree entry mode",
        ),
    ] {
        assert!(
            matches!(tree_body(&entries), Err(CliError::GitData(message)) if message == error),
            "tree_body did not reject with {error}"
        );
    }
}

#[test]
fn whole_manifest_supplies_one_blob_buffer() {
    let content = (u8::MIN..=u8::MAX)
        .collect::<Vec<_>>()
        .repeat(1 + usize::try_from(CHUNK_THRESHOLD).unwrap() / 256);
    let alg = HashAlgorithm::Sha384;
    let store = MemoryStore::new(alg);
    let manifest = store_file(&store, alg, &content, &ChunkerParams::default()).unwrap();
    assert!(matches!(
        check_object(&store.get(&manifest).unwrap()).unwrap(),
        ObjectKind::FileManifest
    ));
    assert_eq!(read_blob_source(&store, &manifest).unwrap(), content);
}

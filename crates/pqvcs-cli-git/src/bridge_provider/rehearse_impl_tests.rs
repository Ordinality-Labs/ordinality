use super::*;
use crate::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempGitRepo {
    dir: PathBuf,
}

impl TempGitRepo {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-git-probe-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "--quiet", "--template=", "-b", "main"])
            .current_dir(&dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &dir)
            .status()
            .expect("git init");
        assert!(status.success());
        Self { dir }
    }

    fn ctx(&self) -> GitProbeCtx {
        let git = Git::find(&self.dir).unwrap();
        let config = config::read_uncached(&git).unwrap();
        GitProbeCtx {
            format: config.object_format,
            git,
            config,
            head: None,
            shallow: HashSet::new(),
            merge_bases: RefCell::new(HashMap::new()),
            check: RefCell::new(None),
            cat: RefCell::new(None),
        }
    }

    fn writer(&self) -> LooseWriter {
        LooseWriter::new(self.dir.join(".git").join("objects"), ObjectFormat::Sha1)
    }
}

impl Drop for TempGitRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_commit(writer: &LooseWriter, tree: &GitId, parents: &[&str], msg: &str) -> String {
    let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(
        "author Test <test@ord.invalid> 1700000000 +0000\n\
         committer Test <test@ord.invalid> 1700000000 +0000\n\n",
    );
    body.push_str(msg);
    body.push('\n');
    let id = writer
        .write(GitObjectType::Commit, body.as_bytes())
        .unwrap();
    hex::encode(id.bytes())
}

#[test]
fn parse_tag_target_extracts_valid_sha1_and_sha256_targets() {
    let sha1_hex = "a".repeat(40);
    let tag_body = format!("object {sha1_hex}\ntype commit\ntag v1\n\nmsg\n");
    let parsed = parse_tag_target(ObjectFormat::Sha1, tag_body.as_bytes()).unwrap();
    assert_eq!(hex::encode(parsed.bytes()), sha1_hex);
    assert!(parse_tag_target(ObjectFormat::Sha256, tag_body.as_bytes()).is_none());

    let sha256_hex = "b".repeat(64);
    let tag_body_256 = format!("object {sha256_hex}\ntype commit\ntag v2\n\nmsg\n");
    let parsed_256 = parse_tag_target(ObjectFormat::Sha256, tag_body_256.as_bytes()).unwrap();
    assert_eq!(hex::encode(parsed_256.bytes()), sha256_hex);

    assert!(parse_tag_target(ObjectFormat::Sha1, b"tree aaaa\n").is_none());
    assert!(parse_tag_target(ObjectFormat::Sha1, b"object not-hex\n").is_none());
}

#[test]
fn merge_base_in_process_matches_git_and_falls_back_on_criss_cross_and_missing() {
    let repo = TempGitRepo::new("merge-base");
    let writer = repo.writer();
    let blob_a = writer.write(GitObjectType::Blob, b"a\n").unwrap();
    let tree_a = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"a.txt".to_vec(),
                id: blob_a,
            }])
            .unwrap(),
        )
        .unwrap();

    let root = write_commit(&writer, &tree_a, &[], "root");
    let base = write_commit(&writer, &tree_a, &[&root], "base");
    let left = write_commit(&writer, &tree_a, &[&base], "left");
    let right = write_commit(&writer, &tree_a, &[&base], "right");
    let unrelated = write_commit(&writer, &tree_a, &[], "unrelated");
    // Criss-cross merges: both `left` and `right` are maximal common ancestors.
    let cc1 = write_commit(&writer, &tree_a, &[&left, &right], "cc1");
    let cc2 = write_commit(&writer, &tree_a, &[&right, &left], "cc2");
    // Commit with a missing parent triggers fallback.
    let ghost_parent = "c".repeat(40);
    let broken = write_commit(&writer, &tree_a, &[&ghost_parent], "broken");
    writer.flush().unwrap();

    let ctx = repo.ctx();
    assert_eq!(
        ctx.try_merge_base_in_process(&base, &left),
        Some(Some(base.clone()))
    );
    assert_eq!(
        ctx.try_merge_base_in_process(&left, &right),
        Some(Some(base.clone()))
    );
    assert_eq!(ctx.try_merge_base_in_process(&left, &unrelated), Some(None));
    assert_eq!(ctx.try_merge_base_in_process(&cc1, &cc2), None);
    assert_eq!(ctx.try_merge_base_in_process(&broken, &base), None);

    // Verify parity with `git merge-base` for all valid pairs including criss-cross fallback.
    for (a, b) in [
        (&base, &left),
        (&left, &right),
        (&left, &unrelated),
        (&cc1, &cc2),
    ] {
        let expected = match run(&ctx.git, &["merge-base", a, b]) {
            Ok(out) => Some(text(&out)),
            Err(error) if exit_status(&error) == Some(1) => None,
            Err(error) => panic!("git merge-base failed: {error}"),
        };
        assert_eq!(ctx.merge_base(a, b).unwrap(), expected);
    }
}

#[test]
fn new_objects_in_process_matches_git_rev_list_and_handles_missing_and_fallback() {
    let repo = TempGitRepo::new("new-objects");
    let writer = repo.writer();
    let blob_base = writer.write(GitObjectType::Blob, b"base\n").unwrap();
    let tree_base = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"a.txt".to_vec(),
                id: blob_base.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    let base = write_commit(&writer, &tree_base, &[], "base");

    let blob_new = writer.write(GitObjectType::Blob, b"new\n").unwrap();
    let sub_tree = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"sub.txt".to_vec(),
                id: blob_new,
            }])
            .unwrap(),
        )
        .unwrap();
    let tree_tip = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[
                GitTreeEntry {
                    mode: 0o100_644,
                    name: b"a.txt".to_vec(),
                    id: blob_base,
                },
                GitTreeEntry {
                    mode: 0o040_000,
                    name: b"dir".to_vec(),
                    id: sub_tree,
                },
            ])
            .unwrap(),
        )
        .unwrap();
    let tip = write_commit(&writer, &tree_tip, &[&base], "tip");

    // Commit referencing a missing blob in its tree.
    let missing_blob_id = GitId::new(ObjectFormat::Sha1, &[0xde; 20]).unwrap();
    let tree_missing = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"gone.txt".to_vec(),
                id: missing_blob_id.clone(),
            }])
            .unwrap(),
        )
        .unwrap();
    let tip_missing = write_commit(&writer, &tree_missing, &[&base], "missing");
    writer.flush().unwrap();

    let ctx = repo.ctx();

    // Bounded loose walk matches `git rev-list --objects --no-object-names tip ^base`.
    let (in_proc_missing, in_proc_present) = ctx.try_new_objects_in_process(&tip, &base).unwrap();
    assert!(in_proc_missing.is_empty());
    let exclude = format!("^{base}");
    let git_out = run(
        &ctx.git,
        &["rev-list", "--objects", "--no-object-names", &tip, &exclude],
    )
    .unwrap();
    let expected_present: BTreeSet<String> = git_out
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(text)
        .collect();
    let actual_present: BTreeSet<String> = in_proc_present.into_iter().collect();
    assert_eq!(actual_present, expected_present);

    // Missing blob is reported in `missing`.
    let (missing, _present) = ctx.try_new_objects_in_process(&tip_missing, &base).unwrap();
    assert_eq!(missing, vec![hex::encode(missing_blob_id.bytes())]);

    // `base == None` falls back to `git rev-list --objects` cleanly.
    let (none_missing, none_present) = ctx.new_objects(&tip, None).unwrap();
    assert!(none_missing.is_empty());
    let git_all = run(
        &ctx.git,
        &["rev-list", "--objects", "--no-object-names", &tip],
    )
    .unwrap();
    let expected_all: BTreeSet<String> = git_all
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(text)
        .collect();
    let actual_all: BTreeSet<String> = none_present.into_iter().collect();
    assert_eq!(actual_all, expected_all);
}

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

    fn ctx(&self) -> GitCtx {
        let git = Git::find(&self.dir).unwrap();
        let config = config::read_uncached(&git).unwrap();
        GitCtx {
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

#[test]
fn open_reuses_warm_config_cache_without_writing_ord_or_spawning_git() {
    use crate::git::binary::test_support::{fake_git, isolate_git_env, EnvGuard};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    let repo = TempGitRepo::new("open-warm-cache");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &repo.dir);
    env.remove("ORD_GIT");

    let ord_repo = Repo::init(&repo.dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
    colocate::colocate(&ord_repo).unwrap();

    let writer = repo.writer();
    let blob = writer.write(GitObjectType::Blob, b"hello\n").unwrap();
    let tree = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"hello.txt".to_vec(),
                id: blob,
            }])
            .unwrap(),
        )
        .unwrap();
    let commit = write_commit(&writer, &tree, &[], "initial");
    writer.flush().unwrap();
    fs::write(
        repo.dir
            .join(".git")
            .join("refs")
            .join("heads")
            .join("main"),
        format!("{commit}\n"),
    )
    .unwrap();

    let cache_path = ord_repo.dir().join("git").join("config-cache");
    let _ = fs::remove_file(&cache_path);
    assert!(!cache_path.exists());

    // Cold miss: GitCtx::open succeeds and never creates `.ord/git/config-cache`.
    let cold = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(cold.head.as_deref(), Some(commit.as_str()));
    assert!(
        !cache_path.exists(),
        "GitCtx::open must not create config-cache on miss"
    );

    // Warm the cache via a wrapper that fails loudly once `marker` exists.
    let real = cold.git.exe().to_path_buf();
    let bin_dir = repo.dir.join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = repo.dir.join("disable-git");
    #[cfg(not(windows))]
    let wrapper = {
        use crate::git::binary::test_support::shell_quote;
        let unix = format!(
            "#!/bin/sh\nif [ -e {} ]; then\n    echo 'git spawn forbidden' >&2\n    exit 42\nfi\nexec {} \"$@\"\n",
            shell_quote(&marker),
            shell_quote(&real)
        );
        fake_git(&bin_dir, "git-probe", &unix, "")
    };
    #[cfg(windows)]
    let wrapper = {
        let m = marker.to_string_lossy();
        let r = real.to_string_lossy();
        let windows = format!(
            "@echo off\r\nif exist \"{m}\" (\r\n  echo git spawn forbidden 1>&2\r\n  exit /b 42\r\n)\r\n\"{r}\" %*\r\nexit /b %ERRORLEVEL%\r\n"
        );
        fake_git(&bin_dir, "git-probe", "", &windows)
    };
    env.set("ORD_GIT", &wrapper);

    assert!(matches!(
        config::find_and_read(&ord_repo).unwrap(),
        FoundGitConfig::Ready(_, _)
    ));
    let before_bytes = fs::read(&cache_path).unwrap();

    // Disable Git binary completely; warm GitCtx::open & GitAccess::open must succeed with 0 spawns.
    fs::write(&marker, b"1").unwrap();
    let warm = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(warm.head.as_deref(), Some(commit.as_str()));
    assert!(matches!(GitAccess::open(&ord_repo), GitAccess::Ready(_)));
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before_bytes,
        "warm GitCtx::open must not modify config-cache"
    );
}

#[test]
fn open_head_matches_rev_parse_for_unborn_attached_detached_and_malformed() {
    use crate::git::binary::test_support::{isolate_git_env, EnvGuard};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    let rev_parse_head = |git: &Git| -> Option<String> {
        match run(git, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]) {
            Ok(out) => Some(text(&out)),
            Err(error) if exit_status(&error) == Some(1) => None,
            Err(error) => panic!("unexpected rev-parse error: {error}"),
        }
    };

    let repo = TempGitRepo::new("open-head-parity");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &repo.dir);
    env.remove("ORD_GIT");

    let ord_repo = Repo::init(&repo.dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let git = Git::find(&repo.dir).unwrap();

    // 1. Unborn HEAD.
    let unborn_ctx = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(unborn_ctx.head, None);
    assert_eq!(unborn_ctx.head, rev_parse_head(&git));

    // Create two commits for attached and detached HEAD tests.
    let writer = repo.writer();
    let blob = writer.write(GitObjectType::Blob, b"x\n").unwrap();
    let tree = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[GitTreeEntry {
                mode: 0o100_644,
                name: b"x.txt".to_vec(),
                id: blob,
            }])
            .unwrap(),
        )
        .unwrap();
    let c1 = write_commit(&writer, &tree, &[], "c1");
    let c2 = write_commit(&writer, &tree, &[&c1], "c2");
    writer.flush().unwrap();

    // 2. Attached HEAD.
    fs::write(
        repo.dir
            .join(".git")
            .join("refs")
            .join("heads")
            .join("main"),
        format!("{c1}\n"),
    )
    .unwrap();
    let attached_ctx = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(attached_ctx.head.as_deref(), Some(c1.as_str()));
    assert_eq!(attached_ctx.head, rev_parse_head(&git));

    // 3. Detached HEAD.
    fs::write(repo.dir.join(".git").join("HEAD"), format!("{c2}\n")).unwrap();
    let detached_ctx = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(detached_ctx.head.as_deref(), Some(c2.as_str()));
    assert_eq!(detached_ctx.head, rev_parse_head(&git));

    // 4. Unmanaged symbolic HEAD (both existing commit and dangling).
    let custom_ref = repo
        .dir
        .join(".git")
        .join("refs")
        .join("custom")
        .join("tip");
    fs::create_dir_all(custom_ref.parent().unwrap()).unwrap();
    fs::write(&custom_ref, format!("{c1}\n")).unwrap();
    fs::write(
        repo.dir.join(".git").join("HEAD"),
        b"ref: refs/custom/tip\n",
    )
    .unwrap();
    let custom_ctx = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(custom_ctx.head.as_deref(), Some(c1.as_str()));
    assert_eq!(custom_ctx.head, rev_parse_head(&git));

    fs::remove_file(&custom_ref).unwrap();
    let dangling_custom_ctx = GitCtx::open(&ord_repo).unwrap();
    assert_eq!(dangling_custom_ctx.head, None);
    assert_eq!(dangling_custom_ctx.head, rev_parse_head(&git));

    // 5. Malformed HEAD falls back to `git rev-parse --verify --quiet HEAD^{commit}`
    // and surfaces an error (exit 128: not a git repository).
    fs::write(repo.dir.join(".git").join("HEAD"), b"not-a-valid-head\n").unwrap();
    assert!(GitCtx::open(&ord_repo).is_err());
    assert!(run(&git, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]).is_err());
}

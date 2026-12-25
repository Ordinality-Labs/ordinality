use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{GitConfig, RefStorage};
use pqvcs_cli_git::git::refs::{
    read_state, transaction, valid_ref_name, HeadUpdate, RefError, RefUpdate,
};
use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_cli_git::git::config::{AutoCrlf, Eol};

struct Scratch {
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-refs-{name}-{}-{stamp}", std::process::id()));
        let home = root.join("home");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        Scratch { root, home, work }
    }

    fn git_dir(&self) -> PathBuf {
        self.work.join(".git")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn isolate(command: &mut Command, scratch: &Scratch) {
    command
        .env("HOME", &scratch.home)
        .env("USERPROFILE", &scratch.home)
        .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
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
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
    ] {
        command.env_remove(variable);
    }
}

fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    isolate(&mut command, scratch);
    command.output().unwrap()
}

fn run_git_stdin(scratch: &Scratch, args: &[&str], input: &[u8]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    isolate(&mut command, scratch);
    let mut child = command.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_repo(name: &str, extra_init_args: &[&str]) -> Scratch {
    let scratch = Scratch::new(name);
    let mut args = vec!["init", "--quiet", "--template=", "-b", "main"];
    args.extend_from_slice(extra_init_args);
    git_ok(&scratch, &args);
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    scratch
}

fn init_scratch(name: &str) -> Scratch {
    init_repo(name, &[])
}

fn output_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

fn head_hex(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["rev-parse", "HEAD"]))
}

fn id_from_hex(text: &str) -> GitId {
    let bytes = hex::decode(text).unwrap();
    let format = match bytes.len() {
        20 => ObjectFormat::Sha1,
        32 => ObjectFormat::Sha256,
        len => panic!("unexpected Git ID length {len}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn commit_file(scratch: &Scratch, name: &str, content: &str) -> GitId {
    fs::write(scratch.work.join(name), content).unwrap();
    git_ok(scratch, &["add", name]);
    git_ok(scratch, &["commit", "-qm", content]);
    id_from_hex(&head_hex(scratch))
}

fn test_config(format: ObjectFormat, ref_storage: RefStorage) -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: format,
        ref_storage,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
    }
}

fn ref_get<'a>(refs: &'a BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> Option<&'a GitId> {
    refs.get(name)
}

#[test]
fn ref_name_rules_match_git_check_ref_format() {
    for name in [
        &b"refs/heads/main"[..],
        b"refs/heads/foo./bar",
        b"refs/heads/@",
        b"refs/heads/foo]bar",
        b"refs/heads/foo{bar",
        b"refs/heads/foo@bar",
        b"refs/ord/parked/main/1",
    ] {
        assert!(valid_ref_name(name), "valid: {}", escape_bytes(name));
    }
    for name in [
        &b"refs/heads/foo."[..],
        b"refs/heads/.foo/bar",
        b"refs/heads/foo/.bar",
        b"refs/heads/foo..bar",
        b"refs/heads/foo@{bar",
        b"refs/heads/foo bar",
        b"refs/heads/foo.lock/bar",
        b"refs/heads/foo//bar",
        b"refs/heads/foo\\bar",
        b"refs/heads/foo~bar",
        b"refs/heads/foo^bar",
        b"refs/heads/foo:bar",
        b"refs/heads/foo?bar",
        b"refs/heads/foo*bar",
        b"refs/heads/foo[bar",
        b"@",
        b"foo",
        b"--sort=bad/keys",
        b"-x/y",
    ] {
        assert!(!valid_ref_name(name), "invalid: {}", escape_bytes(name));
    }
}

fn escape_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| match b {
            b' '..=b'~' => char::from(*b).to_string(),
            _ => format!("\\x{b:02x}"),
        })
        .collect()
}

#[test]
fn transaction_rejects_updates_outside_managed_refs_before_writing() {
    let scratch = init_scratch("managed-ref-guard");
    let id = commit_file(&scratch, "x", "x");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    for name in [
        &b"refs/notes/commits"[..],
        b"HEAD",
        b"refs/remotes/origin/main",
        b"refs/heads/",
        b"refs/tags/",
        b"refs/heads/a..b",
    ] {
        let updates = [RefUpdate {
            name: name.to_vec(),
            new: Some(id.clone()),
            old: None,
        }];
        assert!(
            matches!(
                transaction(&cfg, &git, &updates, None, "guard test"),
                Err(RefError::Cli(CliError::GitData(
                    "ref update is not a Managed_Ref"
                )))
            ),
            "{} was not rejected",
            escape_bytes(name)
        );
    }

    let mixed = [
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/notes/commits".to_vec(),
            new: Some(id),
            old: None,
        },
    ];
    assert!(matches!(
        transaction(&cfg, &git, &mixed, None, "guard test"),
        Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref"
        )))
    ));
    assert!(!ref_exists(&scratch, "refs/heads/created"));
}

#[test]
fn transaction_detaches_an_unborn_head_without_an_old_commit() {
    let scratch = init_scratch("unborn-to-detached");
    let tree = output_text(&run_git_stdin(&scratch, &["mktree"], &[]));
    let commit = output_text(&git_ok(&scratch, &["commit-tree", &tree, "-m", "root"]));
    let id = id_from_hex(&commit);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            old: HeadState::Unborn(b"refs/heads/main".to_vec()),
            new: HeadState::Detached(id),
        }),
        "detach unborn",
    )
    .unwrap();

    assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
        .status
        .success());
    assert_eq!(rev_parse(&scratch, "HEAD"), commit);
}

fn find_git(scratch: &Scratch) -> Option<Git> {
    match Git::find(&scratch.work) {
        Ok(git) => Some(git),
        Err(unavailable) => {
            eprintln!(
                "skipping Git-dependent refs test until git binary support is available: {}",
                unavailable.0
            );
            None
        }
    }
}

fn rev_parse(scratch: &Scratch, name: &str) -> String {
    output_text(&git_ok(scratch, &["rev-parse", name]))
}

fn ref_exists(scratch: &Scratch, name: &str) -> bool {
    run_git(scratch, &["show-ref", "--verify", "--quiet", name])
        .status
        .success()
}

#[test]
fn moved_ref_transaction_fails_and_changes_nothing() {
    let scratch = init_scratch("moved-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let first = id_from_hex(&first_hex);
    let updates = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(first.clone()),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first),
            old: None,
        },
    ];
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let result = transaction(&cfg, &git, &updates, None, "moved test");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
    assert!(!ref_exists(&scratch, "refs/heads/created"));
}

#[test]
fn transaction_updates_refs_and_moves_head() {
    let scratch = init_scratch("head-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let updates = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    transaction(
        &cfg,
        &git,
        &updates,
        Some(&HeadUpdate {
            new: HeadState::Attached(b"refs/heads/topic".to_vec()),
            old: HeadState::Attached(b"refs/heads/main".to_vec()),
        }),
        "create topic",
    )
    .unwrap();
    assert_eq!(
        output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
        "refs/heads/topic"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
    let reflog = output_text(&git_ok(&scratch, &["reflog", "show", "refs/heads/topic"]));
    assert!(
        reflog.contains("ord: create topic"),
        "reflog misses the ord reason: {reflog}"
    );

    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            new: HeadState::Detached(second.clone()),
            old: HeadState::Attached(b"refs/heads/topic".to_vec()),
        }),
        "detach",
    )
    .unwrap();
    assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
        .status
        .success());
    assert_eq!(rev_parse(&scratch, "HEAD"), second_hex);

    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            new: HeadState::Unborn(b"refs/heads/next".to_vec()),
            old: HeadState::Detached(second.clone()),
        }),
        "unborn",
    )
    .unwrap();
    assert_eq!(
        output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
        "refs/heads/next"
    );
    assert!(!run_git(&scratch, &["rev-parse", "--verify", "HEAD"])
        .status
        .success());
}

fn git_version_at_least(major: u32, minor: u32) -> bool {
    // Not a Scratch: callers may already hold one, and each Scratch holds the env lock.
    let out = Command::new("git").arg("version").output().unwrap();
    assert!(out.status.success(), "git version failed: {out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let actual_major = parts.next().unwrap().parse::<u32>().unwrap();
    let actual_minor = parts.next().unwrap().parse::<u32>().unwrap();
    (actual_major, actual_minor) >= (major, minor)
}

#[test]
fn reftable_repository_is_read_through_fallback() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable refs test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    git_ok(
        &scratch,
        &["update-ref", "refs/ord/parked/main/1", &first_hex],
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    assert_eq!(
        ref_get(&state.refs, b"refs/ord/parked/main/1"),
        Some(&first)
    );
}

#[test]
fn symbolic_loose_ref_is_read_through_fallback() {
    let scratch = init_scratch("symbolic-fallback");
    let first = commit_file(&scratch, "x", "first");
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    assert_eq!(ref_get(&state.refs, b"refs/heads/alias"), Some(&first));
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
}

fn tag_symbolic_release(scratch: &Scratch, target: &str) {
    git_ok(scratch, &["tag", "published", target]);
    git_ok(
        scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
}

fn loose_ref_text(scratch: &Scratch, name: &str) -> Option<String> {
    fs::read_to_string(scratch.git_dir().join(name)).ok()
}

#[test]
fn ref_transaction_flushes_changed_ref_and_head_directories() {
    let scratch = init_scratch("ref-flush");
    let first = commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let update = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let head = HeadUpdate {
        new: HeadState::Detached(first),
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    pqvcs_cli_core::repo::dir_flush_log::take();

    transaction(&cfg, &git, &update, Some(&head), "flush").unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    for expected in [
        scratch.git_dir(),
        scratch.git_dir().join("refs"),
        scratch.git_dir().join("refs/heads"),
    ] {
        assert!(
            flushed.contains(&expected),
            "{expected:?} was not flushed: {flushed:?}"
        );
    }
}

#[test]
fn symbolic_branch_transaction_writes_the_branch_by_name() {
    let scratch = init_scratch("symbolic-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    tag_symbolic_release(&scratch, &first_hex);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/release"), Some(&first));
    let update = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: Some(first.clone()),
    }];
    transaction(&cfg, &git, &update, None, "update").unwrap();
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);

    git_ok(
        &scratch,
        &["update-ref", "-d", "--no-deref", "refs/heads/release"],
    );
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
    let delete = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete").unwrap();
    assert!(!ref_exists(&scratch, "refs/heads/release"));
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
}

fn dangle_release(scratch: &Scratch, target: &str) {
    tag_symbolic_release(scratch, target);
    git_ok(scratch, &["tag", "-d", "published"]);
    let listed = output_text(&git_ok(
        scratch,
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    ));
    assert!(
        !listed.contains("refs/heads/release"),
        "for-each-ref lists the dangling alias: {listed}"
    );
}

#[test]
fn dangling_alias_transaction_is_moved_and_changes_nothing() {
    let scratch = init_scratch("dangling-transaction");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/release"), None);
    let updates = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(first),
            old: None,
        },
    ];
    let result = transaction(&cfg, &git, &updates, None, "dangling");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert!(!ref_exists(&scratch, "refs/heads/topic"));
    assert_eq!(
        loose_ref_text(&scratch, "refs/heads/release").as_deref(),
        Some(
            "ref: refs/tags/published
"
        )
    );
}

#[test]
fn reftable_dangling_alias_transaction_is_moved() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable refs test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-dangling", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let updates = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first),
        old: None,
    }];
    let result = transaction(&cfg, &git, &updates, None, "dangling");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert_eq!(
        output_text(&git_ok(
            &scratch,
            &["symbolic-ref", "--no-recurse", "refs/heads/release"]
        )),
        "refs/tags/published"
    );
}

#[test]
fn reftable_leading_hyphen_symbolic_head_is_rejected() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-leading-hyphen", &["--ref-format=reftable"]);
    commit_file(&scratch, "x", "first");

    let reftable_dir = scratch.git_dir().join("reftable");
    let old_target = b"refs/heads/main";
    let new_target = b"--sort=bad/keys";
    assert_eq!(old_target.len(), new_target.len());
    let mut patched = false;
    for entry in fs::read_dir(&reftable_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("ref") {
            continue;
        }
        let mut data = fs::read(&path).unwrap();
        if let Some(pos) = data.windows(old_target.len()).position(|w| w == old_target) {
            data[pos..pos + old_target.len()].copy_from_slice(new_target);
            fs::write(&path, &data).unwrap();
            patched = true;
            break;
        }
    }
    assert!(patched, "failed to locate refs/heads/main in reftable");

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let result = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(result, Err(CliError::GitData("invalid Git HEAD ref name"))),
        "expected invalid Git HEAD ref name, got {result:?}"
    );
}

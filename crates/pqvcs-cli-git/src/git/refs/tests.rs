use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::ObjectFormat;

use super::*;
use crate::git::config::{AutoCrlf, Eol};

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
            .join(format!("sor-refs-{name}-{}-{stamp}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Sor Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Sor Test Committer")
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
    }
}

fn fixed_id(fill: u8) -> GitId {
    GitId::new(ObjectFormat::Sha1, &[fill; 20]).unwrap()
}

fn ref_get<'a>(refs: &'a BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> Option<&'a GitId> {
    refs.get(name)
}

fn files_state(scratch: &Scratch) -> GitState {
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    match read_files_state(&scratch.git_dir(), cfg.object_format, false).unwrap() {
        FastRead::State(state) => state,
        FastRead::Fallback => panic!("files backend needed the fallback"),
    }
}

#[test]
fn files_ref_store_reads_packed_and_loose_override() {
    let scratch = init_scratch("packed-loose");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["branch", "topic", &first_hex]);
    git_ok(
        &scratch,
        &["update-ref", "refs/ord/parked/topic/1", &first_hex],
    );
    git_ok(&scratch, &["update-ref", "refs/ord/other", &first_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/heads/topic").exists(),
        "test setup expected topic to be packed"
    );
    git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);

    let state = files_state(&scratch);
    assert_eq!(
        ref_get(&state.refs, b"refs/heads/topic"),
        Some(&second),
        "the loose value must override the packed value"
    );
    assert_eq!(
        ref_get(&state.refs, b"refs/ord/parked/topic/1"),
        Some(&first)
    );
    assert_eq!(ref_get(&state.refs, b"refs/ord/other"), None);
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
}

#[test]
fn files_ref_store_reads_unborn_head() {
    let scratch = init_scratch("unborn");
    let state = files_state(&scratch);
    assert!(state.refs.is_empty());
    assert_eq!(state.head, HeadState::Unborn(b"refs/heads/main".to_vec()));
}

#[test]
fn unmanaged_refs_sor_parked_file_is_ignored() {
    let scratch = init_scratch("sor-parked-file");
    let id = commit_file(&scratch, "x", "x");
    let sor = scratch.git_dir().join("refs").join("sor");
    fs::create_dir_all(&sor).unwrap();
    fs::write(sor.join("parked"), hex::encode(id.bytes())).unwrap();
    let state = files_state(&scratch);
    assert!(ref_get(&state.refs, b"refs/ord/parked").is_none());
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&id));
}

#[test]
fn packed_refs_parser_skips_comments_and_peels_tags() {
    let branch = fixed_id(1);
    let tag_obj = fixed_id(2);
    let commit = fixed_id(3);
    let packed = format!(
        "# pack-refs with: peeled fully-peeled sorted\n{} refs/heads/topic\n{} refs/tags/tag\n^{}\n{} refs/remotes/origin/main\n{} refs/notes/commits\n",
        hex::encode(branch.bytes()),
        hex::encode(tag_obj.bytes()),
        hex::encode(commit.bytes()),
        hex::encode(commit.bytes()),
        hex::encode(commit.bytes()),
    );
    let (refs, raw_tag_oids) = packed_refs(packed.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert_eq!(ref_get(&refs, b"refs/heads/topic"), Some(&branch));
    assert_eq!(ref_get(&refs, b"refs/tags/tag"), Some(&commit));
    assert_eq!(ref_get(&raw_tag_oids, b"refs/tags/tag"), Some(&tag_obj));
    assert_eq!(ref_get(&refs, b"refs/remotes/origin/main"), Some(&commit));
    assert_eq!(ref_get(&refs, b"refs/notes/commits"), None);
    assert_eq!(refs.len(), 3);
}

#[test]
fn loose_symbolic_ref_needs_fallback() {
    let scratch = init_scratch("symbolic-loose");
    commit_file(&scratch, "x", "x");
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
    );
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    assert!(matches!(
        read_files_state(&scratch.git_dir(), cfg.object_format, false).unwrap(),
        FastRead::Fallback
    ));
}

#[test]
fn malformed_or_invalid_loose_refs_need_fallback() {
    for (name, file_name, content) in [
        ("bad-loose-value", "fine", "not an object id\n"),
        ("bad-loose-name", "bad..name", ""),
    ] {
        let scratch = init_scratch(name);
        let id = commit_file(&scratch, "x", "x");
        let content = if content.is_empty() {
            hex::encode(id.bytes())
        } else {
            content.to_owned()
        };
        fs::write(
            scratch.git_dir().join("refs/heads").join(file_name),
            content,
        )
        .unwrap();
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        assert!(
            matches!(
                read_files_state(&scratch.git_dir(), cfg.object_format, false).unwrap(),
                FastRead::Fallback
            ),
            "{file_name} must need the fallback"
        );
    }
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
fn for_each_ref_parser_rejects_malformed_output() {
    let id = hex::encode(fixed_id(1).bytes());
    for (input, error) in [
        ("\n", "malformed Git ref output"),
        ("refs/heads/main\n", "malformed Git ref output"),
        (
            "refs/heads/a..b 0123456789abcdef0123456789abcdef01234567\n",
            "invalid Git ref name",
        ),
        (
            "refs/heads/main 0123456789abcdef0123456789abcdef0123456\n",
            "invalid Git object id",
        ),
        (
            "refs/heads/main 0123456789abcdef0123456789abcdef0123456z\n",
            "invalid Git object id",
        ),
    ] {
        assert!(
            matches!(
                parse_for_each_ref(input.as_bytes(), ObjectFormat::Sha1),
                Err(CliError::GitData(message)) if message == error
            ),
            "{input:?} did not reject with {error}"
        );
    }

    let sha256_id = "1".repeat(64);
    assert!(matches!(
        parse_for_each_ref(
            format!("refs/heads/main {id}\n").as_bytes(),
            ObjectFormat::Sha256,
        ),
        Err(CliError::GitData("invalid Git object id"))
    ));
    assert!(matches!(
        parse_for_each_ref(
            format!("refs/heads/main {sha256_id}\n").as_bytes(),
            ObjectFormat::Sha256,
        ),
        Ok((refs, _)) if refs.len() == 1
    ));
}

#[test]
fn for_each_ref_parser_rejects_repeated_managed_refs_only() {
    let id = hex::encode(fixed_id(1).bytes());
    let repeated = format!("refs/heads/main {id}\nrefs/heads/main {id}\n");
    assert!(matches!(
        parse_for_each_ref(repeated.as_bytes(), ObjectFormat::Sha1),
        Err(CliError::GitData("repeated Git ref output"))
    ));

    let unmanaged = format!("refs/notes/commits {id}\nrefs/notes/commits {id}\n");
    let (refs, _) = parse_for_each_ref(unmanaged.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert!(refs.is_empty());
}

#[test]
fn symbolic_ref_parser_rejects_malformed_output() {
    for (input, error) in [
        ("", "malformed Git symbolic-ref output"),
        (
            "refs/heads/main\nrefs/heads/other\n",
            "malformed Git symbolic-ref output",
        ),
        ("refs/heads/a..b\n", "invalid Git HEAD ref name"),
        ("--sort=bad/keys\n", "invalid Git HEAD ref name"),
        ("-x/y\n", "invalid Git HEAD ref name"),
        ("heads/main\n", "invalid Git HEAD ref name"),
    ] {
        assert!(
            matches!(
                parse_symbolic_ref(input.as_bytes()),
                Err(CliError::GitData(message)) if message == error
            ),
            "{input:?} did not reject with {error}"
        );
    }
    assert_eq!(
        parse_symbolic_ref(b"refs/heads/main\n").unwrap(),
        b"refs/heads/main"
    );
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

#[test]
fn transaction_input_is_nul_terminated_update_ref_commands() {
    let one = fixed_id(1);
    let two = fixed_id(2);
    let one_hex = hex::encode(one.bytes());
    let two_hex = hex::encode(two.bytes());
    let updates = [
        RefUpdate {
            name: b"refs/heads/update".to_vec(),
            new: Some(two.clone()),
            old: Some(one.clone()),
        },
        RefUpdate {
            name: b"refs/heads/create".to_vec(),
            new: Some(one.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/delete".to_vec(),
            new: None,
            old: Some(two.clone()),
        },
        RefUpdate {
            name: b"refs/heads/absent".to_vec(),
            new: None,
            old: None,
        },
    ];
    let expected = format!(
        "start\0option no-deref\0update refs/heads/update\0{two_hex}\0{one_hex}\0option no-deref\0create refs/heads/create\0{one_hex}\0option no-deref\0delete refs/heads/delete\0{two_hex}\0option no-deref\0verify refs/heads/absent\0\0prepare\0commit\0"
    );
    assert_eq!(transaction_input(&updates), expected.as_bytes());
}

#[test]
fn encoded_transaction_is_atomic_in_real_git() {
    let scratch = init_scratch("encoded-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    run_git(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
    let wrong = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(first.clone()),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: encoding"];
    let failed = run_git_stdin(&scratch, &args, &transaction_input(&wrong));
    assert!(!failed.status.success(), "moved input unexpectedly applied");
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
    assert!(!ref_exists(&scratch, "refs/heads/created"));

    let second_id = id_from_hex(&second_hex);
    let good = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(second_id),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    let applied = run_git_stdin(&scratch, &args, &transaction_input(&good));
    assert!(
        applied.status.success(),
        "encoded input failed: {applied:?}"
    );
    let stdout = String::from_utf8_lossy(&applied.stdout);
    assert_eq!(
        stdout,
        "start: ok
prepare: ok
commit: ok
"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/created"), first_hex);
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
fn symbolic_branch_writes_never_reach_the_target() {
    let scratch = init_scratch("symbolic-writes");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: symbolic"];
    tag_symbolic_release(&scratch, &first_hex);

    let update = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: Some(first.clone()),
    }];
    let out = run_git_stdin(&scratch, &args, &transaction_input(&update));
    assert!(out.status.success(), "update failed: {out:?}");
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);
    assert_eq!(
        loose_ref_text(&scratch, "refs/heads/release").as_deref(),
        Some(format!("{second_hex}\n").as_str()),
        "the alias itself must become the plain ref"
    );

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
        old: Some(first.clone()),
    }];
    let out = run_git_stdin(&scratch, &args, &transaction_input(&delete));
    assert!(out.status.success(), "delete failed: {out:?}");
    assert!(!ref_exists(&scratch, "refs/heads/release"));
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);

    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
    let wrong = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let create = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    for (case, updates) in [("wrong old value", &wrong), ("create", &create)] {
        let out = run_git_stdin(&scratch, &args, &transaction_input(updates));
        assert!(!out.status.success(), "{case} unexpectedly applied");
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(moved_error(&error), "{case} is not Moved: {error:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some("ref: refs/tags/published\n"),
            "{case} changed the alias"
        );
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    }
}

#[test]
fn moved_error_classifies_directory_file_lock_conflicts() {
    let exists_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1/1': 'refs/ord/parked/foo/1' exists; cannot create 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let blocking_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1': blocking reference 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let reftable_exists_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: prepare: 'refs/ord/parked/foo/1' exists; cannot create 'refs/ord/parked/foo/1/1'\n"
            .to_owned(),
    };
    let reftable_blocking_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: prepare: blocking reference 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let unrelated_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1': Unable to create '.git/refs/ord/parked/foo/1.lock': Permission denied\n"
            .to_owned(),
    };
    assert!(moved_error(&exists_err));
    assert!(moved_error(&blocking_err));
    assert!(moved_error(&reftable_exists_err));
    assert!(moved_error(&reftable_blocking_err));
    assert!(!moved_error(&unrelated_err));

    let backends: &[(&str, &[&str])] = if git_version_at_least(2, 45) {
        &[
            ("df-moved-error-files", &["--ref-format=files"]),
            ("df-moved-error-reftable", &["--ref-format=reftable"]),
        ]
    } else {
        &[("df-moved-error-files", &[])]
    };

    for (name, init_args) in backends {
        let scratch = init_repo(name, init_args);
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        git_ok(
            &scratch,
            &["update-ref", "refs/ord/parked/foo/1", &first_hex],
        );
        let args = ["update-ref", "--stdin", "-z", "-m", "ord: df conflict"];
        let child_create = [RefUpdate {
            name: b"refs/ord/parked/foo/1/1".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&child_create));
        assert!(
            !out.status.success(),
            "{name}: child D/F create unexpectedly applied"
        );
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(
            moved_error(&error),
            "{name}: child D/F error is not Moved: {error:?}"
        );

        git_ok(&scratch, &["update-ref", "-d", "refs/ord/parked/foo/1"]);
        git_ok(
            &scratch,
            &["update-ref", "refs/ord/parked/foo/1/1", &first_hex],
        );
        let parent_create = [RefUpdate {
            name: b"refs/ord/parked/foo/1".to_vec(),
            new: Some(first),
            old: None,
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&parent_create));
        assert!(
            !out.status.success(),
            "{name}: parent D/F create unexpectedly applied"
        );
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(
            moved_error(&error),
            "{name}: parent D/F error is not Moved: {error:?}"
        );
    }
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
fn dangling_branch_alias_is_present_on_disk() {
    let scratch = init_scratch("dangling-present");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    fs::create_dir_all(scratch.git_dir().join("refs/heads/emptied")).unwrap();
    let git_dir = scratch.git_dir();
    assert!(files_ref_present(&git_dir, b"refs/heads/release", false).unwrap());
    assert!(files_ref_present(&git_dir, b"refs/heads/main", false).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/absent", false).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/emptied", false).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/main/below", false).unwrap());
}

#[test]
fn creation_over_a_dangling_alias_is_refused_before_git_runs() {
    let scratch = init_scratch("dangling-create");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: dangling"];
    let create = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let verify = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: None,
        old: None,
    }];
    let present = |name: &[u8]| files_ref_present(&scratch.git_dir(), name, false);
    for updates in [&create, &verify] {
        assert!(!expected_absence_holds(updates, present).unwrap());
    }
    let other = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    assert!(expected_absence_holds(&other, present).unwrap());

    // Without the check, Git before 2.52 replaces the alias and Git 2.52
    // reports the dangling symref, which is `Moved`.
    let out = run_git_stdin(&scratch, &args, &transaction_input(&create));
    if git_version_at_least(2, 52) {
        assert!(!out.status.success(), "create over the alias applied");
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(moved_error(&error), "not Moved: {error:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(
                "ref: refs/tags/published
"
            )
        );
    } else {
        assert!(out.status.success(), "unchecked create failed: {out:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(
                format!(
                    "{}
",
                    hex::encode(first.bytes())
                )
                .as_str()
            ),
            "Git older than 2.52 no longer replaces a dangling alias"
        );
    }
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
fn head_file_parsing_follows_git() {
    let id = fixed_id(7);
    let hex = hex::encode(id.bytes());
    for (data, expected) in [
        (
            &b"ref: refs/heads/main\n"[..],
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
        (
            b"ref:refs/heads/main",
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
        (
            b"ref: refs/heads/main\r\n",
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
    ] {
        assert_eq!(parse_head_file(data).unwrap(), expected);
    }
    assert_eq!(
        parse_head_file(format!("{hex}\n").as_bytes()).unwrap(),
        HeadLink::Detached(id)
    );
    for bad in [
        &b""[..],
        b"ref: refs/heads/a..b\n",
        b"ref: --sort=bad/keys\n",
        b"ref: -x/y\n",
        b"ref: heads/main\n",
        b"not an id\n",
        b"ref:\n",
    ] {
        assert!(parse_head_file(bad).is_err(), "{}", escape_bytes(bad));
    }
}

#[test]
fn head_on_a_branch_alias_is_read_one_level() {
    let scratch = init_scratch("head-alias");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
}

#[test]
fn attaching_head_to_a_branch_alias_succeeds() {
    let scratch = init_scratch("attach-alias");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["checkout", "-q", "--detach"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let head = HeadUpdate {
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
        old: HeadState::Detached(first),
    };
    transaction(&cfg, &git, &[], Some(&head), "attach").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
}

#[test]
fn reftable_head_on_a_branch_alias_is_read_one_level() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-alias", &["--ref-format=reftable"]);
    commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
}

#[test]
fn head_only_change_after_the_read_is_moved() {
    let scratch = init_scratch("head-only-change");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["branch", "topic"]);
    for (case, checkout) in [
        ("detached", &["checkout", "-q", "--detach", "HEAD~1"][..]),
        ("attached", &["checkout", "-q", "topic"][..]),
    ] {
        git_ok(&scratch, &["checkout", "-q", "--detach", &second_hex]);
        let observed = files_state(&scratch).head;
        assert_eq!(observed, HeadState::Detached(second.clone()));
        git_ok(&scratch, checkout);
        let link = read_files_head_link(&scratch.git_dir()).unwrap();
        assert!(
            !head_link_matches(&link, &observed, false),
            "{case}: a HEAD-only change must not match the observed HEAD"
        );
        let Some(git) = find_git(&scratch) else {
            continue;
        };
        let after_checkout = link;
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let updates = [RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let head = HeadUpdate {
            new: HeadState::Detached(first.clone()),
            old: observed,
        };
        let result = transaction(&cfg, &git, &updates, Some(&head), "head-only change");
        assert!(
            matches!(result, Err(RefError::Moved)),
            "{case}: expected Moved, got {result:?}"
        );
        assert!(!ref_exists(&scratch, "refs/heads/created"));
        assert_eq!(
            read_files_head_link(&scratch.git_dir()).unwrap(),
            after_checkout,
            "{case}: the intervening checkout was overwritten"
        );
    }
}

#[test]
fn head_ref_exists_treats_option_like_names_safely() {
    let scratch = init_scratch("head-ref-exists-options");
    commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    assert!(head_ref_exists(&git, b"refs/heads/main").unwrap());
    assert!(!head_ref_exists(&git, b"--sort=bad/keys").unwrap());
    assert!(!head_ref_exists(&git, b"-x/y").unwrap());
}

#[test]
fn transaction_rejects_invalid_symbolic_head_targets_before_writing() {
    let scratch = init_scratch("invalid-head-target");
    let first = commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    for bad in [&b"--sort=bad/keys"[..], b"-x/y", b"heads/main"] {
        for target in [
            HeadState::Attached(bad.to_vec()),
            HeadState::Unborn(bad.to_vec()),
        ] {
            let head = HeadUpdate {
                new: target,
                old: HeadState::Attached(b"refs/heads/main".to_vec()),
            };
            let result = transaction(&cfg, &git, &[], Some(&head), "invalid head");
            assert!(
                matches!(
                    result,
                    Err(RefError::Cli(CliError::GitData(
                        "invalid Git HEAD ref name"
                    )))
                ),
                "{}: unexpected result {result:?}",
                escape_bytes(bad)
            );
        }
    }
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    assert_eq!(rev_parse(&scratch, "HEAD"), hex::encode(first.bytes()));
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

#[cfg(unix)]
fn make_fifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo failed for {}", path.display());
}

#[cfg(unix)]
#[test]
fn fifo_packed_refs_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-packed-refs");
    commit_file(&scratch, "x", "first");
    let packed_path = scratch.git_dir().join("packed-refs");
    let _ = fs::remove_file(&packed_path);
    make_fifo(&packed_path);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "expected non-regular packed-refs error, got {fast:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(
            state,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "read_state must not fall back to git on FIFO packed-refs, got {state:?}"
    );
}

#[cfg(unix)]
#[test]
fn fifo_head_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-head");
    commit_file(&scratch, "x", "first");
    let head_path = scratch.git_dir().join("HEAD");
    fs::remove_file(&head_path).unwrap();
    make_fifo(&head_path);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected non-regular HEAD error from read_files_state, got {fast:?}"
    );

    let link = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            link,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected non-regular HEAD error from read_files_head_link, got {link:?}"
    );
}

#[cfg(unix)]
#[test]
fn fifo_loose_ref_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-loose-ref");
    commit_file(&scratch, "x", "first");
    let fifo_ref = scratch.git_dir().join("refs/heads/fifo-branch");
    make_fifo(&fifo_ref);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected non-regular loose ref error, got {fast:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_ref_files_fail_closed_without_following() {
    use std::os::unix::fs::symlink;

    let scratch = init_scratch("symlink-refs");
    let id = commit_file(&scratch, "x", "first");
    let target = scratch.root.join("outside-target");
    fs::write(&target, format!("{}\n", hex::encode(id.bytes()))).unwrap();

    // Symlinked loose ref file
    let loose_sym = scratch.git_dir().join("refs/heads/sym-branch");
    symlink(&target, &loose_sym).unwrap();
    let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            loose_res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked loose ref rejection, got {loose_res:?}"
    );
    fs::remove_file(&loose_sym).unwrap();

    // Symlinked packed-refs
    let packed_sym = scratch.git_dir().join("packed-refs");
    symlink(&target, &packed_sym).unwrap();
    let packed_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            packed_res,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "expected symlinked packed-refs rejection, got {packed_res:?}"
    );
    fs::remove_file(&packed_sym).unwrap();

    // Symlinked HEAD
    let head_path = scratch.git_dir().join("HEAD");
    fs::remove_file(&head_path).unwrap();
    symlink(&target, &head_path).unwrap();
    let head_state_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            head_state_res,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected symlinked HEAD rejection in read_files_state, got {head_state_res:?}"
    );
    let head_link_res = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            head_link_res,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected symlinked HEAD rejection in read_files_head_link, got {head_link_res:?}"
    );
}

#[test]
fn oversized_loose_ref_and_head_fail_closed() {
    let scratch = init_scratch("oversized-ref");
    commit_file(&scratch, "x", "first");
    let oversized = vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1];

    let loose_path = scratch.git_dir().join("refs/heads/huge");
    fs::write(&loose_path, &oversized).unwrap();
    let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            loose_res,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "expected oversized loose ref error, got {loose_res:?}"
    );
    fs::remove_file(&loose_path).unwrap();

    let head_path = scratch.git_dir().join("HEAD");
    fs::write(&head_path, &oversized).unwrap();
    let head_state_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            head_state_res,
            Err(CliError::GitData("Git HEAD exceeds size limit"))
        ),
        "expected oversized HEAD error in read_files_state, got {head_state_res:?}"
    );
    let head_link_res = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            head_link_res,
            Err(CliError::GitData("Git HEAD exceeds size limit"))
        ),
        "expected oversized HEAD error in read_files_head_link, got {head_link_res:?}"
    );
}

#[test]
fn oversized_packed_refs_falls_back_cleanly() {
    let scratch = init_scratch("oversized-packed-refs");
    commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_len = fs::metadata(scratch.git_dir().join("packed-refs"))
        .unwrap()
        .len();
    assert!(packed_len > 16);

    let mut budget = LooseRefBudget::default();
    let res = read_files_state_with_limits(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        packed_len - 1,
        None,
        &mut budget,
    )
    .unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "oversized packed-refs must fall back cleanly, got {res:?}"
    );
}

#[test]
fn deeply_nested_loose_ref_dirs_fall_back_without_recursion() {
    let scratch = init_scratch("deep-loose-dirs");
    let id = commit_file(&scratch, "x", "first");
    let mut dir = scratch.git_dir().join("refs/heads");
    for _ in 0..=MAX_LOOSE_REF_DEPTH {
        dir.push("a");
    }
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("leaf"), format!("{}\n", hex::encode(id.bytes()))).unwrap();

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "deeply nested loose ref directories must fall back, got {res:?}"
    );
}

#[test]
fn loose_ref_entry_budget_exhaustion_falls_back() {
    let scratch = init_scratch("loose-entry-budget");
    let id = commit_file(&scratch, "x", "first");
    let hex = format!("{}\n", hex::encode(id.bytes()));
    for i in 0..5 {
        fs::write(scratch.git_dir().join(format!("refs/heads/b{i}")), &hex).unwrap();
    }

    let mut tight_budget = LooseRefBudget {
        max_depth: MAX_LOOSE_REF_DEPTH,
        remaining_entries: 3,
    };
    let res = read_files_state_with_limits(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        MAX_PACKED_REFS_BYTES,
        None,
        &mut tight_budget,
    )
    .unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "exhausted loose ref entry budget must fall back, got {res:?}"
    );
}

#[test]
fn loose_lightweight_tags_flat_and_nested_use_fast_path() {
    let scratch = init_scratch("loose-tags-fast");
    let long_msg = format!(
        "first commit with enough repeated and varied text to trigger dynamic huffman compression\n\n{}",
        "the quick brown fox jumps over the lazy dog; ".repeat(16)
    );
    let first = commit_file(&scratch, "a", &long_msg);
    let second = commit_file(&scratch, "b", "short");
    let third = commit_file(&scratch, "c", "tip");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    let third_hex = hex::encode(third.bytes());

    // Also write a stored-zlib commit via LooseWriter (as `ord` does on export).
    let stored_body = format!(
        "tree {}\nauthor Test <test@example.invalid> 1700000000 +0000\ncommitter Test <test@example.invalid> 1700000000 +0000\n\nstored commit\n",
        output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]))
    );
    let writer = super::super::objects::LooseWriter::new(
        scratch.git_dir().join("objects"),
        ObjectFormat::Sha1,
    );
    let stored = writer
        .write(
            pqvcs_kernel::git::GitObjectType::Commit,
            stored_body.as_bytes(),
        )
        .unwrap();
    let stored_hex = hex::encode(stored.bytes());

    git_ok(&scratch, &["tag", "v1.0", &first_hex]);
    git_ok(&scratch, &["tag", "release/v2.0", &second_hex]);
    git_ok(&scratch, &["tag", "team/sub/tip", &third_hex]);
    git_ok(&scratch, &["tag", "exported/v3.0", &stored_hex]);

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&first));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/release/v2.0"),
        Some(&second)
    );
    assert_eq!(ref_get(&fast.refs, b"refs/tags/team/sub/tip"), Some(&third));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/exported/v3.0"),
        Some(&stored)
    );
    assert!(fast.raw_tag_oids.is_empty());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(fast.head, fallback.head);
    assert_eq!(fast.refs, fallback.refs);
    assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
}

#[test]
fn loose_lightweight_tag_to_packed_commit_uses_mapping_or_falls_back() {
    let scratch = init_scratch("loose-tag-packed-commit");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    // Pack all objects so `first` is no longer a loose object and not a branch tip.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let loose_obj = scratch
        .git_dir()
        .join("objects")
        .join(&first_hex[..2])
        .join(&first_hex[2..]);
    assert!(
        !loose_obj.exists(),
        "expected packed commit without loose copy"
    );

    git_ok(&scratch, &["tag", "v1.0", &first_hex]);

    // Without Mapping, an unmapped packed commit falls back cleanly.
    let without_mapping =
        read_files_state_with_mapping(&scratch.git_dir(), ObjectFormat::Sha1, false, None).unwrap();
    assert!(
        matches!(without_mapping, FastRead::Fallback),
        "unmapped packed commit must fall back, got {without_mapping:?}"
    );

    // With Mapping knowing `first`, the fast path succeeds without object I/O.
    let mut mapping = Mapping::empty();
    let rev =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rev");
    let record_id =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rec");
    let commit_rec = pqvcs_kernel::git::GitCommitRecord::new(
        first.clone(),
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nfirst\n".to_vec(),
        rev,
        pqvcs_kernel::git::Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&record_id, &commit_rec);

    let with_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        Some(&mapping),
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/v1.0"), Some(&first));
    assert!(state.raw_tag_oids.is_empty());
}

#[test]
fn loose_lightweight_tag_overrides_packed_annotated_tag_and_clears_raw_tag_oids() {
    let scratch = init_scratch("loose-overrides-packed-annotated");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated release", &first_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/v1.0").exists(),
        "expected v1.0 to be packed"
    );
    let packed_state = files_state(&scratch);
    assert_eq!(ref_get(&packed_state.refs, b"refs/tags/v1.0"), Some(&first));
    assert!(packed_state
        .raw_tag_oids
        .contains_key(b"refs/tags/v1.0".as_slice()));

    // Overwrite with a loose lightweight tag pointing to `second`.
    git_ok(&scratch, &["tag", "-f", "v1.0", &second_hex]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&second));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
        None,
        "stale packed annotated tag OID must be cleared"
    );
    assert_eq!(fast.raw_ref_oid(b"refs/tags/v1.0"), Some(&second));

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(fast.head, fallback.head);
    assert_eq!(fast.refs, fallback.refs);
    assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
}

#[test]
fn loose_annotated_non_commit_and_symbolic_tags_fall_back() {
    // 1. Loose annotated tag targeting a commit stays on the fast path.
    {
        let scratch = init_scratch("loose-annotated-tag");
        let head = commit_file(&scratch, "a", "first");
        git_ok(&scratch, &["tag", "-a", "v1.0", "-m", "annotated"]);
        let tag_oid = parse_git_id(
            ObjectFormat::Sha1,
            output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
        )
        .unwrap();
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        let FastRead::State(fast) = res else {
            panic!("commit-targeting loose annotated tag must stay on fast path, got {res:?}");
        };
        assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
        assert_eq!(
            ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
            Some(&tag_oid)
        );
        assert_eq!(fast.raw_ref_oid(b"refs/tags/v1.0"), Some(&tag_oid));

        if let Some(git) = find_git(&scratch) {
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
            assert_eq!(fast.head, fallback.head);
            assert_eq!(fast.refs, fallback.refs);
            assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
        }
    }

    // 2. Loose tag pointing to a blob
    {
        let scratch = init_scratch("loose-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(&scratch, &["tag", "blob-tag", &blob_hex]);
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose blob tag must fall back, got {res:?}"
        );
    }

    // 3. Loose tag pointing to a tree
    {
        let scratch = init_scratch("loose-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(&scratch, &["tag", "tree-tag", &tree_hex]);
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose tree tag must fall back, got {res:?}"
        );
    }

    // 4. Symbolic loose tag
    {
        let scratch = init_scratch("loose-symbolic-tag");
        commit_file(&scratch, "a", "first");
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/tags/sym-tag", "refs/heads/main"],
        );
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "symbolic loose tag must fall back, got {res:?}"
        );
    }
}

#[test]
fn loose_annotated_tag_chains_peel_within_limit_and_fall_back_past_limit() {
    let scratch = init_scratch("loose-annotated-tag-chains");
    let head = commit_file(&scratch, "a", "first");

    // Create a 3-deep chain: t3 -> t2 -> t1 -> head
    git_ok(&scratch, &["tag", "-a", "t1", "-m", "level 1"]);
    git_ok(&scratch, &["tag", "-a", "t2", "-m", "level 2", "t1"]);
    git_ok(&scratch, &["tag", "-a", "t3", "-m", "level 3", "t2"]);

    let t3_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/t3"])).as_bytes(),
    )
    .unwrap();

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/t3"), Some(&head));
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/t3"), Some(&t3_oid));
    assert_eq!(fast.raw_ref_oid(b"refs/tags/t3"), Some(&t3_oid));

    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Extend the chain to depth 9 (exceeding MAX_TAG_PEEL_DEPTH = 8).
    let mut prev = "t3".to_string();
    for level in 4..=9 {
        let name = format!("t{level}");
        git_ok(
            &scratch,
            &["tag", "-a", &name, "-m", &format!("level {level}"), &prev],
        );
        prev = name;
    }
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "tag chain exceeding peel depth limit must fall back, got {res:?}"
    );
}

#[test]
fn loose_annotated_tag_overrides_packed_tags_and_case_collisions() {
    let scratch = init_scratch("loose-annotated-overrides-packed");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    // Start with one packed lightweight tag and one packed annotated tag.
    git_ok(&scratch, &["tag", "light-to-ann", &first_hex]);
    git_ok(
        &scratch,
        &["tag", "-a", "ann-to-ann", "-m", "old ann", &first_hex],
    );
    git_ok(
        &scratch,
        &["tag", "-a", "CaseTag", "-m", "upper", &first_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Override both with loose annotated tags pointing to `second`.
    git_ok(
        &scratch,
        &[
            "tag",
            "-f",
            "-a",
            "light-to-ann",
            "-m",
            "new ann over light",
            &second_hex,
        ],
    );
    git_ok(
        &scratch,
        &[
            "tag",
            "-f",
            "-a",
            "ann-to-ann",
            "-m",
            "new ann over ann",
            &second_hex,
        ],
    );

    let light_to_ann_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/light-to-ann"])).as_bytes(),
    )
    .unwrap();
    let ann_to_ann_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/ann-to-ann"])).as_bytes(),
    )
    .unwrap();

    let fast = files_state(&scratch);
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/light-to-ann"),
        Some(&second)
    );
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/light-to-ann"),
        Some(&light_to_ann_oid)
    );
    assert_eq!(ref_get(&fast.refs, b"refs/tags/ann-to-ann"), Some(&second));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/ann-to-ann"),
        Some(&ann_to_ann_oid)
    );

    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Write a lowercase loose annotated tag colliding with packed `CaseTag` under ignorecase=true.
    let lower_tag_oid = {
        git_ok(
            &scratch,
            &["tag", "-a", "casetag", "-m", "lower", &second_hex],
        );
        parse_git_id(
            ObjectFormat::Sha1,
            output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/casetag"])).as_bytes(),
        )
        .unwrap()
    };
    let FastRead::State(folded_state) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, true).unwrap()
    else {
        panic!("expected FastRead::State with ignorecase=true");
    };
    assert_eq!(ref_get(&folded_state.refs, b"refs/tags/CaseTag"), None);
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/CaseTag"),
        None
    );
    assert_eq!(
        ref_get(&folded_state.refs, b"refs/tags/casetag"),
        Some(&second)
    );
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/casetag"),
        Some(&lower_tag_oid)
    );
}

#[test]
fn loose_annotated_tag_to_packed_commit_uses_mapping_or_falls_back() {
    let scratch = init_scratch("loose-ann-tag-packed-commit");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    // Pack all objects so `first` is packed and not a branch tip.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let loose_commit = scratch
        .git_dir()
        .join("objects")
        .join(&first_hex[..2])
        .join(&first_hex[2..]);
    assert!(
        !loose_commit.exists(),
        "expected packed commit without loose copy"
    );

    // Create a loose annotated tag targeting the packed commit `first`.
    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated packed", &first_hex],
    );
    let tag_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
    )
    .unwrap();

    // Without Mapping, the unmapped packed commit target must fall back cleanly.
    let without_mapping =
        read_files_state_with_mapping(&scratch.git_dir(), ObjectFormat::Sha1, false, None).unwrap();
    assert!(
        matches!(without_mapping, FastRead::Fallback),
        "loose annotated tag to unmapped packed commit must fall back, got {without_mapping:?}"
    );

    // With Mapping knowing `first`, the fast path succeeds and records `raw_tag_oids`.
    let mut mapping = Mapping::empty();
    let rev =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rev");
    let record_id =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rec");
    let commit_rec = pqvcs_kernel::git::GitCommitRecord::new(
        first.clone(),
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nfirst\n".to_vec(),
        rev,
        pqvcs_kernel::git::Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&record_id, &commit_rec);

    let with_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        Some(&mapping),
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/v1.0"), Some(&first));
    assert_eq!(
        ref_get(&state.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );

    // Repack the tag object itself while keeping refs/tags/v1.0 loose: must fall back.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());
    let packed_tag_obj = read_files_state_with_mapping(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        Some(&mapping),
    )
    .unwrap();
    assert!(
        matches!(packed_tag_obj, FastRead::Fallback),
        "loose ref to packed tag object must fall back, got {packed_tag_obj:?}"
    );
}

#[test]
fn loose_annotated_non_commit_cyclic_and_malformed_tags_fall_back() {
    // 1. Loose annotated tag targeting a blob
    {
        let scratch = init_scratch("loose-ann-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(
            &scratch,
            &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
        );
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose annotated blob tag must fall back, got {res:?}"
        );
    }

    // 2. Loose annotated tag targeting a tree
    {
        let scratch = init_scratch("loose-ann-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(
            &scratch,
            &["tag", "-a", "tree-ann", "-m", "annotated tree", &tree_hex],
        );
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose annotated tree tag must fall back, got {res:?}"
        );
    }

    // 3. Cyclic loose tag objects (A -> B -> A) and malformed tag headers
    {
        let scratch = init_scratch("loose-ann-cycle-and-malformed");
        commit_file(&scratch, "a", "first");
        let objects_dir = scratch.git_dir().join("objects");
        let writer =
            super::super::objects::LooseWriter::new(objects_dir.clone(), ObjectFormat::Sha1);

        // Write a malformed tag (missing `type` line) and point a loose ref at it.
        let malformed = writer
            .write(
                pqvcs_kernel::git::GitObjectType::Tag,
                b"object 0000000000000000000000000000000000000001\nnotype commit\n",
            )
            .unwrap();
        fs::write(
            scratch.git_dir().join("refs/tags/malformed"),
            format!("{}\n", hex::encode(malformed.bytes())),
        )
        .unwrap();
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "malformed loose tag header must fall back, got {res:?}"
        );
        fs::remove_file(scratch.git_dir().join("refs/tags/malformed")).unwrap();

        // Construct a synthetic self-referential cycle at a fixed loose object path.
        let id_a = GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap();
        let id_b = GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap();
        let write_at = |id: &GitId, target: &GitId| {
            let body = format!(
                "object {}\ntype tag\ntag cyc\ntagger T <t@e> 0 +0000\n\ncyc\n",
                hex::encode(target.bytes())
            );
            let tmp_id = writer
                .write(pqvcs_kernel::git::GitObjectType::Tag, body.as_bytes())
                .unwrap();
            let tmp_hex = hex::encode(tmp_id.bytes());
            let src = objects_dir.join(&tmp_hex[..2]).join(&tmp_hex[2..]);
            let dst_hex = hex::encode(id.bytes());
            let dst_dir = objects_dir.join(&dst_hex[..2]);
            fs::create_dir_all(&dst_dir).unwrap();
            fs::copy(&src, dst_dir.join(&dst_hex[2..])).unwrap();
        };
        write_at(&id_a, &id_b);
        write_at(&id_b, &id_a);
        fs::write(
            scratch.git_dir().join("refs/tags/cycle"),
            format!("{}\n", hex::encode(id_a.bytes())),
        )
        .unwrap();
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "cyclic loose tag chain must fall back, got {res:?}"
        );
    }
}

#[test]
fn loose_annotated_tag_sha256_uses_fast_path() {
    let scratch = Scratch::new("loose-ann-sha256");
    let sha256_dir = scratch.work.clone();
    let mut init_cmd = Command::new("git");
    isolate(&mut init_cmd, &scratch);
    let init = init_cmd
        .current_dir(&sha256_dir)
        .args(["init", "--object-format=sha256", "-b", "main", "-q"])
        .output()
        .unwrap();
    if !init.status.success() {
        // Older Git without SHA-256 support; skip gracefully.
        return;
    }
    for args in [
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.invalid"][..],
        &["config", "commit.gpgsign", "false"][..],
        &["config", "tag.gpgsign", "false"][..],
    ] {
        git_ok(&scratch, args);
    }
    fs::write(sha256_dir.join("a"), "hello\n").unwrap();
    git_ok(&scratch, &["add", "a"]);
    git_ok(&scratch, &["commit", "-m", "first", "-q"]);
    git_ok(&scratch, &["tag", "-a", "v1.0", "-m", "sha256 annotated"]);

    let head = parse_git_id(
        ObjectFormat::Sha256,
        output_text(&git_ok(&scratch, &["rev-parse", "HEAD"])).as_bytes(),
    )
    .unwrap();
    let tag_oid = parse_git_id(
        ObjectFormat::Sha256,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
    )
    .unwrap();

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha256, false).unwrap();
    let FastRead::State(fast) = res else {
        panic!("SHA-256 loose annotated tag must stay on fast path, got {res:?}");
    };
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );
}

#[test]
fn packed_annotated_blob_tag_falls_back_and_does_not_poison_known_commits() {
    let scratch = init_scratch("packed-annotated-blob-tag");
    let head = commit_file(&scratch, "a", "first");
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
    git_ok(
        &scratch,
        &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/blob-ann").exists(),
        "expected blob-ann to be packed"
    );

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed annotated blob tag must fall back, got {res:?}"
    );

    // A loose lightweight tag targeting the same blob must also fall back
    // (the packed annotated blob tag must not seed `known_commits`).
    git_ok(&scratch, &["tag", "blob-loose", &blob_hex]);
    let res_with_loose = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res_with_loose, FastRead::Fallback),
        "loose blob tag alongside packed annotated blob tag must fall back, got {res_with_loose:?}"
    );

    // Fallback via `read_state` skips both non-commit tags cleanly.
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&head));
    assert_eq!(ref_get(&state.refs, b"refs/tags/blob-ann"), None);
    assert_eq!(ref_get(&state.refs, b"refs/tags/blob-loose"), None);
}

#[test]
fn packed_lightweight_tree_tag_falls_back() {
    let scratch = init_scratch("packed-lightweight-tree-tag");
    let head = commit_file(&scratch, "a", "first");
    let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
    git_ok(&scratch, &["tag", "tree-tag", &tree_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/tree-tag").exists(),
        "expected tree-tag to be packed"
    );

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed lightweight tree tag must fall back, got {res:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&head));
    assert_eq!(ref_get(&state.refs, b"refs/tags/tree-tag"), None);
}

#[test]
fn packed_non_commit_tag_falls_back_when_refs_tags_dir_is_absent() {
    let scratch = init_scratch("packed-non-commit-no-tags-dir");
    commit_file(&scratch, "a", "first");
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
    git_ok(
        &scratch,
        &["tag", "-a", "blob-tag", "-m", "blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    let tags_dir = scratch.git_dir().join("refs/tags");
    if tags_dir.exists() {
        fs::remove_dir_all(&tags_dir).unwrap();
    }
    assert!(
        !tags_dir.exists(),
        "expected refs/tags directory to be absent"
    );

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed non-commit tag must fall back even when refs/tags is absent, got {res:?}"
    );
}

#[test]
fn packed_commit_tags_stay_on_fast_path_and_unmapped_packed_commit_falls_back() {
    let scratch = init_scratch("packed-commit-tags-fast");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "ann-first", "-m", "first", &first_hex],
    );
    git_ok(&scratch, &["tag", "light-second", &second_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Remove refs/tags dir to verify packed commit tags still stay on the fast path.
    let tags_dir = scratch.git_dir().join("refs/tags");
    if tags_dir.exists() {
        fs::remove_dir_all(&tags_dir).unwrap();
    }

    // `first` is a loose commit object and `second` is the tip of `refs/heads/main`.
    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/ann-first"), Some(&first));
    assert!(fast
        .raw_tag_oids
        .contains_key(b"refs/tags/ann-first".as_slice()));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/light-second"),
        Some(&second)
    );
    assert!(!fast
        .raw_tag_oids
        .contains_key(b"refs/tags/light-second".as_slice()));

    // Repack all objects so `first` is no longer loose and not referenced by any branch.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let without_mapping =
        read_files_state_with_mapping(&scratch.git_dir(), ObjectFormat::Sha1, false, None).unwrap();
    assert!(
        matches!(without_mapping, FastRead::Fallback),
        "packed tag to unmapped packed commit must fall back, got {without_mapping:?}"
    );

    // With Mapping knowing `first`, the fast path succeeds again.
    let mut mapping = Mapping::empty();
    let rev =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rev");
    let record_id =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rec");
    let commit_rec = pqvcs_kernel::git::GitCommitRecord::new(
        first.clone(),
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nfirst\n".to_vec(),
        rev,
        pqvcs_kernel::git::Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&record_id, &commit_rec);

    let with_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        Some(&mapping),
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed tag commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/ann-first"), Some(&first));
    assert_eq!(
        ref_get(&state.refs, b"refs/tags/light-second"),
        Some(&second)
    );
}

#[test]
fn loose_commit_tag_shadowing_packed_non_commit_tag_stays_on_fast_path() {
    let scratch = init_scratch("loose-commit-shadows-packed-blob");
    let head = commit_file(&scratch, "a", "first");
    let head_hex = hex::encode(head.bytes());
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));

    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/v1.0").exists(),
        "expected v1.0 to be packed"
    );

    // Shadow the packed non-commit tag with a loose lightweight commit tag.
    git_ok(&scratch, &["tag", "-f", "v1.0", &head_hex]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"), None);

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(fast.head, fallback.head);
    assert_eq!(fast.refs, fallback.refs);
    assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
}

#[test]
fn loose_tag_depth_and_budget_exhaustion_fall_back() {
    // Depth exhaustion under .git/refs/tags
    {
        let scratch = init_scratch("deep-loose-tags");
        let id = commit_file(&scratch, "a", "first");
        let mut dir = scratch.git_dir().join("refs/tags");
        for _ in 0..=MAX_LOOSE_REF_DEPTH {
            dir.push("a");
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("leaf"), format!("{}\n", hex::encode(id.bytes()))).unwrap();
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "deeply nested loose tag dirs must fall back, got {res:?}"
        );
    }

    // Entry budget exhaustion under .git/refs/tags
    {
        let scratch = init_scratch("budget-loose-tags");
        let id = commit_file(&scratch, "a", "first");
        let hex = format!("{}\n", hex::encode(id.bytes()));
        for i in 0..5 {
            fs::write(scratch.git_dir().join(format!("refs/tags/t{i}")), &hex).unwrap();
        }
        let mut tight_budget = LooseRefBudget {
            max_depth: MAX_LOOSE_REF_DEPTH,
            remaining_entries: 3,
        };
        let res = read_files_state_with_limits(
            &scratch.git_dir(),
            ObjectFormat::Sha1,
            false,
            MAX_PACKED_REFS_BYTES,
            None,
            &mut tight_budget,
        )
        .unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "exhausted loose tag entry budget must fall back, got {res:?}"
        );
    }
}

#[test]
fn oversized_loose_tag_fails_closed_without_spawning_git() {
    let scratch = init_scratch("oversized-loose-tag");
    commit_file(&scratch, "a", "first");
    let oversized = vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1];
    let nested_dir = scratch.git_dir().join("refs/tags/release");
    fs::create_dir_all(&nested_dir).unwrap();
    let tag_path = nested_dir.join("huge");
    fs::write(&tag_path, &oversized).unwrap();

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "expected oversized loose tag error, got {fast:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(
            state,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "read_state must fail closed on oversized loose tag, got {state:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_and_fifo_loose_tags_fail_closed_without_spawning_git() {
    use std::os::unix::fs::symlink;

    let scratch = init_scratch("symlink-fifo-loose-tags");
    let id = commit_file(&scratch, "a", "first");
    let target = scratch.root.join("outside-tag-target");
    fs::write(&target, format!("{}\n", hex::encode(id.bytes()))).unwrap();

    let nested_dir = scratch.git_dir().join("refs/tags/release");
    fs::create_dir_all(&nested_dir).unwrap();

    // 1. Symlinked nested loose tag file
    let sym_tag = nested_dir.join("sym-tag");
    symlink(&target, &sym_tag).unwrap();
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked loose tag rejection, got {res:?}"
    );
    fs::remove_file(&sym_tag).unwrap();

    // 2. FIFO nested loose tag file
    let fifo_tag = nested_dir.join("fifo-tag");
    make_fifo(&fifo_tag);
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected FIFO loose tag rejection, got {res:?}"
    );
    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git);
        assert!(
            matches!(
                state,
                Err(CliError::GitData("Git loose ref is not a regular file"))
            ),
            "read_state must not fall back to git on FIFO loose tag, got {state:?}"
        );
    }
    fs::remove_file(&fifo_tag).unwrap();

    // 3. Symlink replacing .git/refs/tags itself
    let tags_dir = scratch.git_dir().join("refs/tags");
    fs::remove_dir_all(&tags_dir).unwrap();
    symlink(&target, &tags_dir).unwrap();
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked refs/tags rejection, got {res:?}"
    );
    fs::remove_file(&tags_dir).unwrap();

    // 4. FIFO replacing .git/refs/tags itself
    make_fifo(&tags_dir);
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected FIFO refs/tags rejection, got {res:?}"
    );
    fs::remove_file(&tags_dir).unwrap();
}

#[test]
fn ignorecase_files_state_deduplicates_loose_over_packed_and_resolves_mixed_case_head() {
    let scratch = init_scratch("ignorecase-packed-loose-head");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    // Pack `refs/heads/main` at `first`, then write a loose `refs/heads/Main`
    // at `second` and point `HEAD` at `refs/heads/MAIN`.
    git_ok(&scratch, &["update-ref", "refs/heads/main", &first_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    let loose_main = scratch.git_dir().join("refs/heads/Main");
    fs::write(&loose_main, format!("{second_hex}\n")).unwrap();
    fs::write(scratch.git_dir().join("HEAD"), b"ref: refs/heads/MAIN\n").unwrap();

    // With `ignorecase = true`, loose `refs/heads/Main` replaces packed
    // `refs/heads/main` and `HEAD` resolves to `Attached(refs/heads/Main)`.
    let FastRead::State(state) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, true).unwrap()
    else {
        panic!("expected FastRead::State");
    };
    assert_eq!(state.refs.len(), 1, "{:?}", state.refs);
    assert_eq!(ref_get(&state.refs, b"refs/heads/Main"), Some(&second));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), None);
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/Main".to_vec()));

    // With `ignorecase = false`, exact-byte behavior keeps both entries and
    // treats `refs/heads/MAIN` as unborn.
    let FastRead::State(exact) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap()
    else {
        panic!("expected FastRead::State");
    };
    assert_eq!(exact.head, HeadState::Unborn(b"refs/heads/MAIN".to_vec()));
}

#[test]
fn ignorecase_read_head_fallback_resolves_mixed_case_head_on_files_only() {
    let scratch = init_scratch("ignorecase-head-fallback");
    let first = commit_file(&scratch, "x", "first");
    fs::write(scratch.git_dir().join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let mut refs = BTreeMap::new();
    refs.insert(b"refs/heads/main".to_vec(), first);

    let mut files_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    files_cfg.ignorecase = true;
    assert_eq!(
        read_head_fallback(&scratch.git_dir(), &files_cfg, &git, &refs).unwrap(),
        (HeadState::Attached(b"refs/heads/main".to_vec()), None)
    );

    let mut exact_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    exact_cfg.ignorecase = false;
    assert_eq!(
        read_head_fallback(&scratch.git_dir(), &exact_cfg, &git, &refs).unwrap(),
        (HeadState::Unborn(b"refs/heads/Main".to_vec()), None)
    );
}

fn assert_unmanaged_symbolic_head_resolution(name: &str, init_args: &[&str], storage: RefStorage) {
    let scratch = init_repo(name, init_args);
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(
        &scratch,
        &[
            "update-ref",
            "refs/custom/feature",
            &hex::encode(second.bytes()),
        ],
    );
    git_ok(
        &scratch,
        &["update-ref", "refs/heads/main", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/feature"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, storage);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.head,
        HeadState::Attached(b"refs/custom/feature".to_vec())
    );
    assert_eq!(state.head_commit(), Some(&second));
    assert!(!state.refs.contains_key(b"refs/custom/feature".as_slice()));
    let (head_only, head_commit_only) =
        read_head_and_commit(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        head_only,
        HeadState::Attached(b"refs/custom/feature".to_vec())
    );
    assert_eq!(head_commit_only, Some(second));

    // Dangling unmanaged symbolic ref must report Unborn, never Attached without a commit.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/missing"]);
    let dangling = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        dangling.head,
        HeadState::Unborn(b"refs/custom/missing".to_vec())
    );
    assert_eq!(dangling.head_commit(), None);
    let (dangling_head, dangling_commit) =
        read_head_and_commit(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        dangling_head,
        HeadState::Unborn(b"refs/custom/missing".to_vec())
    );
    assert_eq!(dangling_commit, None);
}

#[test]
fn unmanaged_symbolic_head_resolves_commit_in_files_repo() {
    assert_unmanaged_symbolic_head_resolution("unmanaged-head-files", &[], RefStorage::Files);
}

#[test]
fn unmanaged_symbolic_head_resolves_commit_in_reftable_repo() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable unmanaged HEAD test: installed git is older than 2.45");
        return;
    }
    assert_unmanaged_symbolic_head_resolution(
        "unmanaged-head-reftable",
        &["--ref-format=reftable"],
        RefStorage::Reftable,
    );
}

#[test]
fn files_ref_present_verifies_exact_component_spelling_when_ignorecase() {
    let scratch = init_scratch("ignorecase-ref-present");
    let first = commit_file(&scratch, "x", "first");
    let git_dir = scratch.git_dir();
    fs::create_dir_all(git_dir.join("refs/heads/Topic")).unwrap();
    fs::write(
        git_dir.join("refs/heads/Topic/Main"),
        format!("{}\n", hex::encode(first.bytes())),
    )
    .unwrap();

    assert!(files_ref_present(&git_dir, b"refs/heads/Topic/Main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/topic/main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/Topic/main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/topic/Main", true).unwrap());
}

#[test]
fn head_link_matches_mixed_case_only_when_ignorecase() {
    let link = HeadLink::Symbolic(b"refs/heads/Main".to_vec());
    let state = HeadState::Attached(b"refs/heads/main".to_vec());
    assert!(head_link_matches(&link, &state, true));
    assert!(!head_link_matches(&link, &state, false));
}

#[test]
fn packed_refs_skips_unmanaged_hex_decode_and_falls_back_on_malformed() {
    let valid_oid = "0123456789abcdef0123456789abcdef01234567";
    let parked_oid = "fedcba9876543210fedcba9876543210fedcba98";
    let mut data = String::from("# pack-refs with: peeled fully-peeled sorted\n");
    for i in 0..200 {
        data.push_str(&format!("{valid_oid} refs/notes/n{i}\n"));
        data.push_str(&format!("^{valid_oid}\n"));
        data.push_str(&format!("{valid_oid} refs/pull/{i}/head\n"));
    }
    data.push_str(&format!("{valid_oid} refs/heads/main\n"));
    data.push_str(&format!("{parked_oid} refs/ord/parked/main/1\n"));

    let (parsed, raw_tag_oids) = packed_refs(data.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(raw_tag_oids.is_empty());
    assert_eq!(
        parsed.get(b"refs/heads/main".as_slice()),
        Some(&parse_git_id(ObjectFormat::Sha1, valid_oid.as_bytes()).unwrap())
    );
    assert_eq!(
        parsed.get(b"refs/ord/parked/main/1".as_slice()),
        Some(&parse_git_id(ObjectFormat::Sha1, parked_oid.as_bytes()).unwrap())
    );

    // Malformed hex on an unmanaged line must still trigger fallback.
    let bad_hex = format!(
        "{valid_oid} refs/heads/main\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz refs/notes/bad\n"
    );
    assert!(packed_refs(bad_hex.as_bytes(), ObjectFormat::Sha1).is_err());

    // Wrong OID length on an unmanaged line must still trigger fallback.
    let short_hex = format!("{valid_oid} refs/heads/main\n01234567 refs/pull/bad/head\n");
    assert!(packed_refs(short_hex.as_bytes(), ObjectFormat::Sha1).is_err());
}

#[cfg(unix)]
#[test]
fn symbolic_head_update_on_git_2_34_to_2_45_invokes_no_rev_parse() {
    let scratch = init_scratch("legacy-head-symref");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "topic"]);
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let real_exe = real.exe().display().to_string();
    let log_path = scratch.root.join("git-calls.log");
    let unix_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"version\" ]; then\n\
             echo \"git version 2.45.0\"\n\
             exit 0\n\
           fi\n\
         done\n\
         exec \"{}\" \"$@\"\n",
        log_path.display(),
        real_exe
    );
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("refs-2-45-wrap");
    let wrapper = crate::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-2-45-wrap",
        &unix_script,
        "@echo off\r\n",
    );
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    assert_eq!(git.version(), (2, 45, 0));
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Clear log after Git::find's `version` call.
    let _ = fs::write(&log_path, "");
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(&cfg, &git, &[], Some(&head), "legacy symref").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/topic".to_vec())
    );

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.contains("rev-parse"),
        "symbolic HEAD update on Git 2.34-2.45 must not spawn rev-parse; logged:\n{logged}"
    );

    // Detached -> Attached on 2.45 should also invoke no rev-parse.
    let first_hex = hex::encode(first.bytes());
    git_ok(&scratch, &["checkout", "-q", "--detach", &first_hex]);
    let _ = fs::write(&log_path, "");
    let reattach = HeadUpdate {
        old: HeadState::Detached(first),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    transaction(&cfg, &git, &[], Some(&reattach), "legacy reattach").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.contains("rev-parse"),
        "reattach HEAD update on Git 2.34-2.45 must not spawn rev-parse; logged:\n{logged}"
    );
}

#[cfg(unix)]
#[test]
fn unified_transaction_updates_refs_and_head_in_one_subprocess_and_detects_move() {
    let scratch = init_scratch("unified-txn");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    if real.version() < SYMREF_TXN_VERSION {
        return;
    }
    let real_exe = real.exe().display().to_string();
    let log_path = scratch.root.join("unified-calls.log");
    let unix_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         exec \"{}\" \"$@\"\n",
        log_path.display(),
        real_exe
    );
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("refs-unified-wrap");
    let wrapper = crate::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-unified-wrap",
        &unix_script,
        "@echo off\r\n",
    );
    let mut env = crate::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Create refs/heads/topic AND move HEAD -> refs/heads/topic in one transaction.
    let _ = fs::write(&log_path, "");
    let updates = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "unified").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/topic".to_vec())
    );
    assert!(ref_exists(&scratch, "refs/heads/topic"));

    let logged = fs::read_to_string(&log_path).unwrap();
    let calls: Vec<&str> = logged.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        calls.len(),
        1,
        "unified ref+HEAD transaction should spawn exactly one git subprocess; got:\n{logged}"
    );
    assert!(
        calls[0].contains("update-ref --stdin -z"),
        "expected update-ref --stdin -z, got: {}",
        calls[0]
    );

    // Concurrent HEAD move must return RefError::Moved and leave refs untouched.
    let updates_moved = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: Some(second),
        old: None,
    }];
    let stale_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/other".to_vec()),
    };
    let err = transaction(&cfg, &git, &updates_moved, Some(&stale_head), "stale");
    assert!(
        matches!(err, Err(RefError::Moved)),
        "stale HEAD in unified transaction must return RefError::Moved, got {err:?}"
    );
    assert!(
        !ref_exists(&scratch, "refs/heads/other"),
        "atomic rollback must leave refs/heads/other uncreated"
    );
}

#[test]
fn flush_barriers_skips_unchanged_packed_refs_on_pure_branch_update() {
    let scratch = init_scratch("flush-packed-refs-scope");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    git_ok(&scratch, &["branch", "other", &hex::encode(first.bytes())]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_path = scratch.git_dir().join("packed-refs");
    assert!(packed_path.is_file());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Pure branch update (no deletions): packed-refs must not be fsynced.
    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "pure update").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&scratch.git_dir().join("refs/heads/main")),
        "updated loose ref must be fsynced: {synced:?}"
    );
    assert!(
        !synced.contains(&packed_path),
        "unchanged packed-refs must not be fsynced on pure branch update: {synced:?}"
    );

    // Deletion: packed-refs MUST be fsynced.
    file_sync_log::take();
    let delete = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete branch").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&packed_path),
        "packed-refs must be fsynced on ref deletion: {synced:?}"
    );
}

#[test]
fn flush_barriers_skips_unchanged_historical_reftable_files() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable flush barrier test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("flush-reftable-scope", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let reftable_dir = scratch.git_dir().join("reftable");

    // Record existing table files before the transaction.
    let before_tables: BTreeSet<OsString> = fs::read_dir(&reftable_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .filter(|name| name != OsStr::new("tables.list"))
        .collect();
    assert!(
        !before_tables.is_empty(),
        "expected at least one historical reftable file"
    );

    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "reftable update").unwrap();
    let synced = file_sync_log::take();

    let tables_list = reftable_dir.join("tables.list");
    assert!(
        synced.contains(&tables_list),
        "tables.list must be fsynced: {synced:?}"
    );
    let after_tables: BTreeSet<OsString> = fs::read_dir(&reftable_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .filter(|name| name != OsStr::new("tables.list"))
        .collect();
    // Every unchanged historical table that still exists must not be fsynced.
    for historical in before_tables.intersection(&after_tables) {
        let path = reftable_dir.join(historical);
        assert!(
            !synced.contains(&path),
            "unchanged historical reftable {path:?} should not be fsynced: {synced:?}"
        );
    }
    // Every newly created table file MUST be fsynced.
    for created in after_tables.difference(&before_tables) {
        let path = reftable_dir.join(created);
        assert!(
            synced.contains(&path),
            "newly created reftable {path:?} must be fsynced: {synced:?}"
        );
    }
}

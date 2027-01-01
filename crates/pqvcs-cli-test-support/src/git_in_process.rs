//! In-process `RunContext` helpers for colocated Git bridge integration tests.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use super::OrdHarness;

/// Installs thread-local [`pqvcs_cli::test_env::EnvGuard`] overrides mirroring
/// [`super::git::isolate_git`] so in-process colocated Git commands stay
/// isolated from host Git configuration without mutating process-global
/// environment variables.
pub fn isolate_git_env(ord: &OrdHarness) -> pqvcs_cli::test_env::EnvGuard {
    pqvcs_cli::register_runtime_hooks();
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.set("HOME", ord.dir());
    env.set("USERPROFILE", ord.dir());
    env.set("XDG_CONFIG_HOME", ord.dir().join(".config"));
    env.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
    env.set("PQVCS_KEY_DIR", ord.key_dir());
    env.set("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir());
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Ord Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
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
        "ORD_GIT",
        "ORD_TEST_INDEX_RETRY_MS",
        "FAKE_GIT_CONFIG_OUTPUT",
        "FAKE_GIT_CAT_FILE_OUTPUT",
        "TEST_GIT_MODE",
        "TEST_GIT_READY",
        "TEST_GIT_RELEASE",
    ] {
        env.remove(variable);
    }
    env
}

/// Runs `ord init` in-process with isolated Git environment overrides.
pub fn init_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::init::InitArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::init::init(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord init failed: {error}"));
}

/// Runs default `ord init` (colocated Git enabled) in-process.
pub fn init_default_in_process(ord: &OrdHarness) {
    init_in_process(
        ord,
        &pqvcs_cli::commands::init::InitArgs {
            git: false,
            no_git: false,
            strict: false,
            sha512: false,
            directory: None,
        },
    );
}

/// Runs `ord save` in-process with isolated Git environment overrides.
pub fn save_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::save::SaveArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::save::save(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord save failed: {error}"));
}

/// Runs `ord save -m <message>` in-process with isolated Git environment overrides.
pub fn save_message_in_process(ord: &OrdHarness, message: &str, allow_empty: bool) {
    save_in_process(
        ord,
        &pqvcs_cli::commands::save::SaveArgs {
            message: (Some(message.to_owned())).into(),
            include: Vec::new(),
            allow_empty,
            amend: false,
            fixup: None,
            squash: None,
            no_rebase: false,
            no_verify: false,
            verbose: false,
            patch: false,
            dry_run: false,
            paths: Vec::new(),
        },
    );
}

/// Runs `ord save` in-process with an explicit Git shim executable and
/// thread-local environment overrides, returning the command result.
pub fn try_save_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::save::SaveArgs,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<(), pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context(ord).with_git_executable(git_exe);
    pqvcs_cli::commands::save::save(args, &ctx)
}

/// Runs `ord undo` in-process with isolated Git environment overrides.
pub fn undo_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::undo::undo(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo failed: {error}"));
}

/// Runs `ord undo --run` in-process with isolated Git environment overrides.
pub fn undo_run_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::undo_run::undo_run(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo --run failed: {error}"));
}

/// Runs `ord status` in-process, discarding rendered output to avoid flooding
/// parallel property test stdout.
pub fn status_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::status::StatusArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
}

/// Runs `ord status` in-process and returns its rendered output without
/// touching global standard output.
pub fn status_output_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::status::StatusArgs,
) -> String {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut out = Vec::new();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut out)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
    String::from_utf8(out).expect("ord status output is valid UTF-8")
}

/// Runs `ord status` in-process with an optional explicit Git shim executable
/// and custom thread-local environment overrides, discarding rendered output.
pub fn try_status_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::status::StatusArgs,
    git_exe: Option<&Path>,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<(), pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let mut ctx = super::run_context(ord);
    if let Some(exe) = git_exe {
        ctx = ctx.with_git_executable(exe);
    }
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
}

/// Runs `ord git sync` in-process with an explicit Git shim executable and
/// custom thread-local environment overrides, returning any
/// [`pqvcs_cli::CliError`] to the caller.
pub fn try_git_sync_with_git_shim_in_process(
    ord: &OrdHarness,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<(), pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context(ord).with_git_executable(git_exe);
    pqvcs_cli::commands::git::git(
        &pqvcs_cli::commands::git::GitCommand::Sync(pqvcs_cli::commands::git::SyncArgs::default()),
        &ctx,
    )
}

/// Runs `ord agent` in-process while spawning the real target child process.
pub fn run_agent_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::agent::AgentArgs,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<i32, pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context_with_child_dir(ord);
    pqvcs_cli::commands::agent::run_agent_in_process(args, &ctx)
}

/// Creates Git branch `refs/heads/<name>` from commit OID `from` with `files`
/// written as loose blobs/trees/commit in-process (spawning zero Git processes)
/// and returns the new commit's lowercase hex OID.
pub fn write_loose_branch(
    ord: &OrdHarness,
    from: &str,
    name: &str,
    files: &[(&str, Vec<u8>)],
) -> String {
    let from_id = super::git::git_id_from_hex(from);
    let format = from_id.format();
    let git = pqvcs_cli::git::binary::Git::find(&ord.work()).unwrap();
    let mut cat = pqvcs_cli::git::objects::CatFile::start(&git).unwrap();
    let (kind, commit_body) = cat
        .read(&from_id)
        .unwrap()
        .unwrap_or_else(|| panic!("parent commit {from} missing"));
    assert_eq!(kind, pqvcs_kernel::git::GitObjectType::Commit);
    let parsed = pqvcs_kernel::git::parse_commit_body(format, &commit_body).unwrap();
    let (tree_kind, base_tree_body) = cat
        .read(&parsed.tree)
        .unwrap()
        .expect("parent commit tree missing");
    assert_eq!(tree_kind, pqvcs_kernel::git::GitObjectType::Tree);
    let mut entries = pqvcs_cli::git::objects::parse_tree(format, &base_tree_body).unwrap();

    let objects_dir = git.common_dir().join("objects");
    let writer = pqvcs_cli::git::objects::LooseWriter::new(objects_dir, format);
    for (path, bytes) in files {
        assert!(
            !path.contains('/'),
            "write_loose_branch currently expects top-level file paths, got {path}"
        );
        let blob_id = writer
            .write(pqvcs_kernel::git::GitObjectType::Blob, bytes)
            .unwrap();
        let name_bytes = path.as_bytes();
        if let Some(existing) = entries.iter_mut().find(|e| e.name == name_bytes) {
            existing.mode = 0o100_644;
            existing.id = blob_id;
        } else {
            entries.push(pqvcs_cli::git::objects::GitTreeEntry {
                mode: 0o100_644,
                name: name_bytes.to_vec(),
                id: blob_id,
            });
        }
    }

    let new_tree_body = pqvcs_cli::git::objects::tree_body(&entries).unwrap();
    let new_tree_id = writer
        .write(pqvcs_kernel::git::GitObjectType::Tree, &new_tree_body)
        .unwrap();
    let new_tree_hex = hex::encode(new_tree_id.bytes());
    let commit_hex = super::git::write_loose_commit(&writer, &new_tree_hex, Some(from), name);
    writer.flush().unwrap();

    let ref_path = git.common_dir().join("refs").join("heads").join(name);
    if let Some(parent) = ref_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&ref_path, format!("{commit_hex}\n")).unwrap();
    commit_hex
}

fn is_lowercase_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn walk_loose_refs(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) -> Option<()> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let file_type = entry.file_type().ok()?;
        if file_type.is_symlink() {
            return None;
        }
        let name = entry.file_name().into_string().ok()?;
        let full_name = format!("{prefix}/{name}");
        if file_type.is_dir() {
            walk_loose_refs(&entry.path(), &full_name, out)?;
        } else if file_type.is_file() {
            if name.ends_with(".lock") {
                return None;
            }
            let raw = fs::read_to_string(entry.path()).ok()?;
            let trimmed = raw.trim();
            if trimmed.starts_with("ref:")
                || !matches!(trimmed.len(), 40 | 64)
                || !is_lowercase_hex(trimmed)
            {
                return None;
            }
            out.insert(full_name, trimmed.to_owned());
        } else {
            return None;
        }
    }
    Some(())
}

fn resolve_git_dir(repo_dir: &Path) -> Option<std::path::PathBuf> {
    let dot_git = repo_dir.join(".git");
    if dot_git.is_dir() {
        Some(dot_git)
    } else if repo_dir.join("HEAD").is_file() {
        Some(repo_dir.to_path_buf())
    } else {
        None
    }
}

fn is_reftable_git_dir(git_dir: &Path) -> bool {
    git_dir.join("reftable").is_dir()
}

fn parse_packed_refs_into(path: &Path, out: &mut BTreeMap<String, String>) -> Option<()> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
        Err(_) => return None,
    };
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (oid, name) = line.split_once(' ')?;
        if !matches!(oid.len(), 40 | 64) || !is_lowercase_hex(oid) || name.is_empty() {
            return None;
        }
        out.insert(name.to_owned(), oid.to_owned());
    }
    Some(())
}

/// Reads all refs under `<git_dir>/refs/` and `<git_dir>/packed-refs` in-process
/// (loose refs override packed refs).
///
/// Returns `None` if `<git_dir>` uses reftable, `<git_dir>/refs` is missing,
/// or any entry is a symbolic ref, symlink, lockfile, or malformed ref,
/// signalling the caller to fall back to `git for-each-ref`.
fn read_refs_files_in_process(git_dir: &Path) -> Option<BTreeMap<String, String>> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let refs_dir = git_dir.join("refs");
    if !refs_dir.is_dir() {
        return None;
    }
    let mut loose = BTreeMap::new();
    walk_loose_refs(&refs_dir, "refs", &mut loose)?;
    let mut refs = BTreeMap::new();
    parse_packed_refs_into(&git_dir.join("packed-refs"), &mut refs)?;
    refs.extend(loose);
    Some(refs)
}

/// Reads all refs under `refs/` in-process on `RefStorage::Files` (supporting
/// both loose refs and `packed-refs`), falling back to `git for-each-ref` on
/// reftable or symbolic/non-standard refs.
pub fn read_refs_in_process_or_git(ord: &OrdHarness) -> BTreeMap<String, String> {
    if let Some(refs) = read_refs_files_in_process(&ord.work().join(".git")) {
        return refs;
    }
    let lines = super::git::git_ok(ord, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    String::from_utf8(lines)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(name, id)| (name.to_owned(), id.to_owned()))
        })
        .collect()
}

fn read_single_ref_in_process(git_dir: &Path, ref_name: &str) -> Option<Option<String>> {
    if is_reftable_git_dir(git_dir)
        || !ref_name.starts_with("refs/")
        || ref_name.contains("..")
        || ref_name.contains('^')
        || ref_name.contains('~')
        || ref_name.contains(':')
        || ref_name.contains('\\')
    {
        return None;
    }
    let mut loose_path = git_dir.to_path_buf();
    for seg in ref_name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        loose_path.push(seg);
    }
    match fs::symlink_metadata(&loose_path) {
        Ok(meta) if meta.file_type().is_file() => {
            let raw = fs::read_to_string(&loose_path).ok()?;
            let trimmed = raw.trim();
            if let Some(sym) = trimmed.strip_prefix("ref:") {
                let target = sym.trim();
                return read_single_ref_in_process(git_dir, target);
            }
            if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
                return Some(Some(trimmed.to_owned()));
            }
            return None;
        }
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let packed_path = git_dir.join("packed-refs");
    let content = match fs::read_to_string(&packed_path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (oid, name) = line.split_once(' ')?;
        if !matches!(oid.len(), 40 | 64) || !is_lowercase_hex(oid) {
            return None;
        }
        if name == ref_name {
            return Some(Some(oid.to_owned()));
        }
    }
    Some(None)
}

fn read_symbolic_head_in_process(git_dir: &Path) -> Option<Option<String>> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = raw.trim();
    if let Some(sym) = trimmed.strip_prefix("ref:") {
        let target = sym.trim();
        if target == "refs/heads/.invalid" || target.is_empty() {
            return None;
        }
        return Some(Some(target.to_owned()));
    }
    if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
        return Some(None);
    }
    None
}

fn read_head_oid_in_process(git_dir: &Path) -> Option<String> {
    if is_reftable_git_dir(git_dir) {
        return None;
    }
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = raw.trim();
    if let Some(sym) = trimmed.strip_prefix("ref:") {
        let target = sym.trim();
        if target == "refs/heads/.invalid" {
            return None;
        }
        return read_single_ref_in_process(git_dir, target).flatten();
    }
    if matches!(trimmed.len(), 40 | 64) && is_lowercase_hex(trimmed) {
        return Some(trimmed.to_owned());
    }
    None
}

/// Resolves `HEAD` in `dir` (non-bare worktree or bare repo) to its lowercase
/// hex commit OID in-process on `RefStorage::Files`, falling back to
/// `git rev-parse HEAD` on reftable or unreadable refs.
pub fn git_head_oid_in(dir: &Path, ord: &OrdHarness) -> String {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(oid) = read_head_oid_in_process(&git_dir)
    {
        return oid;
    }
    String::from_utf8(super::git::git_in_dir(dir, ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned()
}

/// Resolves `HEAD` in `ord.work()` to its lowercase hex commit OID in-process
/// on `RefStorage::Files`, falling back to `git rev-parse HEAD` otherwise.
pub fn git_head_oid(ord: &OrdHarness) -> String {
    git_head_oid_in(&ord.work(), ord)
}

/// Resolves `ref_name` (e.g. `refs/heads/main`, `refs/tags/v1`) in `dir`
/// (non-bare or bare repo) to its lowercase hex OID in-process on
/// `RefStorage::Files`, falling back to `git rev-parse <ref_name>` otherwise.
pub fn git_ref_oid_in(dir: &Path, ord: &OrdHarness, ref_name: &str) -> String {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(Some(oid)) = read_single_ref_in_process(&git_dir, ref_name)
    {
        return oid;
    }
    String::from_utf8(super::git::git_in_dir(dir, ord, &["rev-parse", ref_name]))
        .unwrap()
        .trim()
        .to_owned()
}

/// Resolves `ref_name` in `ord.work()` to its lowercase hex OID in-process on
/// `RefStorage::Files`, falling back to `git rev-parse <ref_name>` otherwise.
pub fn git_ref_oid(ord: &OrdHarness, ref_name: &str) -> String {
    git_ref_oid_in(&ord.work(), ord, ref_name)
}

/// Returns the symbolic target of `HEAD` (e.g. `Some("refs/heads/main")`) or
/// `None` when `HEAD` is detached, reading `<git_dir>/HEAD` in-process on
/// `RefStorage::Files` and falling back to `git symbolic-ref -q HEAD` otherwise.
pub fn git_symbolic_head(ord: &OrdHarness) -> Option<String> {
    if let Some(git_dir) = resolve_git_dir(&ord.work())
        && let Some(sym) = read_symbolic_head_in_process(&git_dir)
    {
        return sym;
    }
    let out = super::git::git(ord, ["symbolic-ref", "-q", "HEAD"]);
    if out.status.success() {
        Some(String::from_utf8(out.stdout).unwrap().trim().to_owned())
    } else {
        None
    }
}

/// Returns `true` when `ref_name` exists in `dir` (non-bare or bare repo),
/// checking loose refs and `packed-refs` in-process on `RefStorage::Files` and
/// falling back to `git show-ref --verify --quiet <ref_name>` otherwise.
pub fn git_ref_exists_in(dir: &Path, ord: &OrdHarness, ref_name: &str) -> bool {
    if let Some(git_dir) = resolve_git_dir(dir)
        && let Some(found) = read_single_ref_in_process(&git_dir, ref_name)
    {
        return found.is_some();
    }
    let mut cmd = std::process::Command::new(super::git::git_executable());
    cmd.current_dir(dir)
        .args(["show-ref", "--verify", "--quiet", ref_name]);
    super::git::isolate_git(&mut cmd, ord);
    cmd.status().expect("run git show-ref").success()
}

/// Returns `true` when `ref_name` exists in `ord.work()`, checking loose refs
/// and `packed-refs` in-process on `RefStorage::Files` and falling back to
/// `git show-ref --verify --quiet <ref_name>` otherwise.
pub fn git_ref_exists(ord: &OrdHarness, ref_name: &str) -> bool {
    git_ref_exists_in(&ord.work(), ord, ref_name)
}

/// Reads all loose Git objects under `<git_dir>/objects/??/*` in-process using
/// [`pqvcs_cli::git::objects::zlib::read_loose_zlib`].
///
/// Returns `None` if alternates exist, any `.pack` file exists under
/// `<git_dir>/objects/pack/`, or any loose object cannot be decoded, signalling
/// the caller to fall back to `git cat-file`.
pub fn read_loose_objects_in_process(git_dir: &Path) -> Option<HashMap<String, (String, Vec<u8>)>> {
    let objects_dir = git_dir.join("objects");
    if !objects_dir.is_dir() || objects_dir.join("info").join("alternates").exists() {
        return None;
    }
    let pack_dir = objects_dir.join("pack");
    if pack_dir.is_dir() {
        for entry in fs::read_dir(&pack_dir).ok()? {
            let entry = entry.ok()?;
            if entry.path().extension().and_then(|ext| ext.to_str()) == Some("pack") {
                return None;
            }
        }
    }
    let mut objects = HashMap::new();
    for entry in fs::read_dir(&objects_dir).ok()? {
        let entry = entry.ok()?;
        let shard = entry.file_name().into_string().ok()?;
        if shard == "info" || shard == "pack" {
            continue;
        }
        let file_type = entry.file_type().ok()?;
        if !file_type.is_dir() || shard.len() != 2 || !is_lowercase_hex(&shard) {
            return None;
        }
        for obj in fs::read_dir(entry.path()).ok()? {
            let obj = obj.ok()?;
            let obj_type = obj.file_type().ok()?;
            if !obj_type.is_file() {
                return None;
            }
            let suffix = obj.file_name().into_string().ok()?;
            if !matches!(suffix.len(), 38 | 62) || !is_lowercase_hex(&suffix) {
                return None;
            }
            let (ty, body) = pqvcs_cli::git::objects::zlib::read_loose_zlib(&obj.path()).ok()?;
            objects.insert(format!("{shard}{suffix}"), (ty.as_str().to_owned(), body));
        }
    }
    Some(objects)
}

/// Parses a Git config section header line (`[section]` or `[section "sub"]`).
fn parse_git_config_section(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.strip_prefix('[')?;
    let mut chars = rest.chars().peekable();
    let mut section = String::new();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            section.push(ch.to_ascii_lowercase());
            chars.next();
        } else {
            break;
        }
    }
    if section.is_empty() {
        return None;
    }
    while let Some(&ch) = chars.peek() {
        if ch == ' ' || ch == '\t' {
            chars.next();
        } else {
            break;
        }
    }
    match chars.next()? {
        ']' => Some((section, None)),
        '"' => {
            let mut subsection = String::new();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    subsection.push(chars.next()?);
                } else if ch == '"' {
                    closed = true;
                    break;
                } else {
                    subsection.push(ch);
                }
            }
            if !closed {
                return None;
            }
            while let Some(&ch) = chars.peek() {
                if ch == ' ' || ch == '\t' {
                    chars.next();
                } else {
                    break;
                }
            }
            (chars.next() == Some(']')).then_some((section, Some(subsection)))
        }
        _ => None,
    }
}

/// Parses the value portion of a Git config `key = value` entry, handling
/// quotes, escape sequences, and unquoted `#`/`;` comments.
fn parse_git_config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim_start().chars();
    let mut pending_ws = String::new();
    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => in_quotes = false,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\x08'),
                    Some(other) => out.push(other),
                    None => break,
                },
                other => out.push(other),
            }
        } else {
            match ch {
                '#' | ';' => break,
                '"' => {
                    out.push_str(&pending_ws);
                    pending_ws.clear();
                    in_quotes = true;
                }
                ' ' | '\t' => pending_ws.push(ch),
                other => {
                    out.push_str(&pending_ws);
                    pending_ws.clear();
                    out.push(other);
                }
            }
        }
    }
    out
}

/// Reads a single local Git configuration key from `<work>/.git/config`
/// in-process, matching `git config --local --get <key>` semantics for
/// `[section]` and `[section "<subsection>"]` entries (including branch names
/// containing slashes such as `feat/main`).
pub fn read_git_local_config(work: &Path, key: &str) -> Option<String> {
    let (target_section, rest) = key.split_once('.')?;
    let (target_subsection, target_var) = match rest.rsplit_once('.') {
        Some((sub, var)) => (Some(sub), var),
        None => (None, rest),
    };
    let contents = fs::read_to_string(work.join(".git").join("config")).ok()?;
    let mut cur_section = String::new();
    let mut cur_subsection: Option<String> = None;
    let mut result: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some((sec, sub)) = parse_git_config_section(line) {
                cur_section = sec;
                cur_subsection = sub;
            }
            continue;
        }
        if !cur_section.eq_ignore_ascii_case(target_section)
            || cur_subsection.as_deref() != target_subsection
        {
            continue;
        }
        let (entry_key, entry_val) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), parse_git_config_value(v)),
            None => (
                line.split(['#', ';']).next().unwrap_or(line).trim(),
                "true".to_owned(),
            ),
        };
        if entry_key.eq_ignore_ascii_case(target_var) {
            result = Some(entry_val);
        }
    }
    result
}

//! In-process `RunContext` helpers for colocated Git bridge integration tests.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::OrdHarness;

/// Installs thread-local [`pqvcs_cli_core::test_env::EnvGuard`] overrides mirroring
/// [`super::git::isolate_git`] so in-process colocated Git commands stay
/// isolated from host Git configuration without mutating process-global
/// environment variables.
pub fn isolate_git_env(ord: &OrdHarness) -> pqvcs_cli_core::test_env::EnvGuard {
    crate::register_runtime_hooks();
    let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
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
pub fn init_in_process(ord: &OrdHarness, args: &pqvcs_cli_mutate::commands::init::InitArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::init::init(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord init failed: {error}"));
}

/// Runs default `ord init` (colocated Git enabled) in-process.
pub fn init_default_in_process(ord: &OrdHarness) {
    init_in_process(
        ord,
        &pqvcs_cli_mutate::commands::init::InitArgs {
            git: false,
            no_git: false,
            strict: false,
            sha512: false,
            directory: None,
        },
    );
}

/// Runs `ord init --no-git` in-process with isolated Git environment overrides.
pub(crate) fn init_no_git_in_process(ord: &OrdHarness) {
    init_in_process(
        ord,
        &pqvcs_cli_mutate::commands::init::InitArgs {
            git: false,
            no_git: true,
            strict: false,
            sha512: false,
            directory: None,
        },
    );
}

/// Runs `ord config set <key> <value>` in-process with isolated Git environment overrides.
#[cfg(not(windows))]
pub(crate) fn config_set_in_process(ord: &OrdHarness, key: &str, value: &str) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_inspect::commands::config::config(
        &pqvcs_cli_inspect::commands::config::ConfigCommand::Set(
            pqvcs_cli_inspect::commands::config::ConfigSetArgs {
                key: key.to_owned(),
                value: value.to_owned(),
                global: false,
                local: false,
                when_path: None,
                when_remote: None,
            },
        ),
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord config set {key} failed: {error}"));
}

/// Runs `ord switch -c <branch>` in-process with isolated Git environment overrides.
pub(crate) fn switch_create_in_process(ord: &OrdHarness, branch: &str) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::switch::switch(
        &pqvcs_cli_mutate::commands::switch::SwitchArgs {
            target: Some(branch.to_owned()),
            create: true,
            detach: false,
            revision: None,
            track: None,
            carry: false,
            discard: false,
            dry_run: false,
            force: false,
        },
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord switch -c {branch} failed: {error}"));
}

/// Runs `ord switch <branch>` in-process with isolated Git environment overrides.
pub(crate) fn switch_in_process(ord: &OrdHarness, branch: &str) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::switch::switch(
        &pqvcs_cli_mutate::commands::switch::SwitchArgs {
            target: Some(branch.to_owned()),
            create: false,
            detach: false,
            revision: None,
            track: None,
            carry: false,
            discard: false,
            dry_run: false,
            force: false,
        },
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord switch {branch} failed: {error}"));
}

/// Runs `ord git sync` in-process with isolated Git environment overrides.
pub(crate) fn git_sync_in_process(ord: &OrdHarness) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::git::git(
        &pqvcs_cli_mutate::commands::git::GitCommand::Sync(
            pqvcs_cli_mutate::commands::git::SyncArgs::default(),
        ),
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord git sync failed: {error}"));
}

/// Runs `ord clone` in `cwd` in-process with isolated Git environment overrides.
pub(crate) fn clone_in_process(
    ord: &OrdHarness,
    cwd: &Path,
    args: &pqvcs_cli_mutate::commands::git::CloneArgs,
) {
    let _env = isolate_git_env(ord);
    let ctx = pqvcs_cli_engine::commands::RunContext::resolve_from(cwd, &[], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials();
    pqvcs_cli_mutate::commands::git::git(
        &pqvcs_cli_mutate::commands::git::GitCommand::Clone(
            pqvcs_cli_mutate::commands::git::CloneArgs {
                url: args.url.clone(),
                directory: args.directory.clone(),
                branch: args.branch.clone(),
                depth: args.depth,
                filter: args.filter.clone(),
                sparse: args.sparse,
                single_branch: args.single_branch,
                recursive: args.recursive,
            },
        ),
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord clone failed: {error}"));
}

/// Runs `ord git sparse set <paths...>` in-process with isolated Git environment overrides.
pub(crate) fn git_sparse_set_in_process(ord: &OrdHarness, paths: &[&str]) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::git::git(
        &pqvcs_cli_mutate::commands::git::GitCommand::Sparse(
            pqvcs_cli_mutate::commands::git::SparseArgs {
                command: pqvcs_cli_mutate::commands::sparse::SparseCommand::Set(
                    pqvcs_cli_mutate::commands::sparse::SparseSetArgs {
                        no_cone: false,
                        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
                    },
                ),
            },
        ),
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord git sparse set failed: {error}"));
}

/// Runs `ord git setup-signing` in-process with isolated Git environment overrides.
pub(crate) fn git_setup_signing_in_process(
    ord: &OrdHarness,
    args: pqvcs_cli_mutate::commands::git::SetupSigningArgs,
) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_mutate::commands::git::git(
        &pqvcs_cli_mutate::commands::git::GitCommand::SetupSigning(args),
        &ctx,
    )
    .unwrap_or_else(|error| panic!("in-process ord git setup-signing failed: {error}"));
}

/// Runs `ord save` in-process with isolated Git environment overrides.
pub fn save_in_process(ord: &OrdHarness, args: &pqvcs_cli_proof::commands::save::SaveArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_proof::commands::save::save(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord save failed: {error}"));
}

/// Runs `ord save -m <message>` in-process with isolated Git environment overrides.
pub fn save_message_in_process(ord: &OrdHarness, message: &str, allow_empty: bool) {
    save_in_process(
        ord,
        &pqvcs_cli_proof::commands::save::SaveArgs {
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
    args: &pqvcs_cli_proof::commands::save::SaveArgs,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut pqvcs_cli_core::test_env::EnvGuard),
) -> Result<(), pqvcs_cli_core::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context(ord).with_git_executable(git_exe);
    pqvcs_cli_proof::commands::save::save(args, &ctx)
}

/// Runs `ord undo` in-process with isolated Git environment overrides.
pub fn undo_in_process(ord: &OrdHarness, args: &pqvcs_cli_agent::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_agent::commands::undo::undo(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo failed: {error}"));
}

/// Runs `ord undo --run` in-process with isolated Git environment overrides.
pub fn undo_run_in_process(ord: &OrdHarness, args: &pqvcs_cli_agent::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli_agent::commands::undo_run::undo_run(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo --run failed: {error}"));
}

/// Runs `ord status` in-process, discarding rendered output to avoid flooding
/// parallel property test stdout.
pub fn status_in_process(ord: &OrdHarness, args: &pqvcs_cli_inspect::commands::status::StatusArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut sink = std::io::sink();
    pqvcs_cli_inspect::commands::status::status_to_writer(args, &ctx, &mut sink)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
}

/// Runs `ord status` in-process and returns its rendered output without
/// touching global standard output.
pub fn status_output_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli_inspect::commands::status::StatusArgs,
) -> String {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut out = Vec::new();
    pqvcs_cli_inspect::commands::status::status_to_writer(args, &ctx, &mut out)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
    String::from_utf8(out).expect("ord status output is valid UTF-8")
}

/// Runs `ord status` in-process with an optional explicit Git shim executable
/// and custom thread-local environment overrides, discarding rendered output.
pub fn try_status_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli_inspect::commands::status::StatusArgs,
    git_exe: Option<&Path>,
    configure_env: impl FnOnce(&mut pqvcs_cli_core::test_env::EnvGuard),
) -> Result<(), pqvcs_cli_core::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let mut ctx = super::run_context(ord);
    if let Some(exe) = git_exe {
        ctx = ctx.with_git_executable(exe);
    }
    let mut sink = std::io::sink();
    pqvcs_cli_inspect::commands::status::status_to_writer(args, &ctx, &mut sink)
}

/// Runs `ord git sync` in-process with an explicit Git shim executable and
/// custom thread-local environment overrides, returning any
/// [`pqvcs_cli_core::CliError`] to the caller.
pub fn try_git_sync_with_git_shim_in_process(
    ord: &OrdHarness,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut pqvcs_cli_core::test_env::EnvGuard),
) -> Result<(), pqvcs_cli_core::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context(ord).with_git_executable(git_exe);
    pqvcs_cli_mutate::commands::git::git(
        &pqvcs_cli_mutate::commands::git::GitCommand::Sync(
            pqvcs_cli_mutate::commands::git::SyncArgs::default(),
        ),
        &ctx,
    )
}

/// Runs `ord agent` in-process while spawning the real target child process.
pub fn run_agent_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli_agent::commands::agent::AgentArgs,
    configure_env: impl FnOnce(&mut pqvcs_cli_core::test_env::EnvGuard),
) -> Result<i32, pqvcs_cli_core::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context_with_child_dir(ord);
    pqvcs_cli_agent::commands::agent::run_agent_in_process(args, &ctx)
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
    let git = pqvcs_cli_git::git::binary::Git::find(&ord.work()).unwrap();
    let mut cat = pqvcs_cli_git::git::objects::CatFile::start(&git).unwrap();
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
    let mut entries = pqvcs_cli_git::git::objects::parse_tree(format, &base_tree_body).unwrap();

    let objects_dir = git.common_dir().join("objects");
    let writer = pqvcs_cli_git::git::objects::LooseWriter::new(objects_dir, format);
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
            entries.push(pqvcs_cli_git::git::objects::GitTreeEntry {
                mode: 0o100_644,
                name: name_bytes.to_vec(),
                id: blob_id,
            });
        }
    }

    let new_tree_body = pqvcs_cli_git::git::objects::tree_body(&entries).unwrap();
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

mod refs;

pub use refs::{
    git_head_oid, git_head_oid_in, git_ref_exists, git_ref_exists_in, git_ref_oid, git_ref_oid_in,
    git_symbolic_head, read_refs_in_process_or_git,
};

pub(crate) fn is_lowercase_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// File metadata fingerprint for a loose Git object, used to detect whether the
/// loose-object directory changed without re-opening or re-inflating objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LooseObjectMeta {
    pub len: u64,
    pub modified: Option<SystemTime>,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

impl LooseObjectMeta {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

fn walk_loose_object_entries(
    git_dir: &Path,
    mut visit: impl FnMut(String, PathBuf, fs::DirEntry) -> Option<()>,
) -> Option<()> {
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
            let path = obj.path();
            visit(format!("{shard}{suffix}"), path, obj)?;
        }
    }
    Some(())
}

/// Reads all loose Git objects under `<git_dir>/objects/??/*` in-process using
/// [`pqvcs_cli_git::git::objects::zlib::read_loose_zlib`].
///
/// Returns `None` if alternates exist, any `.pack` file exists under
/// `<git_dir>/objects/pack/`, or any loose object cannot be decoded, signalling
/// the caller to fall back to `git cat-file`.
pub fn read_loose_objects_in_process(git_dir: &Path) -> Option<HashMap<String, (String, Vec<u8>)>> {
    let mut objects = HashMap::new();
    walk_loose_object_entries(git_dir, |oid, path, _entry| {
        let (ty, body) = pqvcs_cli_git::git::objects::zlib::read_loose_zlib(&path).ok()?;
        objects.insert(oid, (ty.as_str().to_owned(), body));
        Some(())
    })?;
    Some(objects)
}

/// Reads only the `<type> <size>\0` header of all loose Git objects under
/// `<git_dir>/objects/??/*` in-process using
/// [`pqvcs_cli_git::git::objects::zlib::read_loose_header`], avoiding full
/// object body decompression.
///
/// Returns `None` if alternates exist, any `.pack` file exists under
/// `<git_dir>/objects/pack/`, or any loose object header cannot be decoded.
pub fn read_loose_object_types_in_process(git_dir: &Path) -> Option<BTreeMap<String, String>> {
    let mut types = BTreeMap::new();
    walk_loose_object_entries(git_dir, |oid, path, _entry| {
        let ty = pqvcs_cli_git::git::objects::zlib::read_loose_header(&path).ok()?;
        types.insert(oid, ty.as_str().to_owned());
        Some(())
    })?;
    Some(types)
}

/// Reads both the header-only object type and file metadata fingerprint for
/// every loose Git object under `<git_dir>/objects/??/*` in a single pass.
pub fn read_loose_object_types_and_meta_in_process(
    git_dir: &Path,
) -> Option<(BTreeMap<String, String>, BTreeMap<String, LooseObjectMeta>)> {
    let mut types = BTreeMap::new();
    let mut metas = BTreeMap::new();
    walk_loose_object_entries(git_dir, |oid, path, entry| {
        let meta = entry.metadata().ok()?;
        let ty = pqvcs_cli_git::git::objects::zlib::read_loose_header(&path).ok()?;
        types.insert(oid.clone(), ty.as_str().to_owned());
        metas.insert(oid, LooseObjectMeta::from_metadata(&meta));
        Some(())
    })?;
    Some((types, metas))
}

/// Collects the loose-object OID set and file metadata fingerprints under
/// `<git_dir>/objects/??/*` without opening or inflating any loose object file.
pub fn read_loose_object_meta_in_process(
    git_dir: &Path,
) -> Option<BTreeMap<String, LooseObjectMeta>> {
    let mut metas = BTreeMap::new();
    walk_loose_object_entries(git_dir, |oid, _path, entry| {
        let meta = entry.metadata().ok()?;
        metas.insert(oid, LooseObjectMeta::from_metadata(&meta));
        Some(())
    })?;
    Some(metas)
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

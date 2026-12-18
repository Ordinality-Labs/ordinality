//! CLI examples for Git discovery, colocation and non-interference.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use pqvcs_cli::ops::OpIndex;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, LocalOperationRecord};

use crate::common::{Sor, TestDir};

pub(super) use crate::common::git::{git_ok, ok, sor_command};

pub(super) fn git_sync_ids(index: &OpIndex) -> Vec<ObjectId> {
    index
        .ops()
        .iter()
        .zip(index.records())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|(_, stored)| {
            stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap()
                .outputs
                .into_iter()
                .nth(1)
                .unwrap()
        })
        .collect()
}

pub(super) struct GitProbe {
    exe: PathBuf,
    real_git: PathBuf,
    trace: PathBuf,
    _exe_dir: TestDir,
}

impl GitProbe {
    pub(super) fn new(sor: &Sor) -> Self {
        #[cfg(windows)]
        let git_name = "git.exe";
        #[cfg(not(windows))]
        let git_name = "git";
        let real_git = env::split_paths(&env::var_os("PATH").unwrap())
            .map(|dir| dir.join(git_name))
            .find(|path| path.is_file())
            .expect("Git on PATH");
        let real_git = std::path::absolute(real_git).unwrap();
        let exe_dir = TestDir::new_executable("git-probe");
        let bin = exe_dir.path().join("probe bin");
        fs::create_dir(&bin).unwrap();
        #[cfg(windows)]
        let exe = bin.join("git.bat");
        #[cfg(not(windows))]
        let exe = bin.join("git");
        #[cfg(windows)]
        fs::write(&exe, PROBE.replace('\n', "\r\n")).unwrap();
        #[cfg(not(windows))]
        fs::write(&exe, PROBE).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let trace = sor.dir().join("git-starts");
        fs::write(&trace, "").unwrap();
        Self {
            exe,
            real_git,
            trace,
            _exe_dir: exe_dir,
        }
    }

    pub(super) fn command(&self, sor: &Sor, args: &[&str]) -> Command {
        let mut command = sor_command(sor, args);
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        command
            .env("PATH", path)
            .env("ORD_GIT", &self.exe)
            .env("TEST_REAL_GIT", &self.real_git)
            .env("TEST_GIT_STARTS", &self.trace)
            .env_remove("TEST_GIT_MODE")
            .env_remove("TEST_GIT_READY")
            .env_remove("TEST_GIT_RELEASE");
        command
    }

    pub(super) fn starts(&self) -> String {
        fs::read_to_string(&self.trace).unwrap()
    }

    pub(super) fn clear(&self) {
        fs::write(&self.trace, "").unwrap();
    }
}

#[cfg(not(windows))]
const PROBE: &str = r#"#!/bin/sh
verb=other
for arg in "$@"; do
    case "$arg" in
        version|config|rev-parse|rev-list|update-ref|write-tree|cat-file|read-tree|update-index|ls-files) verb=$arg; break ;;
    esac
done
printf '%s\n' "$verb" >> "$TEST_GIT_STARTS"
case "$TEST_GIT_MODE" in
    old) printf 'git version 2.33.0\n'; exit 0 ;;
    env)
        if [ "${GIT_DIR+x}${GIT_INDEX_FILE+x}${ORD_AGENT_KEY+x}" != '' ]; then
            echo 'caller environment leaked to Git' >> "$TEST_GIT_STARTS"
            exit 43
        fi ;;
    unsafe)
        if [ "$verb" = rev-parse ] && [ "$1" = rev-parse ]; then
            echo 'fatal: detected dubious ownership' >&2
            exit 128
        fi ;;
    fail)
        if [ "$verb" = update-ref ]; then
            printf 'test ref transaction failed\n' >&2
            exit 42
        fi ;;
    pause)
        if [ "$verb" = update-ref ]; then
            : > "$TEST_GIT_READY"
            attempts=0
            while [ ! -f "$TEST_GIT_RELEASE" ]; do
                [ "$attempts" -lt 400 ] || exit 44
                attempts=$((attempts + 1))
                sleep 0.05
            done
            "$TEST_REAL_GIT" "$@"
            code=$?
            : > "$TEST_GIT_RELEASE.done"
            exit "$code"
        fi ;;
esac
exec "$TEST_REAL_GIT" "$@"
"#;

#[cfg(windows)]
const PROBE: &str = r#"@echo off
setlocal
set "verb=other"
set "first=%~1"
:scan
if "%~1"=="" goto dispatch
for %%v in (version config rev-parse rev-list update-ref write-tree cat-file read-tree update-index ls-files) do if "%~1"=="%%v" (
    set "verb=%%v"
    goto dispatch
)
shift
goto scan
:dispatch
>>"%TEST_GIT_STARTS%" echo %verb%
if "%TEST_GIT_MODE%"=="old" (
    echo git version 2.33.0
    exit /b 0
)
if "%TEST_GIT_MODE%"=="env" (
    if defined GIT_DIR goto leak
    if defined GIT_INDEX_FILE goto leak
    if defined ORD_AGENT_KEY goto leak
)
if "%TEST_GIT_MODE%"=="unsafe" if "%first%"=="rev-parse" (
    >&2 echo fatal: detected dubious ownership
    exit /b 128
)
if "%verb%"=="update-ref" (
    if "%TEST_GIT_MODE%"=="fail" (
        >&2 echo test ref transaction failed
        exit /b 42
    )
    if "%TEST_GIT_MODE%"=="pause" goto pause
)
:run
"%TEST_REAL_GIT%" %*
exit /b %errorlevel%
:leak
>>"%TEST_GIT_STARTS%" echo caller environment leaked to Git
exit /b 43
:pause
type nul >"%TEST_GIT_READY%"
for /l %%n in (1,1,20) do (
    if exist "%TEST_GIT_RELEASE%" goto paused_run
    ping -n 2 127.0.0.1 >nul
)
exit /b 44
:paused_run
"%TEST_REAL_GIT%" %*
set code=%errorlevel%
type nul >"%TEST_GIT_RELEASE%.done"
exit /b %code%
"#;

mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::history::{Change, View};
    use pqvcs_kernel::store::ObjectStore;

    use super::*;
    use crate::git_common::init_git;

    fn tree(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn visit(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            let metadata = fs::symlink_metadata(path).unwrap();
            let name = path.strip_prefix(root).unwrap().to_owned();
            if metadata.is_dir() {
                entries.insert(name, None);
                for entry in fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), entries);
                }
            } else {
                assert!(metadata.is_file(), "unexpected entry: {path:?}");
                entries.insert(name, Some(fs::read(path).unwrap()));
            }
        }
        let mut entries = BTreeMap::new();
        visit(path, path, &mut entries);
        entries
    }

    fn assert_colocated(sor: &Sor) {
        let root = sor.work();
        assert!(root.join(".git/HEAD").is_file());
        assert_eq!(
            fs::read(root.join(".sor/git/config")).unwrap(),
            b"format = 1\nobject_format = sha1\n"
        );
        assert_eq!(
            git_ok(
                sor,
                &["--git-dir=.sor/.git", "rev-parse", "--is-bare-repository"],
            ),
            b"true\n"
        );
        assert!(git_ok(sor, &["--git-dir=.sor/.git", "for-each-ref"]).is_empty());
        assert!(fs::read_dir(root.join(".sor/git/no-hooks"))
            .unwrap()
            .next()
            .is_none());
        assert_eq!(
            fs::read_to_string(root.join(".git/info/exclude"))
                .unwrap()
                .lines()
                .filter(|line| *line == "/.sor/")
                .count(),
            1
        );
        let repo = Repo::open(&root, LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(git_sync_ids(&index).len(), 1, "expected the first sync");
        assert_eq!(index.ops().last().unwrap().op_type, op_type::GIT_EXPORT);
    }

    #[test]
    fn git_probe_executable_uses_disk_temp_storage() {
        let sor = Sor::new("colocate-probe-storage");
        let probe = GitProbe::new(&sor);
        assert!(
            probe.exe.starts_with(std::env::temp_dir()),
            "probe executable left system temp storage: {:?}",
            probe.exe
        );
    }

    #[test]
    fn init_colocates_with_an_existing_empty_git() {
        let sor = Sor::new("colocate-existing");
        init_git(&sor, "false");
        let exclude = sor.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        fs::write(&exclude, b"/local-only").unwrap();

        ok(sor_command(&sor, &["init"]));
        ok(sor_command(&sor, &["git", "colocate"]));
        assert_colocated(&sor);
        assert_eq!(fs::read(&exclude).unwrap(), b"/local-only\n/.sor/\n");
    }

    #[test]
    fn init_creates_git_by_default() {
        let sor = Sor::new("colocate-default");
        assert!(!sor.work().join(".git").exists());
        ok(sor_command(&sor, &["init"]));
        assert_colocated(&sor);
    }

    #[test]
    fn no_git_opts_out_and_explicit_colocate_can_create_git() {
        let sor = Sor::new("colocate-opt-out");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init", "--no-git"]));
        assert!(probe.starts().is_empty());
        for path in [".git", ".sor/.git", ".sor/git/config"] {
            assert!(!sor.work().join(path).exists(), "unexpected {path}");
        }
        ok(sor_command(&sor, &["git", "colocate"]));
        assert_colocated(&sor);
    }

    #[test]
    fn explicit_colocate_keeps_an_existing_exclude_line() {
        let sor = Sor::new("colocate-exclude");
        init_git(&sor, "false");
        let exclude = sor.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        let original = b"/.sor/\r\n/local-only\r\n";
        fs::write(&exclude, original).unwrap();

        ok(sor_command(&sor, &["init", "--no-git"]));
        assert!(!sor.work().join(".sor/git/config").exists());
        assert_eq!(fs::read(&exclude).unwrap(), original);
        ok(sor_command(&sor, &["git", "colocate"]));
        assert_colocated(&sor);
        assert_eq!(fs::read(&exclude).unwrap(), original);
    }

    fn assert_refused(sor: &Sor, reason: &str) {
        let dot_git = sor.work().join(".git");
        let before = tree(&dot_git);
        let out = sor_command(sor, &["init"]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(stderr.contains("ord init --no-git"), "{stderr}");
        assert!(!sor.work().join(".sor").exists());
        assert_eq!(tree(&dot_git), before);

        ok(sor_command(sor, &["init", "--no-git"]));
        assert_eq!(tree(&dot_git), before);
        let out = sor_command(sor, &["git", "colocate"]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
        assert_eq!(tree(&dot_git), before);
        assert!(!sor.work().join(".sor/git/config").exists());
        assert!(!sor.work().join(".sor/.git").exists());
    }

    #[test]
    fn gitfile_is_refused_without_writing_git() {
        let sor = Sor::new("colocate-gitfile");
        git_ok(
            &sor,
            &["init", "-q", "--template=", "--separate-git-dir=../git-dir"],
        );
        let backing_git = sor.dir().join("git-dir");
        let before = tree(&backing_git);
        assert_refused(&sor, ".git is a file");
        assert_eq!(tree(&backing_git), before);
    }

    #[test]
    fn bare_repository_is_refused_without_writing_git() {
        let sor = Sor::new("colocate-bare");
        git_ok(&sor, &["init", "-q", "--bare", "--template=", ".git"]);
        assert_refused(&sor, "the Git repository is bare");
    }

    #[test]
    fn core_worktree_is_refused_without_writing_git() {
        let sor = Sor::new("colocate-worktree");
        init_git(&sor, "false");
        git_ok(&sor, &["config", "--local", "core.worktree", ".."]);
        assert_refused(&sor, "core.worktree");
    }

    #[test]
    fn existing_commits_are_colocated_instead_of_refused() {
        let sor = Sor::new("colocate-history-import");
        init_git(&sor, "false");
        git_ok(
            &sor,
            &[
                "-c",
                "maintenance.auto=false",
                "commit",
                "--allow-empty",
                "-qm",
                "Git history",
            ],
        );
        ok(sor_command(&sor, &["init"]));
        assert!(sor.work().join(".sor/git/config").exists());
    }

    // Task 6.1 replaces the one-way bridge's deliberate history refusal with import.
    #[test]
    fn init_imports_tips_without_boundary_parents_or_a_redundant_snapshot() {
        let sor = Sor::new("colocate-import-tips");
        init_git(&sor, "false");
        git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        fs::write(sor.work().join("note.txt"), b"matches HEAD\n").unwrap();
        git_ok(&sor, &["add", "note.txt"]);
        git_ok(&sor, &["commit", "-qm", "boundary"]);
        git_ok(&sor, &["commit", "--allow-empty", "-qm", "main tip"]);
        let main_git = git_ok(&sor, &["rev-parse", "HEAD"]);
        let main_git = std::str::from_utf8(&main_git).unwrap().trim();
        let side_git = git_ok(
            &sor,
            &[
                "commit-tree",
                "HEAD^{tree}",
                "-p",
                "HEAD^",
                "-m",
                "side tip",
            ],
        );
        let side_git = std::str::from_utf8(&side_git).unwrap().trim();
        git_ok(&sor, &["update-ref", "refs/heads/side", side_git]);

        ok(sor_command(&sor, &["init"]));
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert!(!index.ops().iter().any(|op| op.op_type == op_type::SNAPSHOT));
        assert_eq!(
            index
                .ops()
                .iter()
                .filter(|op| op.op_type == op_type::GIT_IMPORT)
                .count(),
            1
        );
        let sync_ids = git_sync_ids(&index);
        let sync = GitSyncRecord::decode(&repo.store().get(&sync_ids[0]).unwrap()).unwrap();
        assert_eq!(sync.commits.len(), 2);
        assert_eq!(sync.revisions.len(), 2);
        let view = View::decode(&repo.store().get(index.current_view().unwrap()).unwrap()).unwrap();
        for (branch, git_id) in [(b"main".as_slice(), main_git), (b"side", side_git)] {
            let revision = view.branch(branch).unwrap();
            let record = sync
                .commits
                .iter()
                .map(|id| GitCommitRecord::decode(&repo.store().get(id).unwrap()).unwrap())
                .find(|record| &record.revision == revision)
                .unwrap();
            assert_eq!(record.origin, Origin::Observed);
            assert_eq!(hex::encode(record.id.bytes()), git_id);
            let change = Change::decode(&repo.store().get(revision).unwrap()).unwrap();
            assert!(change.parents.is_empty(), "boundary parent was imported");
        }
        let main = view.branch(b"main").unwrap();
        let working = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        assert_eq!(working.parents.as_slice(), std::slice::from_ref(main));
        let parent = Change::decode(&repo.store().get(main).unwrap()).unwrap();
        assert_eq!(working.tree, parent.tree);
    }

    #[test]
    fn old_git_override_disables_colocation_with_one_warning() {
        let sor = Sor::new("colocate-old-git");
        let probe = GitProbe::new(&sor);
        let mut init = probe.command(&sor, &["init"]);
        init.env("TEST_GIT_MODE", "old")
            .env("PATH", env::var_os("PATH").unwrap());
        let out = ok(init);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches("git older than 2.34").count(), 1, "{stderr}");
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        let starts = probe.starts();
        assert!(!starts.is_empty());
        assert!(starts.lines().all(|verb| verb == "version"), "{starts}");
        assert!(sor.work().join(".sor/oplog").is_file());
        assert!(!sor.work().join(".git").exists());
        assert!(!sor.work().join(".sor/git/config").exists());
    }

    #[test]
    fn missing_git_does_not_prevent_init_and_is_reported_once() {
        let sor = Sor::new("colocate-missing-git");
        let mut init = sor_command(&sor, &["init"]);
        init.env("ORD_GIT", sor.dir().join("missing-git"));
        let out = ok(init);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches("git not found").count(), 1, "{stderr}");
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        assert!(sor.work().join(".sor/oplog").is_file());
        assert!(!sor.work().join(".git").exists());
        assert!(!sor.work().join(".sor/git/config").exists());
    }

    #[test]
    fn git_children_do_not_inherit_repository_redirects_or_agent_key() {
        let sor = Sor::new("colocate-git-env");
        init_git(&sor, "false");
        let probe = GitProbe::new(&sor);
        let wrong_git = sor.dir().join("wrong-git");
        let wrong_index = sor.dir().join("wrong-index");
        let mut init = probe.command(&sor, &["init"]);
        init.env("TEST_GIT_MODE", "env")
            .env("GIT_DIR", &wrong_git)
            .env("GIT_INDEX_FILE", &wrong_index)
            .env("ORD_AGENT_KEY", "test sentinel, not a key");
        ok(init);
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "config"), "{starts}");
        assert!(!starts.contains("environment leaked"), "{starts}");
        assert!(!wrong_git.exists());
        assert!(!wrong_index.exists());
        assert_colocated(&sor);
    }

    #[test]
    fn ownership_refusal_turns_the_bridge_off_before_config_or_ref_writes() {
        let sor = Sor::new("colocate-unsafe-git");
        ok(sor_command(&sor, &["init"]));
        let probe = GitProbe::new(&sor);
        let dot_git = sor.work().join(".git");
        let before = tree(&dot_git);
        let mut save = probe.command(&sor, &["save", "--allow-empty"]);
        save.env("TEST_GIT_MODE", "unsafe");
        let out = ok(save);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.matches("detected dubious ownership").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("bridge is off"), "{stderr}");
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "rev-parse"), "{starts}");
        assert!(
            starts
                .lines()
                .all(|verb| matches!(verb, "rev-parse" | "version")),
            "{starts}"
        );
        assert_eq!(tree(&dot_git), before);
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(index.ops().last().unwrap().op_type, op_type::SAVE);
    }

    #[test]
    fn config_cache_is_reused_and_refreshed_when_git_config_changes() {
        let sor = Sor::new("colocate-cache");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init"]));
        assert!(probe.starts().lines().any(|verb| verb == "config"));
        probe.clear();

        ok(probe.command(&sor, &["save", "--allow-empty", "-m", "cached config"]));
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "update-ref"), "{starts}");
        assert!(!starts.lines().any(|verb| verb == "config"), "{starts}");
        probe.clear();

        git_ok(
            &sor,
            &["config", "--local", "user.name", "New Cache Identity"],
        );
        ok(probe.command(&sor, &["save", "--allow-empty", "-m", "fresh config"]));
        assert!(probe.starts().lines().any(|verb| verb == "config"));
        assert_eq!(
            git_ok(&sor, &["log", "-1", "--format=%an"]),
            b"New Cache Identity\n"
        );
    }

    #[test]
    fn version_cache_is_reused_during_a_later_export() {
        let sor = Sor::new("colocate-version-cache");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init"]));
        assert!(probe.starts().lines().any(|verb| verb == "version"));
        probe.clear();
        ok(probe.command(&sor, &["save", "--allow-empty"]));
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "update-ref"), "{starts}");
        assert!(!starts.lines().any(|verb| verb == "version"), "{starts}");
    }

    #[test]
    fn read_only_commands_do_not_run_the_bridge_or_snapshot() {
        let sor = Sor::new("colocate-read-only");
        ok(sor_command(&sor, &["init"]));
        fs::write(
            sor.work().join("unsnapshotted.txt"),
            "working-copy change\n",
        )
        .unwrap();
        let pending = sor.work().join(".sor/git/export-pending");
        fs::write(&pending, "unreadable to export recovery\n").unwrap();
        let oplog = sor.work().join(".sor/oplog");
        let before = fs::read(&oplog).unwrap();
        let probe = GitProbe::new(&sor);
        for verb in ["log", "who"] {
            ok(probe.command(&sor, &[verb]));
            assert_eq!(probe.starts(), "", "ord {verb} started Git");
            assert_eq!(fs::read(&oplog).unwrap(), before, "ord {verb}");
        }
        let verified = probe.command(&sor, &["verify"]).output().unwrap();
        assert!(
            probe.starts().is_empty(),
            "verify started Git: {verified:?}"
        );
        assert_eq!(fs::read(&oplog).unwrap(), before, "ord verify");
        assert_eq!(
            fs::read(&pending).unwrap(),
            b"unreadable to export recovery\n"
        );
    }

    #[test]
    fn verify_works_offline_on_a_colocated_repo_without_running_the_bridge() {
        let sor = Sor::new("colocate-offline-verify");
        ok(sor_command(&sor, &["init"]));
        fs::rename(sor.work().join(".git"), sor.dir().join("offline-git")).unwrap();
        let probe = GitProbe::new(&sor);
        let oplog = sor.work().join(".sor/oplog");
        let before = fs::read(&oplog).unwrap();
        let out = probe.command(&sor, &["verify"]).output().unwrap();
        assert!(probe.starts().is_empty(), "verify started Git");
        assert_eq!(fs::read(&oplog).unwrap(), before);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }

    #[test]
    fn bridge_does_not_run_hooks_or_rewrite_hooks_and_config() {
        let sor = Sor::new_executable("colocate-hooks");
        init_git(&sor, "false");
        let dot_git = sor.work().join(".git");
        let hooks = dot_git.join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        for name in ["post-commit", "reference-transaction"] {
            let hook = hooks.join(name);
            fs::write(&hook, format!("#!/bin/sh\necho ran > {name}-ran\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let before = tree(&hooks);
        let config = fs::read(dot_git.join("config")).unwrap();
        ok(sor_command(&sor, &["init"]));
        ok(sor_command(
            &sor,
            &["save", "--allow-empty", "-m", "Bridge commit"],
        ));
        ok(sor_command(&sor, &["git", "sync"]));
        assert_eq!(
            git_ok(&sor, &["log", "-1", "--format=%s"]),
            b"Bridge commit\n"
        );
        assert_eq!(tree(&hooks), before);
        assert_eq!(fs::read(dot_git.join("config")).unwrap(), config);
        for name in ["post-commit-ran", "reference-transaction-ran"] {
            assert!(!sor.work().join(name).exists(), "Bridge ran {name}");
        }

        git_ok(
            &sor,
            &["commit", "--allow-empty", "-qm", "Git hook control"],
        );
        for name in ["post-commit-ran", "reference-transaction-ran"] {
            assert!(sor.work().join(name).is_file(), "inactive hook: {name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn first_status_export_ignores_hooks_in_legacy_directory() {
        use std::os::unix::fs::PermissionsExt;

        let sor = Sor::new_executable("colocate-legacy-hooks");
        let root = sor.work();
        init_git(&sor, "false");
        git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        ok(sor_command(&sor, &["init", "--no-git"]));
        fs::write(root.join("note.txt"), b"first export\n").unwrap();
        ok(sor_command(&sor, &["save", "-m", "First export"]));

        git_ok(&sor, &["init", "--bare", "-q", "--template=", ".sor/.git"]);
        fs::create_dir_all(root.join(".git/info")).unwrap();
        fs::write(root.join(".git/info/exclude"), b"/.sor/\n").unwrap();
        let hooks = root.join(".sor/git/no-hooks");
        fs::create_dir_all(&hooks).unwrap();
        fs::write(
            root.join(".sor/git/config"),
            b"format = 1\nobject_format = sha1\n",
        )
        .unwrap();
        {
            let repo = Repo::open(&root, LockMode::Read).unwrap();
            let (index, _) = OpIndex::open_read_only(&repo).unwrap();
            assert!(git_sync_ids(&index).is_empty());
        }
        assert!(git_ok(&sor, &["for-each-ref", "refs/heads/"]).is_empty());
        assert!(!root.join(".git/index").exists());

        let names = ["reference-transaction", "post-index-change"];
        for name in names {
            let hook = hooks.join(name);
            fs::write(
                &hook,
                format!("#!/bin/sh\n: > \"$TEST_HOOK_MARKERS/{name}\"\n"),
            )
            .unwrap();
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = sor_command(&sor, &["status"]);
        command.env("TEST_HOOK_MARKERS", sor.dir());
        ok(command);

        assert_eq!(
            git_ok(&sor, &["log", "-1", "--format=%s", "refs/heads/main"]),
            b"First export\n"
        );
        assert_eq!(git_ok(&sor, &["ls-files", "-z"]), b"note.txt\0");
        for name in names {
            assert!(!sor.dir().join(name).exists(), "Bridge ran {name}");
        }
    }

    #[test]
    fn git_clean_keeps_the_marker_and_operation_log() {
        let sor = Sor::new("colocate-clean");
        init_git(&sor, "false");
        let exclude = sor.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        fs::write(exclude, b"/ignored/\n").unwrap();
        ok(sor_command(&sor, &["init"]));
        let oplog = sor.work().join(".sor/oplog");
        let before = fs::read(&oplog).unwrap();

        for flag in ["-fdx", "-fdX"] {
            let ignored = sor.work().join("ignored");
            fs::create_dir(&ignored).unwrap();
            fs::write(ignored.join("throwaway"), "clean me\n").unwrap();
            git_ok(&sor, &["clean", flag]);
            assert!(
                !ignored.exists(),
                "git clean {flag} did not remove the control"
            );
            assert_eq!(fs::read(&oplog).unwrap(), before, "git clean {flag}");
            assert!(sor.work().join(".sor/.git/HEAD").is_file(), "{flag}");
        }
    }

    #[test]
    fn explicit_git_sync_retries_branch_deferred_by_merge() {
        let sor = Sor::new("colocate-deferred-merge-sync");
        ok(sor_command(&sor, &["init"]));
        ok(sor_command(&sor, &["save", "--allow-empty", "-m", "base"]));
        let base_tip = git_ok(&sor, &["rev-parse", "refs/heads/main"]);

        git_ok(&sor, &["checkout", "-q", "-b", "topic"]);
        git_ok(
            &sor,
            &["commit", "-q", "--allow-empty", "-m", "topic-empty"],
        );
        git_ok(&sor, &["checkout", "-q", "main"]);
        git_ok(&sor, &["merge", "--no-commit", "--no-ff", "topic"]);

        ok(sor_command(
            &sor,
            &["save", "--allow-empty", "-m", "saved-during-merge"],
        ));
        assert_eq!(
            git_ok(&sor, &["rev-parse", "refs/heads/main"]),
            base_tip,
            "checked-out main must not move during an in-progress Git merge"
        );

        git_ok(&sor, &["merge", "--abort"]);
        ok(sor_command(&sor, &["git", "sync"]));
        assert_eq!(
            git_ok(&sor, &["log", "-1", "--format=%s", "refs/heads/main"]),
            b"saved-during-merge\n",
            "explicit 'ord git sync' must retry the deferred branch update"
        );
    }

    #[test]
    fn verify_accepts_colocated_repo_with_exported_commits() {
        let sor = Sor::new("colocate-verify-with-commits");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("hello.txt"), b"hello\n").unwrap();
        ok(sor_command(&sor, &["save", "-m", "first commit"]));
        ok(sor_command(&sor, &["verify"]));
    }

    #[test]
    fn explicit_git_sync_does_not_resurrect_git_deleted_branch() {
        let sor = Sor::new("colocate-sync-deleted-branch");
        ok(sor_command(&sor, &["init"]));
        ok(sor_command(&sor, &["save", "--allow-empty", "-m", "base"]));
        git_ok(&sor, &["checkout", "-q", "-b", "other"]);
        git_ok(&sor, &["branch", "-D", "main"]);

        ok(sor_command(&sor, &["git", "sync"]));
        let check = std::process::Command::new("git")
            .args(["show-ref", "--verify", "--quiet", "refs/heads/main"])
            .current_dir(sor.work())
            .status()
            .unwrap();
        assert!(
            !check.success(),
            "explicit 'ord git sync' must not silently resurrect a branch deleted in Git"
        );
    }

    fn sor_in(sor: &Sor, dir: &std::path::Path, args: &[&str]) -> Command {
        let mut cmd = sor_command(sor, args);
        cmd.current_dir(dir);
        cmd
    }

    fn git_in_ok(sor: &Sor, dir: &std::path::Path, args: &[&str]) -> Vec<u8> {
        let dir_str = dir.to_str().unwrap();
        let mut full = vec!["-C", dir_str];
        full.extend_from_slice(args);
        git_ok(sor, &full)
    }

    fn create_linked_worktree(sor: &Sor, name: &str, branch: &str) -> PathBuf {
        let wt = sor.dir().join(name);
        git_ok(
            sor,
            &["worktree", "add", "-q", "-b", branch, wt.to_str().unwrap()],
        );
        wt
    }

    #[test]
    fn linked_worktree_init_save_sync_and_verify() {
        let sor = Sor::new("colocate-worktree-init");
        init_git(&sor, "false");
        fs::write(sor.work().join("base.txt"), b"base\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "base"]);

        let wt = create_linked_worktree(&sor, "wt-feature", "feature");
        let common_dir = sor.work().join(".git");
        let wt_git_dir = PathBuf::from(
            String::from_utf8(git_in_ok(
                &sor,
                &wt,
                &["rev-parse", "--path-format=absolute", "--git-dir"],
            ))
            .unwrap()
            .trim(),
        );
        assert_ne!(wt_git_dir, common_dir);

        // 1. `ord init` inside linked worktree succeeds and creates independent `.sor`.
        ok(sor_in(&sor, &wt, &["init"]));
        assert!(wt.join(".sor/git/config").is_file());
        assert!(!sor.work().join(".sor").exists());

        // `/.sor/` is written once in `<common_dir>/info/exclude`.
        let exclude_path = common_dir.join("info/exclude");
        let exclude = fs::read_to_string(&exclude_path).unwrap();
        assert_eq!(exclude.lines().filter(|&l| l == "/.sor/").count(), 1);

        // `ord status`, `ord git sync`, `ord verify`, and `git status --porcelain` pass.
        ok(sor_in(&sor, &wt, &["status"]));
        ok(sor_in(&sor, &wt, &["git", "sync"]));
        ok(sor_in(&sor, &wt, &["verify"]));
        assert_eq!(git_in_ok(&sor, &wt, &["status", "--porcelain"]), b"");

        // 2. `ord save` + `ord git sync` writes loose objects to `<common_dir>/objects`,
        //    updates refs in `<common_dir>/refs`, and updates `HEAD` and `index` in `wt_git_dir`.
        fs::write(wt.join("feature.txt"), b"from worktree\n").unwrap();
        ok(sor_in(&sor, &wt, &["save", "-m", "worktree change"]));
        ok(sor_in(&sor, &wt, &["git", "sync"]));
        ok(sor_in(&sor, &wt, &["verify"]));
        assert_eq!(git_in_ok(&sor, &wt, &["status", "--porcelain"]), b"");

        let commit_hex = String::from_utf8(git_in_ok(&sor, &wt, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        let (shard, rest) = commit_hex.split_at(2);
        assert!(
            common_dir.join("objects").join(shard).join(rest).is_file(),
            "exported commit object must be in common_dir/objects"
        );
        assert_eq!(
            fs::read_to_string(common_dir.join("refs/heads/feature"))
                .unwrap()
                .trim(),
            commit_hex
        );
        assert_eq!(
            fs::read_to_string(wt_git_dir.join("HEAD")).unwrap().trim(),
            "ref: refs/heads/feature"
        );
        assert!(wt_git_dir.join("index").is_file());
        assert!(
            !wt_git_dir.join("objects").exists(),
            "objects must not be written into per-worktree git_dir"
        );
    }

    #[test]
    fn linked_worktree_no_git_then_colocate_syncs_bidirectionally() {
        let sor = Sor::new("colocate-worktree-late");
        init_git(&sor, "false");
        fs::write(sor.work().join("base.txt"), b"base\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "base"]);

        let wt = create_linked_worktree(&sor, "wt-late", "late");
        ok(sor_in(&sor, &wt, &["init", "--no-git"]));
        assert!(!wt.join(".sor/git/config").exists());

        ok(sor_in(&sor, &wt, &["git", "colocate"]));
        assert!(wt.join(".sor/git/config").is_file());

        // Git -> ord import
        fs::write(wt.join("from-git.txt"), b"git side\n").unwrap();
        git_in_ok(&sor, &wt, &["add", "from-git.txt"]);
        git_in_ok(&sor, &wt, &["commit", "-qm", "git commit in worktree"]);
        let git_commit = String::from_utf8(git_in_ok(&sor, &wt, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        ok(sor_in(&sor, &wt, &["git", "sync"]));
        let mapping_out =
            String::from_utf8(ok(sor_in(&sor, &wt, &["git", "mapping"])).stdout).unwrap();
        assert!(
            mapping_out.contains(&git_commit),
            "ord git mapping should contain imported Git commit {git_commit}: {mapping_out}"
        );

        // ord -> Git export
        fs::write(wt.join("from-ord.txt"), b"ord side\n").unwrap();
        ok(sor_in(&sor, &wt, &["save", "-m", "ord save in worktree"]));
        let git_msg =
            String::from_utf8(git_in_ok(&sor, &wt, &["log", "-1", "--format=%s"])).unwrap();
        assert_eq!(git_msg.trim(), "ord save in worktree");
        ok(sor_in(&sor, &wt, &["verify"]));
    }

    #[test]
    fn linked_worktree_undo_detects_in_progress_merge_unless_forced() {
        let sor = Sor::new("colocate-worktree-undo");
        init_git(&sor, "false");
        fs::write(sor.work().join("base.txt"), b"base\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "base"]);

        let wt = create_linked_worktree(&sor, "wt-undo", "wt-branch");
        ok(sor_in(&sor, &wt, &["init"]));
        fs::write(wt.join("work.txt"), b"v1\n").unwrap();
        ok(sor_in(&sor, &wt, &["save", "-m", "v1"]));

        // Simulate an in-progress merge in the linked worktree's git_dir.
        let wt_git_dir = PathBuf::from(
            String::from_utf8(git_in_ok(
                &sor,
                &wt,
                &["rev-parse", "--path-format=absolute", "--git-dir"],
            ))
            .unwrap()
            .trim(),
        );
        let head_hex = git_in_ok(&sor, &wt, &["rev-parse", "HEAD"]);
        fs::write(wt_git_dir.join("MERGE_HEAD"), &head_hex).unwrap();

        let refused = sor_in(&sor, &wt, &["undo"]).output().unwrap();
        assert!(
            !refused.status.success(),
            "ord undo must refuse during in-progress merge in linked worktree"
        );
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("merge") || stderr.contains("in progress"),
            "unexpected stderr: {stderr}"
        );

        // `--force` bypasses the in-progress guard.
        ok(sor_in(&sor, &wt, &["undo", "--force"]));
    }

    #[test]
    fn linked_worktree_honors_common_dir_exclude_attributes_config_and_shallow() {
        let sor = Sor::new("colocate-worktree-common-files");
        init_git(&sor, "false");
        fs::write(sor.work().join("base.txt"), b"line1\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "root"]);
        fs::write(sor.work().join("base.txt"), b"line1\nline2\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "second"]);
        let second_hex = String::from_utf8(git_ok(&sor, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        let common_dir = sor.work().join(".git");
        fs::create_dir_all(common_dir.join("info")).unwrap();
        fs::write(common_dir.join("info/exclude"), b"*.ignored-common\n").unwrap();
        fs::write(common_dir.join("info/attributes"), b"*.bin -text\n").unwrap();
        fs::write(common_dir.join("shallow"), format!("{second_hex}\n")).unwrap();
        git_ok(&sor, &["config", "--local", "core.autocrlf", "true"]);

        let wt = create_linked_worktree(&sor, "wt-common", "common-check");
        ok(sor_in(&sor, &wt, &["init"]));

        // Ignored file matching `<common_dir>/info/exclude` is excluded from snapshot.
        fs::write(wt.join("skip.ignored-common"), b"ignore me\n").unwrap();
        // Binary file matching `<common_dir>/info/attributes` `-text` keeps CRLF verbatim despite core.autocrlf=true.
        fs::write(wt.join("raw.bin"), b"a\r\nb\r\n").unwrap();
        ok(sor_in(&sor, &wt, &["save", "-m", "check common files"]));

        let tree_files = String::from_utf8(git_in_ok(
            &sor,
            &wt,
            &["ls-tree", "-r", "--name-only", "HEAD"],
        ))
        .unwrap();
        assert!(
            !tree_files.contains("skip.ignored-common"),
            "common_dir/info/exclude must be honored: {tree_files}"
        );
        assert!(tree_files.contains("raw.bin"), "{tree_files}");
        let raw_blob = git_in_ok(&sor, &wt, &["show", "HEAD:raw.bin"]);
        assert_eq!(
            raw_blob, b"a\r\nb\r\n",
            "common_dir/info/attributes `-text` must prevent autocrlf normalization"
        );
        ok(sor_in(&sor, &wt, &["verify"]));
    }

    #[test]
    fn git_submodule_is_refused_without_modifying_git() {
        let sor = Sor::new("colocate-submodule-refused");
        let sub_origin = sor.dir().join("sub-origin");
        fs::create_dir_all(&sub_origin).unwrap();
        git_in_ok(&sor, &sub_origin, &["init", "-q", "--template="]);
        fs::write(sub_origin.join("a.txt"), b"sub\n").unwrap();
        git_in_ok(&sor, &sub_origin, &["add", "a.txt"]);
        git_in_ok(&sor, &sub_origin, &["commit", "-qm", "sub init"]);

        init_git(&sor, "false");
        git_ok(
            &sor,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_origin.to_str().unwrap(),
                "submod",
            ],
        );

        let sub_dir = sor.work().join("submod");
        let sub_dot_git = sub_dir.join(".git");
        assert!(sub_dot_git.is_file());
        let before = fs::read(&sub_dot_git).unwrap();

        let init_out = sor_in(&sor, &sub_dir, &["init"]).output().unwrap();
        assert_eq!(init_out.status.code(), Some(1), "{init_out:?}");
        let stderr = String::from_utf8_lossy(&init_out.stderr);
        assert!(stderr.contains(".git is a file"), "{stderr}");
        assert!(stderr.contains("ord init --no-git"), "{stderr}");
        assert!(!sub_dir.join(".sor").exists());
        assert_eq!(fs::read(&sub_dot_git).unwrap(), before);

        ok(sor_in(&sor, &sub_dir, &["init", "--no-git"]));
        let colocate_out = sor_in(&sor, &sub_dir, &["git", "colocate"])
            .output()
            .unwrap();
        assert_eq!(colocate_out.status.code(), Some(1), "{colocate_out:?}");
        assert!(
            String::from_utf8_lossy(&colocate_out.stderr).contains(".git is a file"),
            "{colocate_out:?}"
        );
        assert_eq!(fs::read(&sub_dot_git).unwrap(), before);
        assert!(!sub_dir.join(".sor/git/config").exists());
    }

    #[test]
    fn concurrent_linked_worktrees_run_without_lock_contention_or_ref_corruption() {
        let sor = Sor::new("colocate-worktree-concurrent");
        init_git(&sor, "false");
        fs::write(sor.work().join("base.txt"), b"base\n").unwrap();
        git_ok(&sor, &["add", "base.txt"]);
        git_ok(&sor, &["commit", "-qm", "base"]);

        let wt_a = create_linked_worktree(&sor, "wt-a", "branch-a");
        let wt_b = create_linked_worktree(&sor, "wt-b", "branch-b");

        ok(sor_in(&sor, &wt_a, &["init"]));
        ok(sor_in(&sor, &wt_b, &["init"]));

        // `/.sor/` must still appear only once in `<common_dir>/info/exclude`.
        let exclude = fs::read_to_string(sor.work().join(".git/info/exclude")).unwrap();
        assert_eq!(exclude.lines().filter(|&l| l == "/.sor/").count(), 1);

        // Run saves concurrently in both linked worktrees.
        fs::write(wt_a.join("a.txt"), b"from a\n").unwrap();
        fs::write(wt_b.join("b.txt"), b"from b\n").unwrap();
        let child_a = sor_in(&sor, &wt_a, &["save", "-m", "save a"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let child_b = sor_in(&sor, &wt_b, &["save", "-m", "save b"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let out_a = child_a.wait_with_output().unwrap();
        let out_b = child_b.wait_with_output().unwrap();
        assert!(out_a.status.success(), "wt-a failed: {out_a:?}");
        assert!(out_b.status.success(), "wt-b failed: {out_b:?}");

        // Both branches exist and point to their respective commits; `git fsck` and `ord verify` pass.
        assert_eq!(
            String::from_utf8(git_ok(
                &sor,
                &["log", "-1", "--format=%s", "refs/heads/branch-a"]
            ))
            .unwrap()
            .trim(),
            "save a"
        );
        assert_eq!(
            String::from_utf8(git_ok(
                &sor,
                &["log", "-1", "--format=%s", "refs/heads/branch-b"]
            ))
            .unwrap()
            .trim(),
            "save b"
        );
        git_ok(&sor, &["fsck", "--strict"]);
        ok(sor_in(&sor, &wt_a, &["verify"]));
        ok(sor_in(&sor, &wt_b, &["verify"]));
    }
}

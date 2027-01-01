//! In-process `ord` runners with Git isolation for bridge and PR integration tests.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Output;

use super::OrdHarness;

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// [`super::git::ord_command`] plus any caller-supplied overrides.
pub fn run_ord_in_process_with_env<I, S>(
    ord: &OrdHarness,
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let xdg_config = ord.dir().join(".config");
    let mut env_entries: Vec<(&str, Option<&OsStr>)> = vec![
        ("HOME", Some(ord.dir().as_os_str())),
        ("USERPROFILE", Some(ord.dir().as_os_str())),
        ("XDG_CONFIG_HOME", Some(xdg_config.as_os_str())),
        ("GIT_CONFIG_NOSYSTEM", Some(OsStr::new("1"))),
        ("GIT_ATTR_NOSYSTEM", Some(OsStr::new("1"))),
        ("LC_ALL", Some(OsStr::new("C"))),
        ("GIT_AUTHOR_NAME", Some(OsStr::new("Ord Test Author"))),
        ("GIT_AUTHOR_EMAIL", Some(OsStr::new("author@ord.invalid"))),
        ("GIT_COMMITTER_NAME", Some(OsStr::new("Ord Test Committer"))),
        (
            "GIT_COMMITTER_EMAIL",
            Some(OsStr::new("committer@ord.invalid")),
        ),
        ("GIT_DIR", None),
        ("GIT_WORK_TREE", None),
        ("GIT_COMMON_DIR", None),
        ("GIT_INDEX_FILE", None),
        ("GIT_OBJECT_DIRECTORY", None),
        ("GIT_ALTERNATE_OBJECT_DIRECTORIES", None),
        ("GIT_NAMESPACE", None),
        ("GIT_CEILING_DIRECTORIES", None),
        ("GIT_DISCOVERY_ACROSS_FILESYSTEM", None),
        ("GIT_REPLACE_REF_BASE", None),
        ("GIT_NO_REPLACE_OBJECTS", None),
        ("GIT_CONFIG", None),
        ("GIT_CONFIG_COUNT", None),
        ("GIT_CONFIG_PARAMETERS", None),
        ("GIT_CONFIG_GLOBAL", None),
        ("GIT_CONFIG_SYSTEM", None),
        ("GIT_DEFAULT_HASH", None),
        ("GIT_DEFAULT_REF_FORMAT", None),
        ("GIT_TEMPLATE_DIR", None),
        ("ORD_AGENT_KEY", None),
        ("ORD_AGENT_RUN", None),
        ("ORD_TEST_INDEX_RETRY_MS", None),
        ("ORD_GIT", None),
        ("ORD_DISABLE_GIT_CREDENTIAL_HELPER", Some(OsStr::new("1"))),
    ];
    env_entries.extend_from_slice(extra_env);
    ord.run_in_process_with_env(cwd, args, &env_entries)
}

/// Runs `ord` in-process in `cwd` with the same Git isolation environment as
/// [`super::git::ord_command`].
pub fn run_ord_in_process_in(ord: &OrdHarness, cwd: &Path, args: &[&str]) -> Output {
    run_ord_in_process_with_env(ord, cwd, args, &[])
}

/// Runs `ord` in-process in `cwd` with Git isolation and asserts success.
pub fn ok_ord_in_process_in(ord: &OrdHarness, cwd: &Path, args: &[&str]) -> Output {
    let out = run_ord_in_process_in(ord, cwd, args);
    assert!(out.status.success(), "ord {args:?}: {out:?}");
    out
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as [`super::git::ord_command`].
pub fn run_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process_in(ord, &ord.work(), args)
}

/// Runs `ord` in-process with Git isolation and asserts success.
pub fn ok_ord_in_process(ord: &OrdHarness, args: &[&str]) -> Output {
    ok_ord_in_process_in(ord, &ord.work(), args)
}

/// Runs `ord` in-process in `ord.work()` with the same Git isolation
/// environment as [`super::git::ord_command`] plus `extra_env`.
pub fn run_ord_with_env(
    ord: &OrdHarness,
    args: &[&str],
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output {
    run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
}

/// Like [`run_ord_with_env`], but clears `NO_COLOR` and `CLICOLOR_FORCE`
/// before applying `extra_env`.
pub fn run_ord_with_env_plain(
    ord: &OrdHarness,
    args: &[&str],
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output {
    let mut env = vec![("NO_COLOR", None), ("CLICOLOR_FORCE", None)];
    env.extend_from_slice(extra_env);
    run_ord_in_process_with_env(ord, &ord.work(), args, &env)
}

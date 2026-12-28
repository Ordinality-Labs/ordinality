//! Shared `.gitignore` and Git exclude-file loaders for `ord file untrack`,
//! `ord file track`, and `ord file check-ignore`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules, IgnoreTracer};
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};

/// Loads [`IgnoreRules`] covering root `.gitignore`, nested `.gitignore` files
/// along all ancestor directories of `paths`, and Git repository-wide exclude
/// files when colocated.
pub(super) fn load_ignore_rules_for_paths(
    repo: &Repo,
    paths: &[Vec<u8>],
) -> Result<IgnoreRules, CliError> {
    let git_rules = pqvcs_cli_git::git_wc_rules_read_only(repo)?;
    let ignore_case = git_rules.ignore_case || repo.config().case_insensitive;
    let mut rules = IgnoreRules::with_ignore_case(ignore_case);

    for (source, path) in resolve_excludes(repo, git_rules.excludes) {
        if let Some(contents) = read_exclude_file(source, &path)? {
            rules.add_exclude_file(source, &contents);
        }
    }

    for dir in ancestor_dirs_for_paths(paths) {
        if let Some(contents) = read_gitignore(repo.root(), &dir)? {
            rules.add_file(&dir, &contents);
        }
    }

    Ok(rules)
}

/// Loads [`IgnoreTracer`] covering root `.gitignore`, nested `.gitignore` files
/// along all ancestor directories of `paths`, and Git repository-wide exclude
/// files with full source/line/pattern provenance.
pub(super) fn load_ignore_tracer_for_paths(
    repo: &Repo,
    paths: &[Vec<u8>],
) -> Result<IgnoreTracer, CliError> {
    let git_rules = pqvcs_cli_git::git_wc_rules_read_only(repo)?;
    let ignore_case = git_rules.ignore_case || repo.config().case_insensitive;
    let mut tracer = IgnoreTracer::with_ignore_case(ignore_case);

    for (source, path) in resolve_excludes(repo, git_rules.excludes) {
        if let Some(contents) = read_exclude_file(source, &path)? {
            tracer.add_exclude_file(source, path, &contents);
        }
    }

    for dir in ancestor_dirs_for_paths(paths) {
        if let Some(contents) = read_gitignore(repo.root(), &dir)? {
            tracer.add_file(&dir, &contents);
        }
    }

    Ok(tracer)
}

fn resolve_excludes(
    repo: &Repo,
    precomputed: Option<Vec<(ExcludeSource, PathBuf)>>,
) -> Vec<(ExcludeSource, PathBuf)> {
    precomputed
        .or_else(|| git_excludes(repo.root(), repo.dir()))
        .unwrap_or_default()
}

fn read_exclude_file(source: ExcludeSource, path: &Path) -> Result<Option<Vec<u8>>, CliError> {
    let read = match source {
        ExcludeSource::ExcludesFile => {
            read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
        }
        ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
    };
    match read {
        Ok(BoundedFile::Bytes(bytes)) => Ok(Some(bytes)),
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::io(path, e)),
    }
}

fn ancestor_dirs_for_paths(paths: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    dirs.insert(Vec::new()); // root `.gitignore`
    for path in paths {
        for (i, &b) in path.iter().enumerate() {
            if b == b'/'
                && let Some(parent) = path.get(..i)
                && !parent.is_empty()
            {
                dirs.insert(parent.to_vec());
            }
        }
    }
    dirs
}

fn read_gitignore(root: &Path, rel_dir: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
    let mut dir_path = root.to_path_buf();
    if !rel_dir.is_empty() {
        let rel_str =
            std::str::from_utf8(rel_dir).map_err(|_| CliError::PathNotFound(rel_dir.to_vec()))?;
        for part in rel_str.split('/') {
            dir_path.push(part);
        }
    }
    let file = dir_path.join(".gitignore");
    match fs::symlink_metadata(&file) {
        Ok(meta) if classify_metadata(&meta) == FsEntryKind::RealFile => match fs::read(&file) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CliError::io(file, e)),
        },
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(CliError::io(file, e)),
    }
}

//! `--include`, `--exclude`, and `--directory` scoping for `ord apply`.

use std::collections::BTreeSet;

use pqvcs_cli_engine::commands::apply_core::path::{
    prepend_directory_prefix, validate_directory_prefix,
};
use pqvcs_kernel::identity::path_matches;

use super::parser::FilePatch;
use super::ApplyArgs;
use crate::error::CliError;

/// Validated scoping configuration and skipped-file summary for an `ord apply` run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct ApplyScope {
    pub(super) directory: Option<Vec<u8>>,
    pub(super) include: Vec<String>,
    pub(super) exclude: Vec<String>,
    pub(super) skipped_files: Vec<Vec<u8>>,
}

impl ApplyScope {
    pub(super) fn has_filters(&self) -> bool {
        !self.include.is_empty() || !self.exclude.is_empty()
    }
}

/// Validates `--directory`, `--include`, and `--exclude` arguments before opening
/// any repository lock.
pub(super) fn validate_scope(args: &ApplyArgs) -> Result<ApplyScope, CliError> {
    for pattern in &args.include {
        if pattern.is_empty() {
            return Err(CliError::Apply(
                "--include pattern must not be empty".to_owned(),
            ));
        }
        if pattern.as_bytes().contains(&0) {
            return Err(CliError::Apply(
                "--include pattern must not contain NUL bytes".to_owned(),
            ));
        }
    }
    for pattern in &args.exclude {
        if pattern.is_empty() {
            return Err(CliError::Apply(
                "--exclude pattern must not be empty".to_owned(),
            ));
        }
        if pattern.as_bytes().contains(&0) {
            return Err(CliError::Apply(
                "--exclude pattern must not contain NUL bytes".to_owned(),
            ));
        }
    }
    let directory = match args.directory.as_deref() {
        Some(raw) => Some(validate_directory_prefix(raw.as_bytes())?),
        None => None,
    };
    Ok(ApplyScope {
        directory,
        include: args.include.clone(),
        exclude: args.exclude.clone(),
        skipped_files: Vec::new(),
    })
}

/// Applies `--directory` prefixing and `--include`/`--exclude` glob filtering to
/// parsed patches, recording skipped file paths in `scope.skipped_files`.
pub(super) fn apply_scope_to_patches(
    patches: Vec<FilePatch>,
    scope: &mut ApplyScope,
) -> Result<Vec<FilePatch>, CliError> {
    let mut selected = Vec::with_capacity(patches.len());
    let mut skipped = BTreeSet::new();

    for mut patch in patches {
        if let Some(ref prefix) = scope.directory {
            patch.path = prepend_directory_prefix(prefix, &patch.path)?;
            if let Some(ref old_path) = patch.old_path {
                patch.old_path = Some(prepend_directory_prefix(prefix, old_path)?);
            }
        }

        if patch_matches_scope(&patch, &scope.include, &scope.exclude) {
            selected.push(patch);
        } else {
            skipped.insert(patch.path);
        }
    }

    scope.skipped_files = skipped.into_iter().collect();
    Ok(selected)
}

fn patch_matches_scope(patch: &FilePatch, include: &[String], exclude: &[String]) -> bool {
    let old_path = patch.old_path.as_deref();
    if matches_any(exclude, &patch.path, old_path) {
        return false;
    }
    if !include.is_empty() && !matches_any(include, &patch.path, old_path) {
        return false;
    }
    true
}

fn matches_any(patterns: &[String], path: &[u8], old_path: Option<&[u8]>) -> bool {
    patterns.iter().any(|pat| {
        let pat_bytes = pat.as_bytes();
        path_matches(pat_bytes, path) || old_path.is_some_and(|old| path_matches(pat_bytes, old))
    })
}

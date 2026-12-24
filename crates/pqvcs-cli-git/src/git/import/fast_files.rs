use super::*;

pub(super) enum FastFilesRead {
    State(GitState),
    Fallback {
        git_dir: std::path::PathBuf,
        format: ObjectFormat,
    },
    Skipped,
}

pub(super) fn fast_files_state_with_mapping(
    repo: &Repo,
    format: pqvcs_kernel::git::ObjectFormat,
    mapping: Option<&Mapping>,
) -> FastFilesRead {
    let Ok(git_dir) = crate::git::colocate::validate_dot_git(repo.root()) else {
        return FastFilesRead::Skipped;
    };
    fast_files_state_with_validated_git_dir(repo, git_dir, format, mapping)
}

pub(super) fn fast_files_state_with_validated_git_dir(
    repo: &Repo,
    git_dir: std::path::PathBuf,
    format: pqvcs_kernel::git::ObjectFormat,
    mapping: Option<&Mapping>,
) -> FastFilesRead {
    let Ok(BoundedFile::Bytes(config)) =
        read_bounded(&git_dir.join("config"), MAX_GIT_CONFIG_BYTES)
    else {
        return FastFilesRead::Skipped;
    };
    let lower = config.to_ascii_lowercase();
    if lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable")
    {
        return FastFilesRead::Skipped;
    }
    match refs::read_files_state_fast(&git_dir, format, repo.config().case_insensitive, mapping) {
        Ok(Some(state)) => FastFilesRead::State(state),
        Ok(None) => FastFilesRead::Fallback { git_dir, format },
        Err(_) => FastFilesRead::Skipped,
    }
}

pub(super) fn same_git_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(ca, cb)| ca == cb)
}

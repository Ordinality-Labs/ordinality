//! Private display-formatting helpers for [`super::CliError`].

use std::path::Path;
use std::time::Duration;

use super::InvalidPathReason;

impl std::fmt::Display for InvalidPathReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OutsideRepository => "path is outside the repository",
            Self::InvalidUnicode => "path is not valid Unicode on this platform",
            Self::InvalidTreeEntryName => "path contains a name a tree cannot hold",
            Self::RepositoryAlias => "path contains a repository directory alias",
        })
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
pub(super) fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

pub(super) fn format_ambiguous_operation(prefix: &str, candidates: &[String]) -> String {
    let escaped = crate::display::escape(prefix.as_bytes());
    if candidates.is_empty() {
        format!("ambiguous operation {escaped}")
    } else {
        format!("ambiguous operation {escaped}: {}", candidates.join(", "))
    }
}

pub(super) fn format_locked(
    waited: Duration,
    holder_pid: Option<u32>,
    holder_command: Option<&str>,
    holder_timestamp: Option<u64>,
) -> String {
    let waited_text = if waited < Duration::from_secs(1) {
        format!("{}ms", waited.as_millis())
    } else {
        format!("{:.1}s", waited.as_secs_f64())
    };
    let mut holder_parts = Vec::new();
    if let Some(pid) = holder_pid {
        holder_parts.push(format!("pid {pid}"));
    }
    if let Some(cmd) = holder_command.filter(|c| !c.is_empty()) {
        holder_parts.push(format!(
            "command '{}'",
            crate::display::escape(cmd.as_bytes())
        ));
    }
    if let Some(ts) = holder_timestamp {
        holder_parts.push(format!("since unix {ts}"));
    }
    if holder_parts.is_empty() {
        format!("the repository is locked by another ord process (waited {waited_text})")
    } else {
        format!(
            "the repository is locked by another ord process (waited {waited_text}; held by {})",
            holder_parts.join(", ")
        )
    }
}

pub(super) fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

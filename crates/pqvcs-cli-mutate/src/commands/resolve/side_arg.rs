//! Conflict side selector (`--side` / `--take`) for `ord resolve`.

use std::str::FromStr;

use pqvcs_kernel::history::ConflictOrigin;

use crate::wc::conflict;

/// Which side of a conflict to inspect or apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictSideArg {
    /// The working-copy / ours side of the conflict.
    Current,
    /// The base / after-agent-run side of the conflict.
    After,
    /// The other / theirs / before-agent-run side of the conflict.
    Before,
    /// Explicit 0-based index into added sides (`side-1`, `1`, ...).
    AddIndex(usize),
    /// Explicit 0-based index into base sides (`base-1`, ...).
    BaseIndex(usize),
    /// Keep both sides in order (current/ours followed by other/theirs; hunk mode only).
    Both,
}

impl FromStr for ConflictSideArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        match lower.as_str() {
            "current" | "ours" => Ok(Self::Current),
            "after" | "base" => Ok(Self::After),
            "before" | "theirs" => Ok(Self::Before),
            "both" | "keep-both" => Ok(Self::Both),
            _ => {
                if let Some(rest) = lower
                    .strip_prefix("side-")
                    .or_else(|| lower.strip_prefix("add-"))
                {
                    if let Ok(n) = rest.parse::<usize>()
                        && let Some(idx) = n.checked_sub(1)
                    {
                        return Ok(Self::AddIndex(idx));
                    }
                } else if let Some(rest) = lower.strip_prefix("base-") {
                    if let Ok(n) = rest.parse::<usize>()
                        && let Some(idx) = n.checked_sub(1)
                    {
                        return Ok(Self::BaseIndex(idx));
                    }
                } else if let Ok(n) = lower.parse::<usize>()
                    && let Some(idx) = n.checked_sub(1)
                {
                    return Ok(Self::AddIndex(idx));
                }
                Err(format!(
                    "invalid conflict side '{s}': expected current/ours, after/base, before/theirs, both, side-<N>, or base-<N>"
                ))
            }
        }
    }
}

impl ConflictSideArg {
    pub(super) fn label_for_origin(self, origin: ConflictOrigin) -> String {
        let (cur, base, oth) = conflict::side_labels(origin);
        match self {
            Self::Current => cur.to_owned(),
            Self::After => base.to_owned(),
            Self::Before => oth.to_owned(),
            Self::AddIndex(idx) => format!("side {}", idx.saturating_add(1)),
            Self::BaseIndex(idx) => format!("base {}", idx.saturating_add(1)),
            Self::Both => "both".to_owned(),
        }
    }
}

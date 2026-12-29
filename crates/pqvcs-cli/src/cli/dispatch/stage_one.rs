//! Stage-one argument scanning for two-stage lazy `clap` dispatch.

use std::ffi::{OsStr, OsString};

use super::nested::NestedChild;
use super::TopCommand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum HelpLevel {
    None,
    Root,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) struct StageOneMatch {
    pub(super) top: TopCommand,
    pub(super) child: Option<NestedChild>,
    pub(super) help_level: HelpLevel,
}

impl StageOneMatch {
    pub(in crate::cli) const fn new(
        top: TopCommand,
        child: Option<NestedChild>,
        help_level: HelpLevel,
    ) -> Self {
        Self {
            top,
            child,
            help_level,
        }
    }
}

#[cfg(test)]
impl StageOneMatch {
    pub(in crate::cli) fn top(self) -> TopCommand {
        self.top
    }

    pub(in crate::cli) fn child(self) -> Option<NestedChild> {
        self.child
    }

    pub(in crate::cli) fn help_level(self) -> HelpLevel {
        self.help_level
    }
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum LeadingScan {
    Token(usize),
    HelpFlag,
    VersionFlag(usize),
    EndOfArgs,
    Fallback,
}

/// Scan leading global flags starting at `idx`, classifying what immediately
/// follows them so stage-one dispatch, shallow top-level help, and flagged
/// version validation share the exact same global-flag rules.
pub(in crate::cli) fn scan_leading_global_flags(args: &[OsString], mut idx: usize) -> LeadingScan {
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            return LeadingScan::Fallback;
        };
        if text == "-h" || text == "--help" {
            return LeadingScan::HelpFlag;
        }
        if text == "-V" || text == "--version" {
            return LeadingScan::VersionFlag(idx);
        }
        if text == "--" {
            return LeadingScan::Fallback;
        }
        if matches!(
            text,
            "--no-pager" | "--json" | "--non-interactive" | "-q" | "--quiet" | "-v" | "--verbose"
        ) {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "-C" | "-R" | "--repository" | "--color" | "--time" | "--lock-timeout"
        ) {
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return LeadingScan::Fallback;
            };
            if is_hyphen_prefixed(next) {
                return LeadingScan::Fallback;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("--color="))
            .or_else(|| text.strip_prefix("--time="))
            .or_else(|| text.strip_prefix("--lock-timeout="))
        {
            let _ = rest;
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C").or_else(|| text.strip_prefix("-R"))
            && !rest.is_empty()
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return LeadingScan::Fallback;
        }
        return LeadingScan::Token(idx);
    }
    LeadingScan::EndOfArgs
}

/// Skip leading global flags starting at `idx`, returning the index of the
/// first non-flag token if all skipped flags are well-formed known global
/// flags, or `None` to fall back to a broader parser.
fn skip_global_flags(args: &[OsString], idx: usize) -> Option<usize> {
    match scan_leading_global_flags(args, idx) {
        LeadingScan::Token(token_idx) => Some(token_idx),
        LeadingScan::HelpFlag
        | LeadingScan::VersionFlag(_)
        | LeadingScan::EndOfArgs
        | LeadingScan::Fallback => None,
    }
}

pub(in crate::cli) fn is_version_request(args: &[OsString]) -> bool {
    let LeadingScan::VersionFlag(version_idx) = scan_leading_global_flags(args, 1) else {
        return false;
    };
    matches!(
        scan_leading_global_flags(args, version_idx.saturating_add(1)),
        LeadingScan::EndOfArgs
    )
}

pub(in crate::cli) fn is_help_all_at(args: &[OsString], idx: usize) -> bool {
    args.get(idx).and_then(|arg| arg.to_str()) == Some("help")
        && args.get(idx.saturating_add(1)).and_then(|arg| arg.to_str()) == Some("--all")
        && idx.saturating_add(2) == args.len()
}

pub(super) fn is_top_level_help_subcommand_at(args: &[OsString], idx: usize) -> bool {
    args.get(idx).and_then(|arg| arg.to_str()) == Some("help")
        && (idx.saturating_add(1) == args.len() || is_help_all_at(args, idx))
}

pub(in crate::cli) fn is_top_level_help_request(args: &[OsString]) -> bool {
    if args.len() <= 1 {
        return true;
    }
    match scan_leading_global_flags(args, 1) {
        LeadingScan::HelpFlag => true,
        LeadingScan::Token(idx) => is_top_level_help_subcommand_at(args, idx),
        LeadingScan::VersionFlag(_) | LeadingScan::EndOfArgs | LeadingScan::Fallback => false,
    }
}

pub(in crate::cli) fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;

    if top_name == "help" {
        let target_idx = skip_global_flags(args, top_idx.saturating_add(1))?;
        let target_name = args.get(target_idx)?.to_str()?;
        let top = TopCommand::from_name(target_name)?;
        let child = if top.has_subcommands() {
            skip_global_flags(args, target_idx.saturating_add(1))
                .and_then(|idx| args.get(idx))
                .and_then(|arg| arg.to_str())
                .and_then(|child_name| NestedChild::from_group_and_name(top, child_name))
        } else {
            None
        };
        return Some(StageOneMatch {
            top,
            child,
            help_level: HelpLevel::Root,
        });
    }

    let top = TopCommand::from_name(top_name)?;

    if !top.has_subcommands() {
        return Some(StageOneMatch {
            top,
            child: None,
            help_level: HelpLevel::None,
        });
    }

    let child_idx = if top == TopCommand::Agent {
        Some(top_idx.saturating_add(1))
    } else {
        skip_global_flags(args, top_idx.saturating_add(1))
    };
    let Some(child_idx) = child_idx else {
        return Some(StageOneMatch {
            top,
            child: None,
            help_level: HelpLevel::None,
        });
    };
    let Some(child_name) = args.get(child_idx).and_then(|arg| arg.to_str()) else {
        return Some(StageOneMatch {
            top,
            child: None,
            help_level: HelpLevel::None,
        });
    };

    if child_name == "help" {
        let child = skip_global_flags(args, child_idx.saturating_add(1))
            .and_then(|idx| args.get(idx))
            .and_then(|arg| arg.to_str())
            .and_then(|name| NestedChild::from_group_and_name(top, name));
        let help_level = if child.is_some() {
            HelpLevel::Group
        } else {
            HelpLevel::None
        };
        return Some(StageOneMatch {
            top,
            child,
            help_level,
        });
    }

    let child = NestedChild::from_group_and_name(top, child_name);
    Some(StageOneMatch {
        top,
        child,
        help_level: HelpLevel::None,
    })
}

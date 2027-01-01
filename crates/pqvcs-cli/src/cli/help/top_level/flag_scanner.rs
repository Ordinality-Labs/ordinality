//! Leading global-flag scanner shared by top-level help and help-topic fast paths.

use std::ffi::{OsStr, OsString};

use crate::cli::parse_lock_timeout;
use crate::term::ColorChoice;

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

#[derive(Debug, Default)]
pub(in crate::cli::help) struct GlobalFlagScanner {
    seen_change_dir: bool,
    seen_repository: bool,
    seen_color: bool,
    seen_no_pager: bool,
    seen_time: bool,
    seen_json: bool,
    seen_non_interactive: bool,
    seen_lock_timeout: bool,
    seen_quiet: bool,
    seen_verbose: bool,
    pub(in crate::cli::help) color: Option<ColorChoice>,
    pub(in crate::cli::help) no_pager: bool,
    pub(in crate::cli::help) json: bool,
    pub(in crate::cli::help) quiet: bool,
    pub(in crate::cli::help) verbose: bool,
}

pub(in crate::cli::help) enum GlobalFlagStep {
    Consumed(usize),
    NotAFlag,
    Invalid,
}

impl GlobalFlagScanner {
    /// Attempts to consume a single [`GlobalArgs`](crate::cli::GlobalArgs) flag
    /// starting at `args[idx]`, rejecting unknown, invalid, duplicate, or
    /// conflicting flags.
    pub(in crate::cli::help) fn try_consume(
        &mut self,
        args: &[OsString],
        idx: usize,
    ) -> GlobalFlagStep {
        let Some(arg) = args.get(idx) else {
            return GlobalFlagStep::NotAFlag;
        };
        let Some(text) = arg.to_str() else {
            return GlobalFlagStep::Invalid;
        };
        if text == "-C" {
            if self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return GlobalFlagStep::Invalid;
            };
            if is_hyphen_prefixed(next) {
                return GlobalFlagStep::Invalid;
            }
            self.seen_change_dir = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if rest.is_empty() || rest.starts_with('-') || self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            self.seen_change_dir = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-R" || text == "--repository" {
            if self.seen_change_dir || self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return GlobalFlagStep::Invalid;
            };
            if is_hyphen_prefixed(next) {
                return GlobalFlagStep::Invalid;
            }
            self.seen_repository = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("-R"))
        {
            if rest.is_empty()
                || rest.starts_with('-')
                || self.seen_change_dir
                || self.seen_repository
            {
                return GlobalFlagStep::Invalid;
            }
            self.seen_repository = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--color" {
            if self.seen_color {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            let Some(parsed) = ColorChoice::parse(next) else {
                return GlobalFlagStep::Invalid;
            };
            self.seen_color = true;
            self.color = Some(parsed);
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--color=") {
            if self.seen_color {
                return GlobalFlagStep::Invalid;
            }
            let Some(parsed) = ColorChoice::parse(rest) else {
                return GlobalFlagStep::Invalid;
            };
            self.seen_color = true;
            self.color = Some(parsed);
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--no-pager" {
            if self.seen_no_pager {
                return GlobalFlagStep::Invalid;
            }
            self.seen_no_pager = true;
            self.no_pager = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--time" {
            if self.seen_time {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            if !matches!(next, "relative" | "utc") {
                return GlobalFlagStep::Invalid;
            }
            self.seen_time = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--time=") {
            if self.seen_time || !matches!(rest, "relative" | "utc") {
                return GlobalFlagStep::Invalid;
            }
            self.seen_time = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--json" {
            if self.seen_json {
                return GlobalFlagStep::Invalid;
            }
            self.seen_json = true;
            self.json = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--non-interactive" {
            if self.seen_non_interactive {
                return GlobalFlagStep::Invalid;
            }
            self.seen_non_interactive = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--lock-timeout" {
            if self.seen_lock_timeout {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            if next.starts_with('-') || parse_lock_timeout(next).is_err() {
                return GlobalFlagStep::Invalid;
            }
            self.seen_lock_timeout = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--lock-timeout=") {
            if self.seen_lock_timeout || parse_lock_timeout(rest).is_err() {
                return GlobalFlagStep::Invalid;
            }
            self.seen_lock_timeout = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-q" || text == "--quiet" {
            if self.seen_quiet || self.seen_verbose {
                return GlobalFlagStep::Invalid;
            }
            self.seen_quiet = true;
            self.quiet = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-v" || text == "--verbose" {
            if self.seen_verbose || self.seen_quiet {
                return GlobalFlagStep::Invalid;
            }
            self.seen_verbose = true;
            self.verbose = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text.starts_with('-') {
            return GlobalFlagStep::Invalid;
        }
        GlobalFlagStep::NotAFlag
    }

    /// Consumes zero or more consecutive valid global flags starting at `idx`,
    /// returning the next index or `None` if an invalid/conflicting flag was
    /// encountered.
    pub(in crate::cli::help) fn consume_all(
        &mut self,
        args: &[OsString],
        mut idx: usize,
    ) -> Option<usize> {
        while idx < args.len() {
            match self.try_consume(args, idx) {
                GlobalFlagStep::Consumed(next) => idx = next,
                GlobalFlagStep::NotAFlag => return Some(idx),
                GlobalFlagStep::Invalid => return None,
            }
        }
        Some(idx)
    }
}

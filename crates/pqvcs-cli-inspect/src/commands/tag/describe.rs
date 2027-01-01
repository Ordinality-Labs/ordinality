//! `ord tag describe [REV]` nearest-tag distance lookup for deterministic
//! version strings in text and `ordinality.cli.v1` JSON modes.

use std::cmp::Ordering;
use std::collections::{hash_map::Entry, HashMap, HashSet, VecDeque};

use pqvcs_cli_engine::revset::glob_match;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::KernelError;

use super::super::log::{prefix, HEX_PREFIX};
use super::super::RunContext;
use super::{classify_tag, format_object_id, load_change, load_tag, load_view};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset::resolve_with;

/// Arguments of `ord tag describe`.
#[derive(Debug, Default)]
pub struct TagDescribeArgs {
    /// Target revision or revset to describe (defaults to `@`).
    pub revision: Option<String>,
    /// Include lightweight tags alongside annotated and signed tags.
    pub tags: bool,
    /// Only consider tags matching at least one glob pattern (`*` and `?`).
    pub match_patterns: Vec<String>,
    /// Ignore tags matching any exclude glob pattern (`*` and `?`).
    pub exclude_patterns: Vec<String>,
    /// Only match tags pointing directly at the target revision (distance 0).
    pub exact_match: bool,
    /// Fall back to the abbreviated revision prefix when no tag matches.
    pub always: bool,
    /// Follow only the first parent when walking ancestors.
    pub first_parent: bool,
    /// Length of the abbreviated revision hex prefix (defaults to 12; `0` omits `-<distance>-g<rev>`).
    pub abbrev: Option<usize>,
}

struct CandidateTag<'a> {
    name: &'a [u8],
    tag_type: &'static str,
    created_at: u64,
}

impl CandidateTag<'_> {
    fn cmp_tie_break(&self, other: &Self) -> Ordering {
        other
            .created_at
            .cmp(&self.created_at)
            .then_with(|| self.name.cmp(other.name))
    }
}

pub(super) fn describe(args: &TagDescribeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let target_rev = resolve_with(&repo, repo.store(), &idx, Some(&view), rev_expr)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let target_change_id = load_change_owned_cached(&repo, &mut changes, &target_rev)?
        .id
        .render();

    let mut candidates: HashMap<&ObjectId, Vec<CandidateTag<'_>>> = HashMap::new();
    for (name, rev) in view.tags() {
        let (tag_type, _signed) = classify_tag(&repo, &view, name)?;
        if !args.tags && tag_type == "lightweight" {
            continue;
        }
        if !args.match_patterns.is_empty()
            && !args
                .match_patterns
                .iter()
                .any(|pat| glob_match(name, pat.as_bytes()))
        {
            continue;
        }
        if args
            .exclude_patterns
            .iter()
            .any(|pat| glob_match(name, pat.as_bytes()))
        {
            continue;
        }
        let created_at = match view.tag_object(name) {
            Some(tag_obj_id) => load_tag(&repo, tag_obj_id)?.time,
            None => load_change_owned_cached(&repo, &mut changes, rev)?.time,
        };
        candidates.entry(rev).or_default().push(CandidateTag {
            name: name.as_slice(),
            tag_type,
            created_at,
        });
    }

    let mut best: Option<(u64, CandidateTag<'_>)> = None;
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<(ObjectId, u64)> = VecDeque::new();
    visited.insert(target_rev.clone());
    queue.push_back((target_rev.clone(), 0));

    while let Some((rev, dist)) = queue.pop_front() {
        if let Some((best_dist, _)) = &best
            && dist > *best_dist
        {
            break;
        }
        if let Some(tags_here) = candidates.get(&rev) {
            for cand in tags_here {
                let replace = match &best {
                    None => true,
                    Some((best_dist, best_tag)) => {
                        dist < *best_dist
                            || (dist == *best_dist
                                && cand.cmp_tie_break(best_tag) == Ordering::Less)
                    }
                };
                if replace {
                    best = Some((
                        dist,
                        CandidateTag {
                            name: cand.name,
                            tag_type: cand.tag_type,
                            created_at: cand.created_at,
                        },
                    ));
                }
            }
        }
        if args.exact_match || best.is_some() {
            continue;
        }
        let parents = load_change_owned_cached(&repo, &mut changes, &rev)?
            .parents
            .clone();
        let next_dist = dist.saturating_add(1);
        if args.first_parent {
            if let Some(first) = parents.into_iter().next()
                && visited.insert(first.clone())
            {
                queue.push_back((first, next_dist));
            }
        } else {
            for parent in parents {
                if visited.insert(parent.clone()) {
                    queue.push_back((parent, next_dist));
                }
            }
        }
    }

    let rev_hex = hex::encode(target_rev.digest());
    let abbrev_len = args.abbrev.unwrap_or(HEX_PREFIX);
    let rev_prefix = prefix(&rev_hex, abbrev_len);
    let rev_str = format_object_id(&target_rev);

    if let Some((distance, matched)) = best {
        let tag_name = escape(matched.name);
        let exact = distance == 0;
        let described = if exact || args.abbrev == Some(0) {
            tag_name.clone()
        } else {
            format!("{tag_name}-{distance}-g{rev_prefix}")
        };
        if ctx.is_json() {
            let body = json::success_stream("tag describe", 256, |w| {
                w.object(|obj| {
                    obj.field_str("tag", &tag_name);
                    obj.field_u64("distance", distance);
                    obj.field_bool("exact", exact);
                    obj.field_str("tag_type", matched.tag_type);
                    obj.field_str("revision", &rev_str);
                    obj.field_str("change_id", &target_change_id);
                    obj.field_str("described", &described);
                });
            });
            return ctx.write_stdout(&body);
        }
        return ctx.write_stdout(&format!("{described}\n"));
    }

    if args.always {
        let fallback_len = args.abbrev.filter(|&n| n > 0).unwrap_or(HEX_PREFIX);
        let described = prefix(&rev_hex, fallback_len);
        if ctx.is_json() {
            let body = json::success_stream("tag describe", 256, |w| {
                w.object(|obj| {
                    obj.field_null("tag");
                    obj.field_null("distance");
                    obj.field_bool("exact", false);
                    obj.field_null("tag_type");
                    obj.field_str("revision", &rev_str);
                    obj.field_str("change_id", &target_change_id);
                    obj.field_str("described", described);
                });
            });
            return ctx.write_stdout(&body);
        }
        return ctx.write_stdout(&format!("{described}\n"));
    }

    if args.exact_match {
        Err(CliError::Tag(format!(
            "no matching tag points directly at revision '{}'",
            escape(rev_expr.as_bytes())
        )))
    } else if args.tags {
        Err(CliError::Tag(format!(
            "no matching tag reachable from '{}' (pass --always to fall back to a revision prefix)",
            escape(rev_expr.as_bytes())
        )))
    } else {
        Err(CliError::Tag(format!(
            "no matching annotated or signed tag reachable from '{}' (pass --tags to include lightweight tags or --always to fall back to a revision prefix)",
            escape(rev_expr.as_bytes())
        )))
    }
}

fn load_change_owned_cached<'c>(
    repo: &Repo,
    cache: &'c mut HashMap<ObjectId, Change>,
    id: &ObjectId,
) -> Result<&'c Change, CliError> {
    match cache.entry(id.clone()) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => Ok(entry.insert(load_change(repo, id)?)),
    }
}

impl clap::Args for TagDescribeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .value_name("REV")
                .help("Target revision or revset to describe (defaults to `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("tags")
                .long("tags")
                .help("Include lightweight tags alongside annotated and signed tags"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("match_patterns")
                .long("match")
                .value_name("GLOB")
                .help("Only consider tags matching GLOB (`*` and `?`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("exclude_patterns")
                .long("exclude")
                .value_name("GLOB")
                .help("Ignore tags matching GLOB (`*` and `?`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("exact_match")
                .long("exact-match")
                .help("Only match tags pointing directly at the target revision"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("always")
                .long("always")
                .help("Fall back to the abbreviated revision prefix when no tag matches"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("first_parent")
                .long("first-parent")
                .help("Follow only the first parent when walking ancestors"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("abbrev")
                .long("abbrev")
                .value_name("N")
                .help("Length of abbreviated revision hex prefix (default 12; `0` suppresses `-<distance>-g<rev>`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TagDescribeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            tags: pqvcs_cli_runtime::cli_args::take_flag(matches, "tags"),
            match_patterns: pqvcs_cli_runtime::cli_args::take_vec(matches, "match_patterns")?,
            exclude_patterns: pqvcs_cli_runtime::cli_args::take_vec(matches, "exclude_patterns")?,
            exact_match: pqvcs_cli_runtime::cli_args::take_flag(matches, "exact_match"),
            always: pqvcs_cli_runtime::cli_args::take_flag(matches, "always"),
            first_parent: pqvcs_cli_runtime::cli_args::take_flag(matches, "first_parent"),
            abbrev: pqvcs_cli_runtime::cli_args::take_opt(matches, "abbrev")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

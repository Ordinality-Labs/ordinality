//! Git tree budget validation during import.

use std::collections::HashMap;

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::check_entry_name;

use super::super::objects::CatFile;
use super::tree_cache::ParsedGitTreeCache;
use pqvcs_cli_core::wc::tree::{TreeBudget, TreeStats};
use pqvcs_cli_core::CliError;

#[doc(hidden)]
pub type TreeBudgetCache = HashMap<(GitId, bool), TreeStats>;

#[cfg(debug_assertions)]
std::thread_local! {
    static TREE_BUDGET_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_tree_budget_read() {
    TREE_BUDGET_READS.with(|count| count.set(count.get().saturating_add(1)));
    super::record_checkout_move_git_tree_read_if_active();
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_tree_budget_reads() -> usize {
    TREE_BUDGET_READS.with(|count| count.replace(0))
}

#[doc(hidden)]
pub fn validate_git_tree_budget(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    prefix: &[u8],
    skip_invalid_names: bool,
    cache: &mut TreeBudgetCache,
    tree_cache: &mut ParsedGitTreeCache,
) -> Result<(), CliError> {
    struct Frame {
        id: GitId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, GitId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    if let Some(&stats) = cache.get(&(tree_id.clone(), skip_invalid_names)) {
        stats.check_at(initial_depth, prefix.len())?;
        return Ok(());
    }
    let budget = TreeBudget::default();
    let enter = |reader: &mut CatFile,
                 tree_cache: &mut ParsedGitTreeCache,
                 id: GitId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        #[cfg(debug_assertions)]
        record_tree_budget_read();
        let entries = tree_cache.get_or_parse(reader, format, &id)?;
        let mut stats = TreeStats::default();
        let mut pending_dirs = Vec::new();
        for entry in entries.iter() {
            let valid = !skip_invalid_names || check_entry_name(&entry.name).is_ok();
            if entry.mode == 0o040000 && valid {
                pending_dirs.push((entry.name.len(), entry.id.clone()));
            } else {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
        pending_dirs.reverse();
        Ok(Frame {
            id,
            parent_name_len,
            depth,
            stats,
            pending_dirs,
        })
    };

    let mut stack = vec![enter(
        reader,
        tree_cache,
        tree_id.clone(),
        None,
        initial_depth,
    )?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = cache.get(&(child_id.clone(), skip_invalid_names)) {
                    child_stats.check_at(child_depth, 0)?;
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(
                reader,
                tree_cache,
                child_id,
                Some(name_len),
                child_depth,
            )?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        if let Some(parent) = stack.last_mut() {
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            return Ok(());
        }
    }
}

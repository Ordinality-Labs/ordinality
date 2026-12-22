use super::*;

pub(super) type TreeBudgetCache = HashMap<(GitId, bool), TreeStats>;

pub(super) const MAX_PARSED_GIT_TREES: usize = 4_096;
pub(super) const MAX_PARSED_GIT_TREE_ENTRIES: usize = 262_144;

#[cfg(test)]
std::thread_local! {
    static PARSED_GIT_TREE_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_parsed_git_tree_miss() {
    PARSED_GIT_TREE_MISSES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn take_parsed_git_tree_misses() -> usize {
    PARSED_GIT_TREE_MISSES.with(|count| count.replace(0))
}

/// Bounded session cache of parsed Git tree entries keyed by [`GitId`].
/// Shared across `attribute_probe_tree`, `validate_git_tree_budget`,
/// `Conversion::enter_directory`, and `flatten_git_tree` so each changed Git
/// tree is read over `CatFile` and parsed at most once.
pub(super) struct ParsedGitTreeCache {
    pub(super) entries: HashMap<GitId, Rc<[GitTreeEntry]>>,
    pub(super) order: VecDeque<(GitId, usize)>,
    pub(super) total_entries: usize,
    max_trees: usize,
    max_entries: usize,
}

impl Default for ParsedGitTreeCache {
    fn default() -> Self {
        Self::with_limits(MAX_PARSED_GIT_TREES, MAX_PARSED_GIT_TREE_ENTRIES)
    }
}

impl ParsedGitTreeCache {
    pub(super) fn with_limits(max_trees: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_entries: 0,
            max_trees,
            max_entries,
        }
    }

    fn insert_parsed(&mut self, tree_id: &GitId, parsed: &Rc<[GitTreeEntry]>) {
        let count = parsed.len();
        if self.max_trees > 0 && count <= self.max_entries {
            while self.entries.len() >= self.max_trees
                || self.total_entries.saturating_add(count) > self.max_entries
            {
                let Some((evicted_id, evicted_count)) = self.order.pop_front() else {
                    break;
                };
                if self.entries.remove(&evicted_id).is_some() {
                    self.total_entries = self.total_entries.saturating_sub(evicted_count);
                }
            }
            self.entries.insert(tree_id.clone(), Rc::clone(parsed));
            self.order.push_back((tree_id.clone(), count));
            self.total_entries = self.total_entries.saturating_add(count);
        }
    }

    pub(super) fn get_or_parse(
        &mut self,
        reader: &mut CatFile,
        format: ObjectFormat,
        tree_id: &GitId,
    ) -> Result<Rc<[GitTreeEntry]>, CliError> {
        if let Some(cached) = self.entries.get(tree_id) {
            return Ok(Rc::clone(cached));
        }
        #[cfg(test)]
        record_parsed_git_tree_miss();
        let body = object(reader, tree_id, GitObjectType::Tree)?;
        let parsed: Rc<[GitTreeEntry]> = Rc::from(parse_tree(format, &body)?);
        self.insert_parsed(tree_id, &parsed);
        Ok(parsed)
    }

    pub(super) fn get_or_parse_optional(
        &mut self,
        reader: &mut CatFile,
        format: ObjectFormat,
        tree_id: &GitId,
    ) -> Result<Option<Rc<[GitTreeEntry]>>, CliError> {
        if let Some(cached) = self.entries.get(tree_id) {
            return Ok(Some(Rc::clone(cached)));
        }
        match reader.read(tree_id)? {
            Some((GitObjectType::Tree, body)) => {
                #[cfg(test)]
                record_parsed_git_tree_miss();
                let parsed: Rc<[GitTreeEntry]> = Rc::from(parse_tree(format, &body)?);
                self.insert_parsed(tree_id, &parsed);
                Ok(Some(parsed))
            }
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during import",
            )),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static TREE_BUDGET_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_tree_budget_read() {
    TREE_BUDGET_READS.with(|count| count.set(count.get().saturating_add(1)));
    super::record_checkout_move_git_tree_read_if_active();
}

#[cfg(test)]
pub(super) fn take_tree_budget_reads() -> usize {
    TREE_BUDGET_READS.with(|count| count.replace(0))
}

pub(super) fn validate_git_tree_budget(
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
        #[cfg(test)]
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

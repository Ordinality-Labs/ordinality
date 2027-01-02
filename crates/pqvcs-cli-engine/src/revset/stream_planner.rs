//! Forward-walkable revset planner mapping [`RevsetExpr`] onto [`PlannedExpr`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use crate::diff_search::DiffFilter;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::MAX_REVSET_ALIAS_DEPTH;

use super::parity::{default_trunk, eval_bookmarks, eval_working_copies, RevsetPrefs};
use super::stream::collect_all_roots;
use super::{alias_source, load_change_cached, parse_revset_with_aliases, DateBound, RevsetExpr};

pub(super) enum StreamPredicate {
    Always,
    Description(String),
    Author(String),
    Files(Vec<Vec<u8>>),
    DiffContains {
        filter: DiffFilter,
        path: Option<Vec<Vec<u8>>>,
    },
    After(u64),
    Before(u64),
    Merges,
    Empty,
    Conflicts,
    Agent(Option<String>),
    Mine,
    NotIn(HashSet<ObjectId>),
    And(Box<StreamPredicate>, Box<StreamPredicate>),
    Or(Box<StreamPredicate>, Box<StreamPredicate>),
    Not(Box<StreamPredicate>),
}

impl StreamPredicate {
    pub(super) fn and(lhs: Self, rhs: Self) -> Self {
        match (lhs, rhs) {
            (Self::Always, other) | (other, Self::Always) => other,
            (l, r) => Self::And(Box::new(l), Box::new(r)),
        }
    }

    pub(super) fn or(lhs: Self, rhs: Self) -> Self {
        match (lhs, rhs) {
            (Self::Always, _) | (_, Self::Always) => Self::Always,
            (l, r) => Self::Or(Box::new(l), Box::new(r)),
        }
    }

    pub(super) fn is_always(&self) -> bool {
        matches!(self, Self::Always)
    }

    pub(super) fn contains_conflicts(&self) -> bool {
        match self {
            Self::Conflicts => true,
            Self::And(lhs, rhs) | Self::Or(lhs, rhs) => {
                lhs.contains_conflicts() || rhs.contains_conflicts()
            }
            Self::Not(inner) => inner.contains_conflicts(),
            Self::Always
            | Self::Description(_)
            | Self::Author(_)
            | Self::Files(_)
            | Self::DiffContains { .. }
            | Self::After(_)
            | Self::Before(_)
            | Self::Merges
            | Self::Empty
            | Self::Agent(_)
            | Self::Mine
            | Self::NotIn(_) => false,
        }
    }
}

pub(super) struct PlannedExpr {
    pub(super) roots: Vec<ObjectId>,
    pub(super) excluded: Vec<ObjectId>,
    pub(super) walk_ancestors: bool,
    pub(super) pred: StreamPredicate,
    pub(super) is_all_universe: bool,
}

pub(super) struct StreamPlanner<'a, 'r, 'b> {
    pub(super) store: &'a dyn ObjectStore,
    pub(super) hash: pqvcs_kernel::hash::HashAlgorithm,
    pub(super) workspace_name: &'a [u8],
    pub(super) idx: &'a OpIndex,
    pub(super) view: Option<&'a View>,
    pub(super) remotes: &'r mut alias_source::RemoteBranchSource<'b>,
    pub(super) aliases: &'a BTreeMap<String, String>,
    pub(super) revset_prefs: &'a RevsetPrefs,
    pub(super) now_ms: u64,
}

impl StreamPlanner<'_, '_, '_> {
    fn all_roots(&mut self) -> Result<Vec<ObjectId>, CliError> {
        self.view.map_or(Ok(Vec::new()), |v| {
            Ok(collect_all_roots(v, self.remotes.get_or_load()?))
        })
    }

    fn resolve_symbol(
        &mut self,
        sym: &str,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<ObjectId, CliError> {
        let mut seen = BTreeSet::new();
        let mut aliases = alias_source::AliasSource::from_map(self.aliases);
        let resolved = alias_source::resolve_with_aliases_cached(
            self.store,
            self.hash,
            self.workspace_name,
            self.idx,
            self.view,
            self.remotes,
            sym,
            &mut aliases,
            &mut seen,
            0,
            changes,
        )?;
        Ok(resolved.id)
    }

    pub(super) fn try_plan(
        &mut self,
        expr: &RevsetExpr,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<PlannedExpr>, CliError> {
        self.try_plan_inner(expr, 0, changes)
    }

    fn try_plan_inner(
        &mut self,
        expr: &RevsetExpr,
        config_depth: usize,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<PlannedExpr>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
                let id = self.resolve_symbol(sym, changes)?;
                Ok(Some(PlannedExpr {
                    roots: vec![id],
                    excluded: Vec::new(),
                    walk_ancestors: false,
                    pred: StreamPredicate::Always,
                    is_all_universe: false,
                }))
            }
            RevsetExpr::All => Ok(Some(PlannedExpr {
                roots: self.all_roots()?,
                excluded: Vec::new(),
                walk_ancestors: true,
                pred: StreamPredicate::Always,
                is_all_universe: true,
            })),
            RevsetExpr::WorkingCopies => Ok(Some(PlannedExpr {
                roots: eval_working_copies(self.view).into_iter().collect(),
                excluded: Vec::new(),
                walk_ancestors: false,
                pred: StreamPredicate::Always,
                is_all_universe: false,
            })),
            RevsetExpr::Bookmarks(pattern) => Ok(Some(PlannedExpr {
                roots: eval_bookmarks(self.view, pattern.as_deref())
                    .into_iter()
                    .collect(),
                excluded: Vec::new(),
                walk_ancestors: false,
                pred: StreamPredicate::Always,
                is_all_universe: false,
            })),
            RevsetExpr::Trunk => self.plan_trunk(config_depth, changes),
            RevsetExpr::Immutable => self.plan_immutable(config_depth, changes),
            RevsetExpr::Mutable => {
                let Some(imm) = self.plan_immutable(config_depth, changes)? else {
                    return Ok(None);
                };
                if imm.walk_ancestors && imm.excluded.is_empty() && imm.pred.is_always() {
                    Ok(Some(PlannedExpr {
                        roots: self.all_roots()?,
                        excluded: imm.roots,
                        walk_ancestors: true,
                        pred: StreamPredicate::Always,
                        is_all_universe: false,
                    }))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Ancestors(inner) => {
                let Some(sub) = self.try_plan_inner(inner, config_depth, changes)? else {
                    return Ok(None);
                };
                if sub.excluded.is_empty() && sub.pred.is_always() {
                    Ok(Some(PlannedExpr {
                        roots: sub.roots,
                        excluded: Vec::new(),
                        walk_ancestors: true,
                        pred: StreamPredicate::Always,
                        is_all_universe: sub.is_all_universe,
                    }))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Parents(inner) => {
                let Some(sub) = self.try_plan_inner(inner, config_depth, changes)? else {
                    return Ok(None);
                };
                if !sub.walk_ancestors && sub.excluded.is_empty() && sub.pred.is_always() {
                    let mut parents = Vec::new();
                    for root in sub.roots {
                        let ps = load_change_cached(self.store, &root, changes)?
                            .parents
                            .clone();
                        parents.extend(ps);
                    }
                    Ok(Some(PlannedExpr {
                        roots: parents,
                        excluded: Vec::new(),
                        walk_ancestors: false,
                        pred: StreamPredicate::Always,
                        is_all_universe: false,
                    }))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Range { from, to } => {
                let (upper_roots, upper_is_all) = match to {
                    None => (self.all_roots()?, true),
                    Some(sub) => {
                        let Some(planned) = self.try_plan_inner(sub, config_depth, changes)? else {
                            return Ok(None);
                        };
                        if planned.excluded.is_empty() && planned.pred.is_always() {
                            (planned.roots, planned.is_all_universe)
                        } else {
                            return Ok(None);
                        }
                    }
                };
                let lower_roots = match from {
                    None => Vec::new(),
                    Some(sub) => {
                        let Some(planned) = self.try_plan_inner(sub, config_depth, changes)? else {
                            return Ok(None);
                        };
                        if planned.excluded.is_empty() && planned.pred.is_always() {
                            planned.roots
                        } else {
                            return Ok(None);
                        }
                    }
                };
                let is_all_universe = upper_is_all && lower_roots.is_empty();
                Ok(Some(PlannedExpr {
                    roots: upper_roots,
                    excluded: lower_roots,
                    walk_ancestors: true,
                    pred: StreamPredicate::Always,
                    is_all_universe,
                }))
            }
            RevsetExpr::Description(q) => Ok(Some(
                self.all_with(StreamPredicate::Description(q.to_lowercase()))?,
            )),
            RevsetExpr::Author(q) => Ok(Some(
                self.all_with(StreamPredicate::Author(q.to_lowercase()))?,
            )),
            RevsetExpr::Files(path) => {
                Ok(Some(self.all_with(StreamPredicate::Files(path.clone()))?))
            }
            RevsetExpr::DiffContains { pattern, path } => {
                let filter = DiffFilter::from_regex(pattern)?;
                Ok(Some(self.all_with(StreamPredicate::DiffContains {
                    filter,
                    path: path.clone(),
                })?))
            }
            RevsetExpr::After(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                Ok(Some(self.all_with(StreamPredicate::After(threshold))?))
            }
            RevsetExpr::Before(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                Ok(Some(self.all_with(StreamPredicate::Before(threshold))?))
            }
            RevsetExpr::Merges => Ok(Some(self.all_with(StreamPredicate::Merges)?)),
            RevsetExpr::Empty => Ok(Some(self.all_with(StreamPredicate::Empty)?)),
            RevsetExpr::Conflicts => Ok(Some(self.all_with(StreamPredicate::Conflicts)?)),
            RevsetExpr::Agent(q) => Ok(Some(
                self.all_with(StreamPredicate::Agent(q.as_ref().map(|s| s.to_lowercase())))?,
            )),
            RevsetExpr::Mine => Ok(Some(self.all_with(StreamPredicate::Mine)?)),
            RevsetExpr::Union(lhs, rhs) => {
                let (Some(mut left), Some(right)) = (
                    self.try_plan_inner(lhs, config_depth, changes)?,
                    self.try_plan_inner(rhs, config_depth, changes)?,
                ) else {
                    return Ok(None);
                };
                if left.walk_ancestors == right.walk_ancestors
                    && left.excluded.is_empty()
                    && right.excluded.is_empty()
                    && left.pred.is_always()
                    && right.pred.is_always()
                {
                    left.roots.extend(right.roots);
                    left.is_all_universe = left.is_all_universe || right.is_all_universe;
                    Ok(Some(left))
                } else if left.is_all_universe && right.is_all_universe {
                    left.pred = StreamPredicate::or(left.pred, right.pred);
                    Ok(Some(left))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Intersect(lhs, rhs) => {
                let (Some(mut left), Some(mut right)) = (
                    self.try_plan_inner(lhs, config_depth, changes)?,
                    self.try_plan_inner(rhs, config_depth, changes)?,
                ) else {
                    return Ok(None);
                };
                if right.is_all_universe {
                    left.pred = StreamPredicate::and(left.pred, right.pred);
                    Ok(Some(left))
                } else if left.is_all_universe {
                    right.pred = StreamPredicate::and(left.pred, right.pred);
                    Ok(Some(right))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Diff(lhs, rhs) => {
                let (Some(mut left), Some(right)) = (
                    self.try_plan_inner(lhs, config_depth, changes)?,
                    self.try_plan_inner(rhs, config_depth, changes)?,
                ) else {
                    return Ok(None);
                };
                if right.is_all_universe {
                    left.pred =
                        StreamPredicate::and(left.pred, StreamPredicate::Not(Box::new(right.pred)));
                    Ok(Some(left))
                } else if right.walk_ancestors
                    && right.excluded.is_empty()
                    && right.pred.is_always()
                {
                    left.excluded.extend(right.roots);
                    left.is_all_universe = false;
                    Ok(Some(left))
                } else if !right.walk_ancestors
                    && right.excluded.is_empty()
                    && right.pred.is_always()
                {
                    let excluded_set: HashSet<ObjectId> = right.roots.into_iter().collect();
                    left.pred =
                        StreamPredicate::and(left.pred, StreamPredicate::NotIn(excluded_set));
                    left.is_all_universe = false;
                    Ok(Some(left))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Descendants(_)
            | RevsetExpr::Children(_)
            | RevsetExpr::Heads(_)
            | RevsetExpr::Roots(_)
            | RevsetExpr::ForkPoint(_)
            | RevsetExpr::DagRange { .. } => Ok(None),
        }
    }

    fn plan_trunk(
        &mut self,
        config_depth: usize,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<PlannedExpr>, CliError> {
        let Some(raw) = self.revset_prefs.trunk.as_deref() else {
            let remotes = self.remotes.get_or_load()?;
            return Ok(Some(PlannedExpr {
                roots: default_trunk(self.view, remotes).into_iter().collect(),
                excluded: Vec::new(),
                walk_ancestors: false,
                pred: StreamPredicate::Always,
                is_all_universe: false,
            }));
        };
        if config_depth >= MAX_REVSET_ALIAS_DEPTH {
            return Err(CliError::InvalidRevset(
                "recursive 'revset.trunk' configuration exceeded maximum depth".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        let ast =
            parse_revset_with_aliases(raw, self.view, self.remotes, self.aliases, &mut seen, 0)?;
        self.try_plan_inner(&ast, config_depth.saturating_add(1), changes)
    }

    fn plan_immutable(
        &mut self,
        config_depth: usize,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<PlannedExpr>, CliError> {
        if let Some(raw) = self.revset_prefs.immutable_heads.as_deref() {
            if config_depth >= MAX_REVSET_ALIAS_DEPTH {
                return Err(CliError::InvalidRevset(
                    "recursive 'revset.immutable_heads' configuration exceeded maximum depth"
                        .to_owned(),
                ));
            }
            let mut seen = BTreeSet::new();
            let ast = parse_revset_with_aliases(
                raw,
                self.view,
                self.remotes,
                self.aliases,
                &mut seen,
                0,
            )?;
            let Some(sub) = self.try_plan_inner(&ast, config_depth.saturating_add(1), changes)?
            else {
                return Ok(None);
            };
            if sub.excluded.is_empty() && sub.pred.is_always() {
                return Ok(Some(PlannedExpr {
                    roots: sub.roots,
                    excluded: Vec::new(),
                    walk_ancestors: true,
                    pred: StreamPredicate::Always,
                    is_all_universe: sub.is_all_universe,
                }));
            }
            return Ok(None);
        }

        let Some(trunk) = self.plan_trunk(config_depth, changes)? else {
            return Ok(None);
        };
        if !trunk.excluded.is_empty() || !trunk.pred.is_always() {
            return Ok(None);
        }
        let mut roots = trunk.roots;
        if let Some(view) = self.view {
            for (_, rev) in view.tags() {
                roots.push(rev.clone());
            }
        }
        for rev in self.remotes.get_or_load()?.values() {
            roots.push(rev.clone());
        }
        Ok(Some(PlannedExpr {
            roots,
            excluded: Vec::new(),
            walk_ancestors: true,
            pred: StreamPredicate::Always,
            is_all_universe: false,
        }))
    }

    fn all_with(&mut self, pred: StreamPredicate) -> Result<PlannedExpr, CliError> {
        Ok(PlannedExpr {
            roots: self.all_roots()?,
            excluded: Vec::new(),
            walk_ancestors: true,
            pred,
            is_all_universe: true,
        })
    }
}

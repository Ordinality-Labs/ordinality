//! Leaf-entry and conflict-expression 3-way merge helpers for [`crate::wc::tree_merge`].

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{EntryStep, MergeCtx};
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::resolution_cache::ResolutionCache;
use crate::wc::state::Entry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConflictExpr {
    pub(super) bases: Vec<ConflictSide>,
    pub(super) adds: Vec<ConflictSide>,
}

pub(super) enum MergedPath {
    Absent,
    Clean(Entry),
    AutoResolved(Option<Entry>),
    Conflict(Entry),
}

fn compose_with_crisscross_guard(
    store: &dyn ObjectStore,
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<ConflictExpr, CliError> {
    let base_expr = entry_to_expr(store, base)?;
    let ours_expr = entry_to_expr(store, ours)?;
    let theirs_expr = entry_to_expr(store, theirs)?;
    let mut composed = compose_exprs(base_expr, ours_expr.clone(), theirs_expr.clone());

    // Guard against crisscross / opposing-resolution cancellation: when the
    // base is a conflict (e.g. a virtual merge base `A + B - O`) and `ours`
    // and `theirs` are distinct clean entries (`A` and `B`), pure algebraic
    // cancellation produces `O`, which would silently drop both edits.
    if base.is_some_and(|e| e.kind == EntryKind::Conflict)
        && composed.bases.is_empty()
        && composed.adds.len() == 1
        && let (Some(only), Some(o_side), Some(t_side)) = (
            composed.adds.first(),
            (ours_expr.bases.is_empty())
                .then(|| ours_expr.adds.first())
                .flatten(),
            (theirs_expr.bases.is_empty())
                .then(|| theirs_expr.adds.first())
                .flatten(),
        )
        && only != o_side
        && only != t_side
    {
        composed = ConflictExpr {
            bases: vec![only.clone()],
            adds: vec![o_side.clone(), t_side.clone()],
        };
    }

    Ok(composed)
}

pub(super) fn resolve_collision<'a>(
    ctx: &mut MergeCtx<'_, '_, '_>,
    name: &[u8],
    path: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<EntryStep<'a>, CliError> {
    let store = ctx.cache.store();
    let composed = compose_with_crisscross_guard(store, base, ours, theirs)?;
    match resolve_expr(
        store,
        ctx.hash_alg,
        composed,
        ctx.origin,
        false,
        ctx.resolution_cache,
        ctx.now,
    )? {
        MergedPath::Absent => Ok(EntryStep::Done(None)),
        MergedPath::Clean(entry) | MergedPath::Conflict(entry) => {
            Ok(EntryStep::Done(Some(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target,
            })))
        }
        MergedPath::AutoResolved(entry_opt) => {
            ctx.auto_resolved.push(path.to_vec());
            Ok(EntryStep::Done(entry_opt.map(|entry| TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target,
            })))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn merge_leaf_entries(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    name: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
    resolution_cache: Option<&ResolutionCache>,
    now: u64,
) -> Result<(Option<TreeEntry>, bool), CliError> {
    let composed = compose_with_crisscross_guard(store, base, ours, theirs)?;
    match resolve_expr(
        store,
        hash_alg,
        composed,
        origin,
        true,
        resolution_cache,
        now,
    )? {
        MergedPath::Absent => Ok((None, false)),
        MergedPath::Clean(entry) | MergedPath::Conflict(entry) => Ok((
            Some(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target,
            }),
            false,
        )),
        MergedPath::AutoResolved(entry_opt) => Ok((
            entry_opt.map(|entry| TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target,
            }),
            true,
        )),
    }
}

fn entry_to_expr(
    store: &dyn ObjectStore,
    entry: Option<&TreeEntry>,
) -> Result<ConflictExpr, CliError> {
    match entry {
        None => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::absent()],
        }),
        Some(entry) if entry.kind == EntryKind::Conflict => {
            let mc =
                MultiConflict::decode_any(&store.get(&entry.target)?).map_err(KernelError::from)?;
            Ok(ConflictExpr {
                bases: mc.bases,
                adds: mc.adds,
            })
        }
        Some(entry) => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::entry(entry.kind, entry.target.clone())],
        }),
    }
}

pub(super) fn compose_exprs(
    base: ConflictExpr,
    ours: ConflictExpr,
    theirs: ConflictExpr,
) -> ConflictExpr {
    let mut bases = ours.bases;
    bases.extend(theirs.bases);
    bases.extend(base.adds);

    let mut adds = ours.adds;
    adds.extend(theirs.adds);
    adds.extend(base.bases);

    let mut remaining_bases = bases;
    let mut remaining_adds = Vec::with_capacity(adds.len());
    for add in adds {
        if let Some(pos) = remaining_bases.iter().position(|b| b == &add) {
            remaining_bases.remove(pos);
        } else {
            remaining_adds.push(add);
        }
    }

    ConflictExpr {
        bases: remaining_bases,
        adds: remaining_adds,
    }
}

fn side_to_merged_path(side: &ConflictSide) -> Result<MergedPath, CliError> {
    match (side.kind, &side.target) {
        (None, None) => Ok(MergedPath::Absent),
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => Ok(MergedPath::Clean(Entry {
            kind,
            target: target.clone(),
        })),
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

pub(super) fn resolve_expr(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    expr: ConflictExpr,
    origin: ConflictOrigin,
    allow_text_merge: bool,
    resolution_cache: Option<&ResolutionCache>,
    now: u64,
) -> Result<MergedPath, CliError> {
    if expr.bases.is_empty()
        && let [only] = expr.adds.as_slice()
    {
        return side_to_merged_path(only);
    }

    if allow_text_merge
        && let ([base], [ours, theirs]) = (expr.bases.as_slice(), expr.adds.as_slice())
    {
        if ours == theirs {
            return side_to_merged_path(ours);
        }
        if let Some(merged_entry) = try_merge_text_sides(store, hash_alg, base, ours, theirs)? {
            return Ok(MergedPath::Clean(merged_entry));
        }
    }

    if let Some(res_cache) = resolution_cache
        && let Some(cached) = res_cache.lookup(store, &expr.bases, &expr.adds, now)
    {
        return Ok(MergedPath::AutoResolved(cached.into_entry()));
    }

    let conflict = MultiConflict {
        origin,
        bases: expr.bases,
        adds: expr.adds,
    };
    let id = store.put(&conflict.encode_minimal()?)?;
    Ok(MergedPath::Conflict(Entry {
        kind: EntryKind::Conflict,
        target: id,
    }))
}

fn merge_file_mode(b_kind: EntryKind, o_kind: EntryKind, t_kind: EntryKind) -> Option<EntryKind> {
    if !matches!(b_kind, EntryKind::File | EntryKind::Executable)
        || !matches!(o_kind, EntryKind::File | EntryKind::Executable)
        || !matches!(t_kind, EntryKind::File | EntryKind::Executable)
    {
        return None;
    }
    if o_kind == t_kind || t_kind == b_kind {
        Some(o_kind)
    } else if o_kind == b_kind {
        Some(t_kind)
    } else {
        None
    }
}

fn try_merge_text_sides(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base: &ConflictSide,
    ours: &ConflictSide,
    theirs: &ConflictSide,
) -> Result<Option<Entry>, CliError> {
    let (
        (Some(b_kind), Some(b_target)),
        (Some(o_kind), Some(o_target)),
        (Some(t_kind), Some(t_target)),
    ) = (
        (base.kind, &base.target),
        (ours.kind, &ours.target),
        (theirs.kind, &theirs.target),
    )
    else {
        return Ok(None);
    };
    let Some(merged_kind) = merge_file_mode(b_kind, o_kind, t_kind) else {
        return Ok(None);
    };
    let Some([b_bytes, o_bytes, t_bytes]) =
        merge::load_text_merge_inputs(store, [b_target, o_target, t_target])?
    else {
        return Ok(None);
    };
    match merge::merge_text(&o_bytes, &b_bytes, &t_bytes) {
        MergeOutcome::Clean(merged) => {
            let target = store_file(store, hash_alg, &merged, &ChunkerParams::default())?;
            Ok(Some(Entry {
                kind: merged_kind,
                target,
            }))
        }
        MergeOutcome::Conflict { .. } => Ok(None),
    }
}

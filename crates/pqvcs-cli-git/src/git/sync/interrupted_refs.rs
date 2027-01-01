//! Recovery of interrupted Git export ref and `HEAD` transactions.

use std::collections::BTreeSet;

use pqvcs_kernel::git::{GitId, GitObjectType, GitSyncRecord, HeadState};

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::CliError;

use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::objects::{check_object_type, CatFile, CatFileCheck};
use super::super::refs::{self, GitState, HeadUpdate, RefUpdate};
use super::{
    apply_refs_and_head, before_raw_ref, detect_interference_for_workspace,
    head_matches_before_during_recovery, planned_raw_ref, print_warning, sync_ref_map,
    Interference, Marker,
};

fn object_exists(
    git: &Git,
    cfg: &GitConfig,
    reader: &mut Option<CatFile>,
    checker: &mut Option<CatFileCheck>,
    id: &GitId,
    expected: GitObjectType,
) -> Result<bool, CliError> {
    Ok(check_object_type(git, cfg, reader, checker, id)? == Some(expected))
}

/// Finishes the interrupted export's transaction under the compare-and-swap
/// it started with: a ref or `HEAD` is set to its planned value only while it
/// still holds the value the export observed, including absence, and only if
/// the target object exists in Git.
pub(super) fn finish_interrupted_refs(
    ws_name: &[u8],
    cfg: &GitConfig,
    git: &Git,
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<Interference, CliError> {
    let interference =
        detect_interference_for_workspace(ws_name, current, previous, marker, planned);
    for name in &interference.refs {
        print_warning(&format!(
            "left {} unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
            escape(name)
        ));
    }
    if interference.head {
        print_warning(
            "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
        );
    }
    let planned_refs = sync_ref_map(planned);
    let (mut reader, mut checker) = (None, None);
    let mut updates = Vec::new();
    let mut barrier_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before_peeled) in before_refs {
            let target = planned_raw_ref(marker, &planned_refs, name);
            let target_oid = target.as_ref().map(|(id, _)| id);
            let before = before_raw_ref(marker, name, before_peeled.as_ref());
            let now = current.raw_ref_oid(name).cloned();
            if now.as_ref() == target_oid {
                if before.as_ref() != target_oid {
                    barrier_refs.insert(name.clone());
                }
                continue;
            }
            if now == before {
                if let Some((target_id, expected_type)) = &target
                    && !object_exists(
                        git,
                        cfg,
                        &mut reader,
                        &mut checker,
                        target_id,
                        *expected_type,
                    )?
                {
                    let kind = if *expected_type == GitObjectType::Tag {
                        "tag"
                    } else {
                        "commit"
                    };
                    print_warning(&format!(
                        "left {} unchanged during export recovery: target {kind} {} is missing from Git; run 'ord git sync'",
                        escape(name),
                        hex::encode(target_id.bytes())
                    ));
                    continue;
                }
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: now,
                    new: target.map(|(id, _)| id),
                });
            }
        }
        for name in planned_refs.keys() {
            if !before_refs.contains_key(name)
                && current.raw_ref_oid(name)
                    == planned_raw_ref(marker, &planned_refs, name)
                        .as_ref()
                        .map(|(id, _)| id)
            {
                barrier_refs.insert(name.clone());
            }
        }
    } else {
        // Legacy markers carry no observed refs; use the previous Sync_Point.
        let previous_refs = previous.map(sync_ref_map).unwrap_or_default();
        let mut names: BTreeSet<_> = previous_refs.keys().cloned().collect();
        names.extend(planned_refs.keys().cloned());
        for name in names {
            let before = previous_refs.get(&name).cloned();
            let target = planned_raw_ref(marker, &planned_refs, &name);
            let target_peeled = planned_refs.get(&name).cloned();
            let now = current.refs.get(&name).cloned();
            if now == target_peeled
                && current.raw_ref_oid(&name) == target.as_ref().map(|(id, _)| id)
            {
                if before != target_peeled || (previous.is_none() && target_peeled.is_some()) {
                    barrier_refs.insert(name);
                }
                continue;
            }
            if previous.is_none() || now == before || now == target_peeled {
                if let Some((target_id, expected_type)) = &target
                    && !object_exists(
                        git,
                        cfg,
                        &mut reader,
                        &mut checker,
                        target_id,
                        *expected_type,
                    )?
                {
                    let kind = if *expected_type == GitObjectType::Tag {
                        "tag"
                    } else {
                        "commit"
                    };
                    print_warning(&format!(
                        "left {} unchanged during export recovery: target {kind} {} is missing from Git; run 'ord git sync'",
                        escape(&name),
                        hex::encode(target_id.bytes())
                    ));
                    continue;
                }
                updates.push(RefUpdate {
                    old: current.raw_ref_oid(&name).cloned(),
                    name,
                    new: target.map(|(id, _)| id),
                });
            }
        }
    }

    // An attached HEAD moves only onto a ref that holds its planned commit,
    // never onto one Git moved while the export was interrupted. A detached
    // HEAD moves only to a commit present in Git.
    let planned_head = planned.head_for_workspace(ws_name).unwrap_or(&planned.head);
    let head_ref_ready = match planned_head {
        HeadState::Attached(name) => {
            updates.iter().any(|update| update.name == *name)
                || current.refs.get(name) == planned_refs.get(name)
        }
        HeadState::Detached(id) => object_exists(
            git,
            cfg,
            &mut reader,
            &mut checker,
            id,
            GitObjectType::Commit,
        )?,
        HeadState::Unborn(_) => true,
    };
    drop((reader, checker));
    let mut head_update = None;
    let mut barrier_head = false;
    if current.head != *planned_head {
        let before_head = marker
            .before_head
            .as_ref()
            .or_else(|| previous.and_then(|sync| sync.head_for_workspace(ws_name)));
        let can_replay = head_ref_ready
            && before_head.is_none_or(|before| {
                head_matches_before_during_recovery(&current.head, before, &planned_refs)
            });
        if can_replay {
            head_update = Some(HeadUpdate {
                new: planned_head.clone(),
                old: current.head.clone(),
            });
        }
    } else {
        let head_was_planned = marker.before_head.as_ref().map_or_else(
            || {
                previous.is_none()
                    || previous
                        .is_some_and(|sync| sync.head_for_workspace(ws_name) != Some(planned_head))
            },
            |before_head| before_head != planned_head,
        );
        if head_was_planned {
            barrier_head = true;
        }
    }
    refs::flush_barriers(cfg, git, &barrier_refs, barrier_head)?;
    apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    Ok(interference)
}

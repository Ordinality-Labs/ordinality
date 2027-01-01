//! Digest-bound, advice-only repair packages (`ord rehearse package`,
//! `pqvcs/repair-package/v1`, `docs/m9/design.md` section 2.5, R8).
//!
//! Packages are advisory only: never stored in the object store, never signed,
//! and never infer checks the caller did not pass with `--check`. When
//! `--from-rehearsal <PATH>` is provided, every pinned base, head, and tree
//! digest is re-verified against the local repository before emitting.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use pqvcs_cli_wc::wc::resolution_cache::bundle::{export_bundle, write_bundle_file, BundleFilter};
use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;
use pqvcs_kernel::clock::{Clock, SystemClock};

use super::git_probe::GitAccess;
use super::graph;
use super::pairs_types::{CandidateRow, CandidateState, ConflictInfo, PairClass};
use super::plan::{self, PlanRequest};
use super::plan_types::{
    ConflictingCandidate, EdgeEvidence, GroupBudget, GroupReport, HeadDigest, PackageDigests,
    RepairPackage,
};
use super::saved::{read_rehearsal_file, verify_base_tree, RehearsalVerifier};
use super::waves::{self, candidate_label};
use crate::error::CliError;
use crate::ops::open_index_read_only;
use crate::repo::Repo;

/// Parameters for `ord rehearse package`.
#[derive(Debug, Clone)]
pub(crate) struct PackageRequest {
    /// Candidate selector (`source:name`, `name`, short branch name, or head ID).
    pub candidate: String,
    /// Optional path to a previously emitted `ord rehearse plan --json` or
    /// `ord rehearse pairs --json` file.
    pub from_rehearsal: Option<PathBuf>,
    /// Caller-provided `--check` commands (never inferred).
    pub checks: Vec<String>,
    /// Optional destination path for a companion resolution cache bundle.
    pub resolution_bundle: Option<PathBuf>,
    /// Fallback plan request when `--from-rehearsal` is not provided.
    pub plan: PlanRequest,
}

/// Builds a verified, digest-bound `RepairPackage` for one conflicted candidate.
pub(crate) fn build(repo: &Repo, request: &PackageRequest) -> Result<RepairPackage, CliError> {
    let mut shared_ctx = None;
    let (rehearsal, rehearsal_sha384) = match &request.from_rehearsal {
        Some(path) => {
            let loaded = read_rehearsal_file(path)?;
            (loaded.rehearsal, Some(loaded.sha384))
        }
        None => {
            let idx = open_index_read_only(repo)?;
            let git = GitAccess::open(repo);
            let result = plan::rehearse_with(repo, &idx, &git, &request.plan)?;
            shared_ctx = Some((idx, git));
            (result, None)
        }
    };

    let target_idx = select_candidate(&rehearsal.candidates, &request.candidate)?;
    let target = rehearsal
        .candidates
        .get(target_idx)
        .ok_or_else(|| CliError::Rehearse(format!("candidate index {target_idx} out of bounds")))?;

    if target.state == CandidateState::Unavailable {
        let why = target
            .reason
            .as_deref()
            .unwrap_or("candidate is not available");
        return Err(CliError::Rehearse(format!(
            "cannot build repair package for unavailable candidate '{}': {why}",
            candidate_label(target)
        )));
    }

    let target_head = target.head.as_deref().ok_or_else(|| {
        CliError::Rehearse(format!(
            "candidate '{}' has no pinned head commit or revision",
            candidate_label(target)
        ))
    })?;

    // Compute graph & wave plan if loaded from a `stage: "pairs"` rehearsal.
    let empty_groups = GroupReport {
        budget: GroupBudget {
            group_size: 3,
            orders_limit: None,
            max_groups: 512,
        },
        simulated: Vec::new(),
        skipped_groups: Vec::new(),
    };
    let graph_owned;
    let conflict_graph = match &rehearsal.graph {
        Some(g) => g,
        None => {
            let groups = rehearsal.groups.as_ref().unwrap_or(&empty_groups);
            graph_owned = graph::build(&rehearsal.candidates, &rehearsal.pairs, groups);
            &graph_owned
        }
    };
    let waves_owned;
    let wave_plan = match &rehearsal.waves {
        Some(w) => w,
        None => {
            waves_owned = waves::assign(&rehearsal.candidates, &rehearsal.pairs, conflict_graph);
            &waves_owned
        }
    };

    // Map candidate index -> (wave_num, explanation).
    let mut wave_of: BTreeMap<usize, (usize, &str)> = BTreeMap::new();
    for w in &wave_plan.waves {
        for placement in &w.members {
            wave_of.insert(placement.index, (w.wave, placement.explanation.as_str()));
        }
    }

    // Collect conflicting neighbors from the conflict graph.
    let mut neighbor_edges: Vec<(usize, &Vec<EdgeEvidence>)> = Vec::new();
    for edge in &conflict_graph.edges {
        if edge.a == target_idx {
            neighbor_edges.push((edge.b, &edge.evidence));
        } else if edge.b == target_idx {
            neighbor_edges.push((edge.a, &edge.evidence));
        }
    }

    if target.state != CandidateState::ConflictsWithBase && neighbor_edges.is_empty() {
        return Err(CliError::Rehearse(format!(
            "candidate '{}' has no conflicts with the base or other candidates; no repair package is needed",
            candidate_label(target)
        )));
    }

    // Re-verify every pinned base, head, and tree digest against the local repository.
    let hash_alg = repo.config().hash;
    let base_hash_algorithm = rehearsal
        .base
        .tree
        .split_once(':')
        .map_or_else(|| hash_alg.name().to_owned(), |(alg, _)| alg.to_owned());

    let (idx, git) = match shared_ctx {
        Some(pair) => pair,
        None => (open_index_read_only(repo)?, GitAccess::open(repo)),
    };
    let _ = verify_base_tree(repo, &git, hash_alg, &rehearsal.base)?;
    let mut verifier = RehearsalVerifier::new(repo, &idx, &git, hash_alg);

    let base_head_digest = verifier.verify_and_digest_head(None, &rehearsal.base.head, "base")?;
    let candidate_head_digest = verifier.verify_and_digest_head(
        Some((target.source, target.name.as_str())),
        target_head,
        "candidate",
    )?;

    // Gather conflicts (path -> kind) from base conflict and pair/group conflicts.
    let mut conflict_map: BTreeMap<String, &'static str> = BTreeMap::new();
    for info in &target.conflicts {
        conflict_map.entry(info.path.clone()).or_insert(info.kind);
    }
    for pair in &rehearsal.pairs {
        if pair.class == PairClass::Conflict && (pair.a == target_idx || pair.b == target_idx) {
            for info in &pair.conflicts {
                conflict_map.entry(info.path.clone()).or_insert(info.kind);
            }
        }
    }
    if let Some(groups) = &rehearsal.groups {
        for g in &groups.simulated {
            if g.members.contains(&target_idx) {
                for info in &g.conflicts {
                    conflict_map.entry(info.path.clone()).or_insert(info.kind);
                }
            }
        }
    }

    let mut conflicting_candidates = Vec::new();
    let mut conflicting_heads = Vec::new();
    for (neighbor_idx, ev_list) in &neighbor_edges {
        let neighbor = rehearsal.candidates.get(*neighbor_idx).ok_or_else(|| {
            CliError::Rehearse(format!(
                "conflicting candidate index {neighbor_idx} missing"
            ))
        })?;
        let neighbor_head = neighbor.head.as_deref().ok_or_else(|| {
            CliError::Rehearse(format!(
                "conflicting candidate '{}' has no pinned head",
                candidate_label(neighbor)
            ))
        })?;
        let digest = verifier.verify_and_digest_head(
            Some((neighbor.source, neighbor.name.as_str())),
            neighbor_head,
            "conflicting candidate",
        )?;

        let mut paths: BTreeSet<String> = BTreeSet::new();
        let mut reasons: Vec<String> = Vec::new();
        for ev in *ev_list {
            for p in &ev.paths {
                paths.insert(p.clone());
                conflict_map.entry(p.clone()).or_insert("other");
            }
            let r = match &ev.group {
                Some(grp) => format!("{} ({grp})", ev.kind.label()),
                None => ev.kind.label().to_owned(),
            };
            if !reasons.contains(&r) {
                reasons.push(r);
            }
        }

        let label = candidate_label(neighbor);
        conflicting_heads.push(HeadDigest {
            name: label,
            head: neighbor_head.to_owned(),
            digest,
        });
        conflicting_candidates.push(ConflictingCandidate {
            source: neighbor.source,
            name: neighbor.name.clone(),
            head: neighbor_head.to_owned(),
            wave: wave_of.get(neighbor_idx).map(|(w, _)| *w),
            paths: paths.into_iter().collect(),
            reason: reasons.join("; "),
        });
    }

    let (wave, wave_explanation) = match wave_of.get(&target_idx) {
        Some((w, expl)) => (Some(*w), Some((*expl).to_owned())),
        None => (None, None),
    };

    // Suggested order: sort conflicting neighbors by (wave, name) before/after target.
    let mut suggested_order = Vec::new();
    if target.state == CandidateState::ConflictsWithBase {
        suggested_order.push(format!("base:{}", rehearsal.base.head));
        suggested_order.push(candidate_label(target));
    } else {
        let mut ordered_neighbors: Vec<(usize, String)> = conflicting_candidates
            .iter()
            .map(|c| {
                (
                    c.wave.unwrap_or(usize::MAX),
                    format!("{}:{}", c.source.label(), c.name),
                )
            })
            .collect();
        ordered_neighbors.sort();
        let target_wave = wave.unwrap_or(usize::MAX);
        let mut inserted_target = false;
        for (nw, nlabel) in ordered_neighbors {
            if !inserted_target && target_wave < nw {
                suggested_order.push(candidate_label(target));
                inserted_target = true;
            }
            suggested_order.push(nlabel);
        }
        if !inserted_target {
            suggested_order.push(candidate_label(target));
        }
    }

    let conflicts: Vec<ConflictInfo> = conflict_map
        .into_iter()
        .map(|(path, kind)| ConflictInfo { path, kind })
        .collect();

    let resolution_bundle_sha384 = match &request.resolution_bundle {
        Some(bundle_path) => {
            let filter = BundleFilter {
                paths: conflicts
                    .iter()
                    .map(|c| c.path.as_bytes().to_vec())
                    .collect(),
                keys: Vec::new(),
            };
            let cache = ResolutionCache::open(repo.dir());
            let exported = export_bundle(&cache, repo.store(), &filter, SystemClock.now())?;
            write_bundle_file(bundle_path, &exported.json)?;
            Some(exported.file_sha384)
        }
        None => None,
    };

    Ok(RepairPackage {
        base_head: rehearsal.base.head,
        base_tree: rehearsal.base.tree.clone(),
        base_hash_algorithm,
        candidate_source: target.source,
        candidate_name: target.name.clone(),
        candidate_head: target_head.to_owned(),
        candidate_state: target.state,
        conflicting_candidates,
        conflicts,
        wave,
        wave_explanation,
        suggested_order,
        checks: request.checks.clone(),
        digests: PackageDigests {
            hash_algorithm: hash_alg.name().to_owned(),
            base_head: base_head_digest,
            base_tree: rehearsal.base.tree,
            candidate_head: candidate_head_digest,
            conflicting_heads,
            rehearsal_sha384,
            resolution_bundle_sha384,
        },
    })
}

fn select_candidate(candidates: &[CandidateRow], selector: &str) -> Result<usize, CliError> {
    let matches_by = |pred: &dyn Fn(&CandidateRow) -> bool| -> Vec<usize> {
        candidates
            .iter()
            .enumerate()
            .filter(|(_, row)| pred(row))
            .map(|(i, _)| i)
            .collect()
    };

    let short_git = format!("refs/heads/{selector}");
    let checks: [&dyn Fn(&CandidateRow) -> bool; 4] = [
        &|row| candidate_label(row) == selector,
        &|row| row.name == selector,
        &|row| row.name == short_git,
        &|row| row.head.as_deref() == Some(selector),
    ];

    for pred in checks {
        let found = matches_by(pred);
        match found.as_slice() {
            [only] => return Ok(*only),
            [_, ..] => {
                let names: Vec<String> = found
                    .iter()
                    .filter_map(|&i| candidates.get(i).map(candidate_label))
                    .collect();
                return Err(CliError::Rehearse(format!(
                    "candidate '{selector}' is ambiguous ({}); pass the full source:name",
                    names.join(", ")
                )));
            }
            [] => {}
        }
    }

    Err(CliError::Rehearse(format!(
        "candidate '{selector}' was not found in the rehearsal"
    )))
}

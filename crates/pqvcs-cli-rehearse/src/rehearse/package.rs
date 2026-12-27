//! Digest-bound, advice-only repair packages (`ord rehearse package`,
//! `pqvcs/repair-package/v1`, `docs/m9/design.md` section 2.5, R8).
//!
//! Packages are advisory only: never stored in the object store, never signed,
//! and never infer checks the caller did not pass with `--check`. When
//! `--from-rehearsal <PATH>` is provided, every pinned base, head, and tree
//! digest is re-verified against the local repository before emitting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue as Value, LeadingZeroPolicy, NumberMode,
    ParseOptions, SurrogatePolicy,
};
use pqvcs_kernel::store::ObjectStore;

use super::candidate_tree::Loader;
use super::git_probe::{GitAccess, Resolved};
use super::graph;
use super::inventory::render_id;
use super::pairs_types::{
    BasePin, CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use super::plan::{self, PlanRequest};
use super::plan_types::{
    ConflictGraph, ConflictingCandidate, EdgeEvidence, GraphEdge, GraphEdgeKind, GraphNode,
    GroupBudget, GroupReport, HeadDigest, PackageDigests, RepairPackage, WavePlacement, WavePlan,
    WaveRow,
};
use super::types::{Source, State};
use super::waves::{self, candidate_label};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::open_index_read_only;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;

/// Maximum size of a `--from-rehearsal` JSON file we will read (64 MiB).
const MAX_REHEARSAL_FILE_BYTES: u64 = 64 * 1024 * 1024;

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
    /// Fallback plan request when `--from-rehearsal` is not provided.
    pub plan: PlanRequest,
}

/// Builds a verified, digest-bound `RepairPackage` for one conflicted candidate.
pub(crate) fn build(repo: &Repo, request: &PackageRequest) -> Result<RepairPackage, CliError> {
    let mut shared_ctx = None;
    let (rehearsal, rehearsal_sha384) = match &request.from_rehearsal {
        Some(path) => {
            let meta = fs::metadata(path).map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            if meta.len() > MAX_REHEARSAL_FILE_BYTES {
                return Err(CliError::Rehearse(format!(
                    "rehearsal file '{}' exceeds maximum size of {} bytes",
                    escape(path.as_os_str().as_encoded_bytes()),
                    MAX_REHEARSAL_FILE_BYTES
                )));
            }
            let bytes = fs::read(path).map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let digest = format!(
                "{}:{}",
                HashAlgorithm::Sha384.name(),
                hex::encode(HashAlgorithm::Sha384.digest(&bytes))
            );
            let text = String::from_utf8(bytes).map_err(|_| {
                CliError::Rehearse(format!(
                    "rehearsal file '{}' is not valid UTF-8",
                    escape(path.as_os_str().as_encoded_bytes())
                ))
            })?;
            let parsed = parse_rehearsal_json(&text)?;
            (parsed, Some(digest))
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
    let overlay = ScanOverlayStore::new(repo.store(), hash_alg);
    let loader = Loader::new(repo, &overlay, &git, &rehearsal.base.head).map_err(|err| {
        CliError::Rehearse(format!(
            "cannot verify pinned base '{}' against the local repository: {err}",
            rehearsal.base.head
        ))
    })?;
    let actual_base_tree = render_id(loader.base_tree());
    if actual_base_tree != rehearsal.base.tree {
        return Err(CliError::Rehearse(format!(
            "refusing stale or altered rehearsal: base '{}' tree digest mismatch (pinned '{}', local '{}')",
            rehearsal.base.head, rehearsal.base.tree, actual_base_tree
        )));
    }

    let base_head_digest = verify_and_digest_head(
        repo,
        &idx,
        &git,
        hash_alg,
        None,
        &rehearsal.base.head,
        "base",
    )?;
    let candidate_head_digest = verify_and_digest_head(
        repo,
        &idx,
        &git,
        hash_alg,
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
        let digest = verify_and_digest_head(
            repo,
            &idx,
            &git,
            hash_alg,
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
        },
    })
}

/// Verifies that `head` exists in the local repository, that any named local
/// branch/ref still resolves to `head`, and returns its `<alg>:<hex>` digest.
fn verify_and_digest_head(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    git: &GitAccess,
    hash_alg: HashAlgorithm,
    named_ref: Option<(Source, &str)>,
    head: &str,
    role: &str,
) -> Result<String, CliError> {
    if head.contains(':') {
        // Ord revision.
        if let Some((Source::OrdBranch, branch_name)) = named_ref {
            let current = idx
                .current_view()
                .map(|vid| load_view(repo.store(), vid))
                .transpose()?
                .and_then(|view| {
                    view.branches()
                        .iter()
                        .find(|(name, _)| escape(name) == branch_name)
                        .map(|(_, id)| render_id(id))
                });
            match current {
                Some(actual) if actual == head => {}
                Some(actual) => {
                    return Err(CliError::Rehearse(format!(
                        "refusing stale rehearsal: {role} ord branch '{branch_name}' moved (pinned '{head}', local '{actual}')"
                    )));
                }
                None => {
                    return Err(CliError::Rehearse(format!(
                        "refusing stale rehearsal: {role} ord branch '{branch_name}' no longer exists locally"
                    )));
                }
            }
        }
        let id = ObjectId::parse(head).map_err(|err| {
            CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
        })?;
        let raw = repo.store().get(&id).map_err(|_| {
            CliError::Rehearse(format!(
                "refusing repair package: {role} revision '{head}' is missing from the local object store"
            ))
        })?;
        let _ = load_change_from_store(repo.store(), &id).map_err(|err| {
            CliError::Rehearse(format!(
                "refusing repair package: {role} revision '{head}' is not a readable change: {err}"
            ))
        })?;
        return Ok(format!(
            "{}:{}",
            hash_alg.name(),
            hex::encode(hash_alg.digest(&raw))
        ));
    }

    // Git commit.
    let GitAccess::Ready(ctx) = git else {
        return Err(CliError::Rehearse(format!(
            "cannot verify {role} Git commit '{head}': Git is not readable in this repository"
        )));
    };
    if let Some((Source::GitRef, ref_name)) = named_ref {
        match ctx.resolve(ref_name) {
            Resolved::Oid(actual) if actual == head => {}
            Resolved::Oid(actual) => {
                return Err(CliError::Rehearse(format!(
                    "refusing stale rehearsal: {role} Git ref '{ref_name}' moved (pinned '{head}', local '{actual}')"
                )));
            }
            Resolved::NotFound => {
                return Err(CliError::Rehearse(format!(
                    "refusing stale rehearsal: {role} Git ref '{ref_name}' no longer exists locally"
                )));
            }
            Resolved::FormatMismatch(_) => {
                return Err(CliError::Rehearse(format!(
                    "refusing repair package: {role} Git ref '{ref_name}' has a format mismatch"
                )));
            }
            Resolved::Failed(msg) => {
                return Err(CliError::Rehearse(format!(
                    "cannot verify {role} Git ref '{ref_name}': {msg}"
                )));
            }
        }
    }
    let raw = ctx.read_commit_body(head).map_err(|_| {
        CliError::Rehearse(format!(
            "refusing repair package: {role} Git commit '{head}' is missing or unreadable in the local repository"
        ))
    })?;
    Ok(format!(
        "{}:{}",
        hash_alg.name(),
        hex::encode(hash_alg.digest(&raw))
    ))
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

// ---------------------------------------------------------------------------
// Parsing `--from-rehearsal <PATH>` (`ordinality.cli.v1` + `pqvcs/rehearsal/v1`)
// ---------------------------------------------------------------------------

fn req_field<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a Value, CliError> {
    obj.get(key)
        .ok_or_else(|| CliError::Rehearse(format!("invalid rehearsal JSON: missing {ctx}.{key}")))
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, CliError> {
    req_field(obj, key, ctx)?.as_str().ok_or_else(|| {
        CliError::Rehearse(format!(
            "invalid rehearsal JSON: {ctx}.{key} must be a string"
        ))
    })
}

fn req_opt_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, CliError> {
    req_field(obj, key, ctx)?
        .as_opt_str()
        .map(|o| o.map(str::to_owned))
        .ok_or_else(|| {
            CliError::Rehearse(format!(
                "invalid rehearsal JSON: {ctx}.{key} must be a string or null"
            ))
        })
}

fn req_usize(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<usize, CliError> {
    let n = req_field(obj, key, ctx)?.as_u64().ok_or_else(|| {
        CliError::Rehearse(format!(
            "invalid rehearsal JSON: {ctx}.{key} must be a non-negative integer"
        ))
    })?;
    usize::try_from(n).map_err(|_| {
        CliError::Rehearse(format!(
            "invalid rehearsal JSON: {ctx}.{key} overflows usize"
        ))
    })
}

fn parse_source(label: &str) -> Result<Source, CliError> {
    match label {
        "explicit" => Ok(Source::Explicit),
        "ord-branch" => Ok(Source::OrdBranch),
        "git-ref" => Ok(Source::GitRef),
        "github-pr" => Ok(Source::GithubPr),
        "gitlab-mr" => Ok(Source::GitlabMr),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown candidate source '{other}'"
        ))),
    }
}

fn parse_availability(label: &str) -> Result<State, CliError> {
    match label {
        "available" => Ok(State::Available),
        "missing-objects" => Ok(State::MissingObjects),
        "shallow" => Ok(State::Shallow),
        "format-mismatch" => Ok(State::FormatMismatch),
        "unsupported" => Ok(State::Unsupported),
        "unreadable" => Ok(State::Unreadable),
        "unknown" => Ok(State::Unknown),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown availability '{other}'"
        ))),
    }
}

fn parse_candidate_state(label: &str) -> Result<CandidateState, CliError> {
    match label {
        "rehearsed" => Ok(CandidateState::Rehearsed),
        "conflicts-with-base" => Ok(CandidateState::ConflictsWithBase),
        "unavailable" => Ok(CandidateState::Unavailable),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown candidate state '{other}'"
        ))),
    }
}

fn parse_pair_class(label: &str) -> Result<PairClass, CliError> {
    match label {
        "clean-disjoint" => Ok(PairClass::CleanDisjoint),
        "clean-overlap" => Ok(PairClass::CleanOverlap),
        "conflict" => Ok(PairClass::Conflict),
        "error" => Ok(PairClass::Error),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown pair class '{other}'"
        ))),
    }
}

fn parse_conflict_kind(label: &str) -> Result<&'static str, CliError> {
    match label {
        "add-add" => Ok("add-add"),
        "modify-delete" => Ok("modify-delete"),
        "delete-delete" => Ok("delete-delete"),
        "kind-mismatch" => Ok("kind-mismatch"),
        "symlink" => Ok("symlink"),
        "submodule" => Ok("submodule"),
        "content" => Ok("content"),
        "other" => Ok("other"),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown conflict kind '{other}'"
        ))),
    }
}

fn parse_edge_kind(label: &str) -> Result<GraphEdgeKind, CliError> {
    match label {
        "pair-conflict" => Ok(GraphEdgeKind::PairConflict),
        "group-conflict" => Ok(GraphEdgeKind::GroupConflict),
        "order-dependent-conflict" => Ok(GraphEdgeKind::OrderDependentConflict),
        "order-effect" => Ok(GraphEdgeKind::OrderEffect),
        other => Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: unknown graph edge kind '{other}'"
        ))),
    }
}

fn parse_conflicts(val: &Value, ctx: &str) -> Result<Vec<ConflictInfo>, CliError> {
    let arr = val.as_array().ok_or_else(|| {
        CliError::Rehearse(format!("invalid rehearsal JSON: {ctx} must be an array"))
    })?;
    arr.iter()
        .map(|item| {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Rehearse(format!(
                    "invalid rehearsal JSON: {ctx} item must be an object"
                ))
            })?;
            Ok(ConflictInfo {
                path: req_str(obj, "path", ctx)?.to_owned(),
                kind: parse_conflict_kind(req_str(obj, "kind", ctx)?)?,
            })
        })
        .collect()
}

fn parse_string_array(val: &Value, ctx: &str) -> Result<Vec<String>, CliError> {
    let arr = val.as_array().ok_or_else(|| {
        CliError::Rehearse(format!("invalid rehearsal JSON: {ctx} must be an array"))
    })?;
    arr.iter()
        .map(|item| {
            item.as_str().map(str::to_owned).ok_or_else(|| {
                CliError::Rehearse(format!(
                    "invalid rehearsal JSON: {ctx} items must be strings"
                ))
            })
        })
        .collect()
}

const REHEARSE_JSON_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::U64Only,
};

fn parse_rehearsal_json(text: &str) -> Result<Rehearsal, CliError> {
    let root = parse_with_options(text, REHEARSE_JSON_OPTIONS).map_err(|err| {
        CliError::Rehearse(format!(
            "invalid rehearsal JSON at byte {}: {}",
            err.offset, err.message
        ))
    })?;
    let env = root.as_object().ok_or_else(|| {
        CliError::Rehearse("invalid rehearsal JSON: root must be an object".to_owned())
    })?;
    let env_schema = req_str(env, "schema", "root")?;
    if env_schema != crate::json::SCHEMA {
        return Err(CliError::Rehearse(format!(
            "unsupported envelope schema '{env_schema}' (expected '{}')",
            crate::json::SCHEMA
        )));
    }
    if req_field(env, "ok", "root")?.as_bool() != Some(true) {
        return Err(CliError::Rehearse(
            "invalid rehearsal JSON: envelope 'ok' must be true".to_owned(),
        ));
    }
    let data = req_field(env, "data", "root")?.as_object().ok_or_else(|| {
        CliError::Rehearse("invalid rehearsal JSON: data must be an object".to_owned())
    })?;
    let data_schema = req_str(data, "schema", "data")?;
    if data_schema != super::pairs_render::SCHEMA {
        return Err(CliError::Rehearse(format!(
            "unsupported rehearsal schema '{data_schema}' (expected '{}')",
            super::pairs_render::SCHEMA
        )));
    }
    let stage = req_str(data, "stage", "data")?;
    if stage != "pairs" && stage != "plan" {
        return Err(CliError::Rehearse(format!(
            "unsupported rehearsal stage '{stage}'"
        )));
    }

    let base_obj = req_field(data, "base", "data")?
        .as_object()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: data.base must be an object".to_owned())
        })?;
    let base = BasePin {
        head: req_str(base_obj, "head", "data.base")?.to_owned(),
        tree: req_str(base_obj, "tree", "data.base")?.to_owned(),
    };

    let complete = req_field(data, "complete", "data")?
        .as_bool()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: data.complete must be a boolean".to_owned())
        })?;
    let incomplete_reason = req_opt_str(data, "incomplete_reason", "data")?;
    let completion = if complete {
        Completion::Complete
    } else {
        Completion::Incomplete(incomplete_reason.unwrap_or_else(|| "incomplete".to_owned()))
    };
    let cap_bytes = req_field(data, "overlay_cap_bytes", "data")?
        .as_u64()
        .ok_or_else(|| {
            CliError::Rehearse(
                "invalid rehearsal JSON: data.overlay_cap_bytes must be an integer".to_owned(),
            )
        })?;

    let cand_arr = req_field(data, "candidates", "data")?
        .as_array()
        .ok_or_else(|| {
            CliError::Rehearse(
                "invalid rehearsal JSON: data.candidates must be an array".to_owned(),
            )
        })?;
    let mut candidates = Vec::with_capacity(cand_arr.len());
    for item in cand_arr {
        let obj = item.as_object().ok_or_else(|| {
            CliError::Rehearse(
                "invalid rehearsal JSON: candidate entry must be an object".to_owned(),
            )
        })?;
        candidates.push(CandidateRow {
            source: parse_source(req_str(obj, "source", "candidate")?)?,
            name: req_str(obj, "name", "candidate")?.to_owned(),
            head: req_opt_str(obj, "head", "candidate")?,
            availability: parse_availability(req_str(obj, "availability", "candidate")?)?,
            state: parse_candidate_state(req_str(obj, "state", "candidate")?)?,
            reason: req_opt_str(obj, "reason", "candidate")?,
            conflicts: parse_conflicts(
                req_field(obj, "conflicts", "candidate")?,
                "candidate.conflicts",
            )?,
        });
    }

    let pair_arr = req_field(data, "pairs", "data")?
        .as_array()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: data.pairs must be an array".to_owned())
        })?;
    let mut pairs = Vec::with_capacity(pair_arr.len());
    for item in pair_arr {
        let obj = item.as_object().ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: pair entry must be an object".to_owned())
        })?;
        pairs.push(PairRow {
            a: req_usize(obj, "a", "pair")?,
            b: req_usize(obj, "b", "pair")?,
            class: parse_pair_class(req_str(obj, "class", "pair")?)?,
            shared_paths: parse_string_array(
                req_field(obj, "shared_paths", "pair")?,
                "pair.shared_paths",
            )?,
            conflicts: parse_conflicts(req_field(obj, "conflicts", "pair")?, "pair.conflicts")?,
            error: req_opt_str(obj, "error", "pair")?,
        });
    }

    let parsed_graph = match data.get("graph") {
        Some(val) => Some(parse_graph(val)?),
        None => None,
    };
    let parsed_waves = match data.get("waves") {
        Some(val) => Some(parse_waves(val)?),
        None => None,
    };

    Ok(Rehearsal {
        base,
        completion,
        cap_bytes,
        candidates,
        pairs,
        groups: None,
        graph: parsed_graph,
        waves: parsed_waves,
    })
}

fn parse_graph(val: &Value) -> Result<ConflictGraph, CliError> {
    let obj = val.as_object().ok_or_else(|| {
        CliError::Rehearse("invalid rehearsal JSON: data.graph must be an object".to_owned())
    })?;
    let node_arr = req_field(obj, "nodes", "graph")?
        .as_array()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: graph.nodes must be an array".to_owned())
        })?;
    let mut nodes = Vec::with_capacity(node_arr.len());
    for item in node_arr {
        let n = item.as_object().ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: graph node must be an object".to_owned())
        })?;
        nodes.push(GraphNode {
            index: req_usize(n, "index", "graph.node")?,
            state: parse_candidate_state(req_str(n, "state", "graph.node")?)?,
        });
    }
    let edge_arr = req_field(obj, "edges", "graph")?
        .as_array()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: graph.edges must be an array".to_owned())
        })?;
    let mut edges = Vec::with_capacity(edge_arr.len());
    for item in edge_arr {
        let e = item.as_object().ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: graph edge must be an object".to_owned())
        })?;
        let ev_arr = req_field(e, "evidence", "graph.edge")?
            .as_array()
            .ok_or_else(|| {
                CliError::Rehearse(
                    "invalid rehearsal JSON: graph.edge.evidence must be an array".to_owned(),
                )
            })?;
        let mut evidence = Vec::with_capacity(ev_arr.len());
        for ev_item in ev_arr {
            let ev = ev_item.as_object().ok_or_else(|| {
                CliError::Rehearse(
                    "invalid rehearsal JSON: edge evidence must be an object".to_owned(),
                )
            })?;
            evidence.push(EdgeEvidence {
                kind: parse_edge_kind(req_str(ev, "kind", "evidence")?)?,
                paths: parse_string_array(req_field(ev, "paths", "evidence")?, "evidence.paths")?,
                group: req_opt_str(ev, "group", "evidence")?,
                orders: parse_string_array(
                    req_field(ev, "orders", "evidence")?,
                    "evidence.orders",
                )?,
            });
        }
        edges.push(GraphEdge {
            a: req_usize(e, "a", "graph.edge")?,
            b: req_usize(e, "b", "graph.edge")?,
            evidence,
        });
    }
    Ok(ConflictGraph { nodes, edges })
}

fn parse_waves(val: &Value) -> Result<WavePlan, CliError> {
    let obj = val.as_object().ok_or_else(|| {
        CliError::Rehearse("invalid rehearsal JSON: data.waves must be an object".to_owned())
    })?;
    let wave_arr = req_field(obj, "waves", "waves")?
        .as_array()
        .ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: waves.waves must be an array".to_owned())
        })?;
    let mut waves_vec = Vec::with_capacity(wave_arr.len());
    for item in wave_arr {
        let w = item.as_object().ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: wave entry must be an object".to_owned())
        })?;
        let mem_arr = req_field(w, "members", "wave")?.as_array().ok_or_else(|| {
            CliError::Rehearse("invalid rehearsal JSON: wave.members must be an array".to_owned())
        })?;
        let mut members = Vec::with_capacity(mem_arr.len());
        for m_item in mem_arr {
            let m = m_item.as_object().ok_or_else(|| {
                CliError::Rehearse(
                    "invalid rehearsal JSON: wave member must be an object".to_owned(),
                )
            })?;
            members.push(WavePlacement {
                index: req_usize(m, "index", "wave.member")?,
                explanation: req_str(m, "explanation", "wave.member")?.to_owned(),
            });
        }
        waves_vec.push(WaveRow {
            wave: req_usize(w, "wave", "wave")?,
            members,
            verified: req_field(w, "verified", "wave")?.as_bool().unwrap_or(false),
            tree: req_opt_str(w, "tree", "wave")?,
        });
    }
    Ok(WavePlan {
        rule: super::waves::GREEDY_RULE,
        note: super::waves::GREEDY_NOTE,
        real_conflict_waves: req_usize(obj, "real_conflict_waves", "waves")?,
        file_overlap_waves: req_usize(obj, "file_overlap_waves", "waves")?,
        waves: waves_vec,
        splits: Vec::new(),
        excluded: Vec::new(),
    })
}

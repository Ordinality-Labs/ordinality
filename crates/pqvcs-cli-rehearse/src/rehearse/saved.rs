//! Shared read-only parsing and drift-verification helpers for saved
//! `pqvcs/rehearsal/v1` JSON files (`--from-rehearsal <PATH>`).
//!
//! Used by both `ord rehearse package --from-rehearsal` and
//! `ord merge --from-rehearsal <PATH> --wave <N>`. Strictly read-only: never
//! acquires a write lock or mutates any repository state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue as Value, LeadingZeroPolicy, NumberMode,
    ParseOptions, SurrogatePolicy,
};
use pqvcs_kernel::store::ObjectStore;

use super::candidate_tree::Loader;
use super::git_probe::{GitAccess, Resolved};
use super::inventory::render_id;
use super::pairs_types::{
    BasePin, CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use super::plan_types::{
    ConflictGraph, EdgeEvidence, GraphEdge, GraphEdgeKind, GraphNode, WavePlacement, WavePlan,
    WaveRow,
};
use super::types::{Source, State};
use super::waves::candidate_label;
use crate::display::escape;
use crate::error::CliError;
use crate::git::mapping;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;

/// Maximum size of a `--from-rehearsal` JSON file we will read (64 MiB).
pub(crate) const MAX_REHEARSAL_FILE_BYTES: u64 = 64 * 1024 * 1024;

const REHEARSE_JSON_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::U64Only,
};

/// Result of reading and parsing a saved `pqvcs/rehearsal/v1` file.
pub(crate) struct LoadedRehearsal {
    /// Parsed rehearsal data.
    pub rehearsal: Rehearsal,
    /// Stage recorded in the file (`"pairs"` or `"plan"`).
    pub stage: String,
    /// SHA-384 digest of the raw file bytes (`sha384:<hex>`).
    pub sha384: String,
}

/// A drift-verified wave extracted from a saved `pqvcs/rehearsal/v1`
/// (`stage: "plan"`) file, ready for landing via `ord merge --from-rehearsal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRehearsalWave {
    /// 1-indexed wave number.
    pub wave: usize,
    /// Resolved base head revision in the local Ord object store.
    pub base_rev: ObjectId,
    /// Verified base tree digest.
    pub base_tree: ObjectId,
    /// Resolved wave member head revisions in the local Ord object store, in wave order.
    pub member_revs: Vec<ObjectId>,
    /// Pinned verified aggregate tree digest for this wave.
    pub expected_tree: ObjectId,
}

/// Reads and strictly parses a saved `--from-rehearsal <PATH>` JSON file,
/// enforcing [`MAX_REHEARSAL_FILE_BYTES`].
pub(crate) fn read_rehearsal_file(path: &Path) -> Result<LoadedRehearsal, CliError> {
    let meta = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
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
        path: path.to_path_buf(),
        source,
    })?;
    let sha384 = format!(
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
    let (rehearsal, stage) = parse_rehearsal_json(&text)?;
    Ok(LoadedRehearsal {
        rehearsal,
        stage,
        sha384,
    })
}

/// Loads a saved `ord rehearse plan --json` file and fail-closed verifies that:
/// - the file is `pqvcs/rehearsal/v1` with `stage: "plan"`,
/// - wave `wave_num` exists, is `verified: true`, and has a pinned `tree` digest,
/// - the pinned base head and base tree digest match the local repository,
/// - every member of `wave_num` still resolves to its pinned head digest and to
///   a readable local Ord revision, and
/// - when `strict_all_candidates` is `true`, every other local branch,
///   secondary workspace, and Git ref in the rehearsal also still resolves to
///   its pinned head digest.
pub fn load_and_verify_rehearsal_wave(
    repo: &Repo,
    idx: &OpIndex,
    path: &Path,
    wave_num: usize,
    strict_all_candidates: bool,
) -> Result<VerifiedRehearsalWave, CliError> {
    if wave_num == 0 {
        return Err(CliError::Rehearse(
            "wave number must be at least 1".to_owned(),
        ));
    }

    let loaded = read_rehearsal_file(path)?;
    if loaded.stage != "plan" {
        return Err(CliError::Rehearse(format!(
            "refusing rehearsal file: expected stage 'plan' (got '{}'); run 'ord rehearse plan --json' to produce a landable wave plan",
            loaded.stage
        )));
    }

    let rehearsal = loaded.rehearsal;
    let wave_plan = rehearsal.waves.as_ref().ok_or_else(|| {
        CliError::Rehearse(
            "refusing rehearsal file: stage 'plan' is missing the 'waves' section".to_owned(),
        )
    })?;
    let wave_row = wave_plan
        .waves
        .iter()
        .find(|w| w.wave == wave_num)
        .ok_or_else(|| {
            CliError::Rehearse(format!(
                "wave {wave_num} was not found in rehearsal plan (available waves: {})",
                wave_plan.waves.len()
            ))
        })?;
    if !wave_row.verified {
        return Err(CliError::Rehearse(format!(
            "refusing unverified wave {wave_num}: only verified conflict-free waves can be landed"
        )));
    }
    let expected_tree_str = wave_row.tree.as_deref().ok_or_else(|| {
        CliError::Rehearse(format!(
            "refusing wave {wave_num}: missing pinned aggregate tree digest"
        ))
    })?;
    let expected_tree = ObjectId::parse(expected_tree_str).map_err(|err| {
        CliError::Rehearse(format!(
            "refusing wave {wave_num}: invalid pinned tree digest '{expected_tree_str}': {err}"
        ))
    })?;
    if wave_row.members.is_empty() {
        return Err(CliError::Rehearse(format!(
            "refusing wave {wave_num}: wave contains no candidates"
        )));
    }

    let hash_alg = repo.config().hash;
    let git = GitAccess::open(repo);

    // 1. Verify pinned base head and base tree against the local repository.
    let base_tree = verify_base_tree(repo, &git, hash_alg, &rehearsal.base)?;
    let _ = verify_and_digest_head(
        repo,
        idx,
        &git,
        hash_alg,
        None,
        &rehearsal.base.head,
        "base",
    )?;

    // 2. Resolve base and verify + resolve every wave member (once per member).
    let mut git_mapping: Option<mapping::Mapping> = None;
    let base_rev = resolve_head_to_ord_rev(
        repo,
        idx,
        &git,
        &mut git_mapping,
        &rehearsal.base.head,
        "base",
    )?;

    let mut verified_member_indices = BTreeSet::new();
    let mut member_revs = Vec::with_capacity(wave_row.members.len());
    for placement in &wave_row.members {
        let cand = rehearsal.candidates.get(placement.index).ok_or_else(|| {
            CliError::Rehearse(format!(
                "refusing wave {wave_num}: member index {} is out of bounds",
                placement.index
            ))
        })?;
        if cand.state != CandidateState::Rehearsed {
            return Err(CliError::Rehearse(format!(
                "refusing wave {wave_num}: member '{}' has state '{}' instead of 'rehearsed'",
                candidate_label(cand),
                cand.state.label()
            )));
        }
        let head = cand.head.as_deref().ok_or_else(|| {
            CliError::Rehearse(format!(
                "refusing wave {wave_num}: member '{}' has no pinned head",
                candidate_label(cand)
            ))
        })?;
        if verified_member_indices.insert(placement.index) {
            let _ = verify_and_digest_head(
                repo,
                idx,
                &git,
                hash_alg,
                Some((cand.source, cand.name.as_str())),
                head,
                "wave member",
            )?;
        }
        let rev = resolve_head_to_ord_rev(
            repo,
            idx,
            &git,
            &mut git_mapping,
            head,
            &candidate_label(cand),
        )?;
        member_revs.push(rev);
    }

    // 3. In strict mode, also verify every remaining local branch, workspace,
    //    and Git ref in the rehearsal plan.
    if strict_all_candidates {
        for (cand_idx, cand) in rehearsal.candidates.iter().enumerate() {
            if verified_member_indices.contains(&cand_idx) {
                continue;
            }
            if matches!(
                cand.source,
                Source::OrdBranch | Source::OrdWorkspace | Source::GitRef
            ) && let Some(head) = cand.head.as_deref()
            {
                let _ = verify_and_digest_head(
                    repo,
                    idx,
                    &git,
                    hash_alg,
                    Some((cand.source, cand.name.as_str())),
                    head,
                    "candidate",
                )?;
            }
        }
    }

    Ok(VerifiedRehearsalWave {
        wave: wave_num,
        base_rev,
        base_tree,
        member_revs,
        expected_tree,
    })
}

fn resolve_head_to_ord_rev(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    git_mapping: &mut Option<mapping::Mapping>,
    head: &str,
    role: &str,
) -> Result<ObjectId, CliError> {
    if head.contains(':') {
        let id = ObjectId::parse(head).map_err(|err| {
            CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
        })?;
        let _ = load_change_from_store(repo.store(), &id).map_err(|err| {
            CliError::Rehearse(format!(
                "cannot land wave: {role} revision '{head}' is not a readable change: {err}"
            ))
        })?;
        return Ok(id);
    }

    let GitAccess::Ready(ctx) = git else {
        return Err(CliError::Rehearse(format!(
            "cannot resolve {role} Git commit '{head}' to an ord revision: Git is not readable in this repository"
        )));
    };
    let git_id = hex::decode(head)
        .ok()
        .and_then(|bytes| GitId::new(ctx.format, &bytes).ok())
        .ok_or_else(|| CliError::Rehearse(format!("invalid {role} Git commit id '{head}'")))?;
    let map = match git_mapping {
        Some(m) => m,
        None => git_mapping.insert(mapping::load_read_only(repo, idx)?),
    };
    let rev = map.revision_for_git(&git_id).cloned().ok_or_else(|| {
        CliError::Rehearse(format!(
            "cannot land wave: {role} Git commit '{head}' is not imported into the local ord repository; run `ord git sync` and re-run `ord rehearse plan --json`"
        ))
    })?;
    let _ = load_change_from_store(repo.store(), &rev).map_err(|err| {
        CliError::Rehearse(format!(
            "cannot land wave: mapped {role} revision '{}' is not readable: {err}",
            render_id(&rev)
        ))
    })?;
    Ok(rev)
}

/// Verifies that the local tree of `base.head` matches `base.tree` and returns
/// the verified [`ObjectId`].
pub(crate) fn verify_base_tree(
    repo: &Repo,
    git: &GitAccess,
    hash_alg: HashAlgorithm,
    base: &BasePin,
) -> Result<ObjectId, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), hash_alg);
    let loader = Loader::new(repo, &overlay, git, &base.head).map_err(|err| {
        CliError::Rehearse(format!(
            "cannot verify pinned base '{}' against the local repository: {err}",
            base.head
        ))
    })?;
    let actual_base_tree_id = loader.base_tree().clone();
    let actual_base_tree = render_id(&actual_base_tree_id);
    if actual_base_tree != base.tree {
        return Err(CliError::Rehearse(format!(
            "refusing stale or altered rehearsal: base '{}' tree digest mismatch (pinned '{}', local '{}')",
            base.head, base.tree, actual_base_tree
        )));
    }
    Ok(actual_base_tree_id)
}

/// Verifies that `head` exists in the local repository, that any named local
/// branch, secondary workspace, or Git ref still resolves to `head`, and
/// returns its `<alg>:<hex>` digest.
pub(crate) fn verify_and_digest_head(
    repo: &Repo,
    idx: &OpIndex,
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
        } else if let Some((Source::OrdWorkspace, ws_name)) = named_ref {
            let current = idx
                .current_view()
                .map(|vid| load_view(repo.store(), vid))
                .transpose()?
                .and_then(|view| {
                    view.workspaces()
                        .iter()
                        .find(|(name, _)| {
                            name.as_slice() != View::DEFAULT_WORKSPACE && escape(name) == ws_name
                        })
                        .map(|(_, id)| render_id(id))
                });
            match current {
                Some(actual) if actual == head => {}
                Some(actual) => {
                    return Err(CliError::Rehearse(format!(
                        "refusing stale rehearsal: {role} ord workspace '{ws_name}' moved (pinned '{head}', local '{actual}')"
                    )));
                }
                None => {
                    return Err(CliError::Rehearse(format!(
                        "refusing stale rehearsal: {role} ord workspace '{ws_name}' no longer exists locally"
                    )));
                }
            }
        }
        let id = ObjectId::parse(head).map_err(|err| {
            CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
        })?;
        let raw = repo.store().get(&id).map_err(|_| {
            CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} revision '{head}' is missing from the local object store"
            ))
        })?;
        let _ = load_change_from_store(repo.store(), &id).map_err(|err| {
            CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} revision '{head}' is not a readable change: {err}"
            ))
        })?;
        return Ok(format!(
            "{}:{}",
            hash_alg.name(),
            hex::encode(hash_alg.digest(&raw))
        ));
    }

    if let Some((Source::OrdBranch | Source::OrdWorkspace, name)) = named_ref {
        return Err(CliError::Rehearse(format!(
            "invalid rehearsal JSON: {role} '{name}' must pin an ord revision id, got '{head}'"
        )));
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
                    "refusing stale rehearsal: {role} Git ref '{ref_name}' has a format mismatch"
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
            "refusing stale rehearsal: {role} Git commit '{head}' is missing or unreadable in the local repository"
        ))
    })?;
    Ok(format!(
        "{}:{}",
        hash_alg.name(),
        hex::encode(hash_alg.digest(&raw))
    ))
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
        "ord-workspace" => Ok(Source::OrdWorkspace),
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

pub(crate) fn parse_rehearsal_json(text: &str) -> Result<(Rehearsal, String), CliError> {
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

    Ok((
        Rehearsal {
            base,
            completion,
            cap_bytes,
            candidates,
            pairs,
            groups: None,
            graph: parsed_graph,
            waves: parsed_waves,
        },
        stage.to_owned(),
    ))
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

//! Strict JSON parsing for saved `ordinality.cli.v1` + `pqvcs/rehearsal/v1`
//! files (`--from-rehearsal <PATH>`).

use std::collections::BTreeMap;

use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue as Value, LeadingZeroPolicy, NumberMode,
    ParseOptions, SurrogatePolicy,
};

use super::pairs_types::{
    BasePin, CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use super::plan_types::{
    ConflictGraph, EdgeEvidence, GraphEdge, GraphEdgeKind, GraphNode, WavePlacement, WavePlan,
    WaveRow,
};
use super::types::{Source, State};
use crate::error::CliError;

const REHEARSE_JSON_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Reject,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::U64Only,
};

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

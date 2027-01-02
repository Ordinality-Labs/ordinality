//! Script-safe inline JSON payload serialization for the offline HTML operation
//! timeline viewer.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::super::op_export::{ExportOp, OpRunCluster};
use super::escape_json_str;

fn write_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(text) => {
            out.push('"');
            out.push_str(&escape_json_str(text));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

pub(super) fn build_json_payload(
    ops: &[ExportOp],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[OpRunCluster],
) -> String {
    let mut run_accent_by_full: HashMap<&str, usize> = HashMap::with_capacity(clusters.len());
    for (c_idx, cluster) in clusters.iter().enumerate() {
        let accent = c_idx.checked_rem(6).unwrap_or(0);
        run_accent_by_full.insert(cluster.run_full.as_str(), accent);
    }

    let mut out = String::from("{\"ops\":[");
    for (idx, op) in ops.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let dom_id = node_ids.get(&op.op_id).map_or("", String::as_str);
        let second_input_idx = op
            .second_input_id
            .as_ref()
            .and_then(|id| index_by_id.get(id).copied());
        let run_accent = op
            .agent_run
            .as_deref()
            .and_then(|run| run_accent_by_full.get(run).copied());

        let _ = write!(
            out,
            "{{\"idx\":{idx},\"id\":\"{}\",\"opId\":\"{}\",\"opPrefix\":\"{}\",\"position\":{},\"timeMs\":{},\"timestamp\":\"{}\",\"opType\":\"{}\",\"actor\":\"{}\",\"actorLabel\":\"{}\",\"signer\":\"{}\",\"undone\":{},\"agentRun\":",
            escape_json_str(dom_id),
            escape_json_str(&op.op_id_full),
            escape_json_str(&op.op_prefix),
            op.position,
            op.time_ms,
            escape_json_str(&op.timestamp),
            escape_json_str(&op.op_type),
            op.actor.as_str(),
            op.actor.label(),
            escape_json_str(&op.signer),
            op.undone,
        );
        write_opt_str(&mut out, op.agent_run.as_deref());
        out.push_str(",\"agentRunPrefix\":");
        write_opt_str(&mut out, op.agent_run_prefix.as_deref());
        out.push_str(",\"runAccent\":");
        match run_accent {
            Some(a) => {
                let _ = write!(out, "{a}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"workload\":");
        write_opt_str(&mut out, op.workload.as_deref());
        out.push_str(",\"secondInput\":");
        write_opt_str(&mut out, op.second_input_full.as_deref());
        out.push_str(",\"secondInputPrefix\":");
        write_opt_str(&mut out, op.second_input_prefix.as_deref());
        out.push_str(",\"secondInputLabel\":");
        write_opt_str(&mut out, op.second_input_label);
        out.push_str(",\"secondInputIdx\":");
        match second_input_idx {
            Some(target_idx) => {
                let _ = write!(out, "{target_idx}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"gitSync\":");
        write_opt_str(&mut out, op.git_sync.as_deref());

        out.push_str(",\"created\":[");
        for (r_idx, rev) in op.created.iter().enumerate() {
            if r_idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"change\":\"{}\",\"rev\":\"{}\",\"description\":\"{}\"}}",
                escape_json_str(&rev.change_prefix),
                escape_json_str(&rev.rev_prefix),
                escape_json_str(&rev.description),
            );
        }
        let _ = write!(
            out,
            "],\"createdOverflow\":{},\"branchDeltas\":[",
            op.created_overflow
        );
        for (b_idx, delta) in op.branch_deltas.iter().enumerate() {
            if b_idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"before\":",
                escape_json_str(&delta.name),
                delta.kind,
            );
            write_opt_str(&mut out, delta.before.as_deref());
            out.push_str(",\"after\":");
            write_opt_str(&mut out, delta.after.as_deref());
            out.push('}');
        }
        let _ = write!(
            out,
            "],\"branchDeltasOverflow\":{}}}",
            op.branch_deltas_overflow
        );
    }

    out.push_str("],\"runs\":[");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        if c_idx > 0 {
            out.push(',');
        }
        let accent = c_idx.checked_rem(6).unwrap_or(0);
        let _ = write!(
            out,
            "{{\"runPrefix\":\"{}\",\"runFull\":\"{}\",\"accent\":{},\"count\":{}}}",
            escape_json_str(&cluster.run_prefix),
            escape_json_str(&cluster.run_full),
            accent,
            cluster.op_indices.len(),
        );
    }
    out.push_str("]}");
    out
}

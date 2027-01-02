//! `ord log --shortlog [--summary] [--numbered]` grouped contributor summaries
//! in text and additive `pqvcs/log/v1` (`mode: "shortlog"`) JSON output.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::sig_verify::{
    render_trust_and_sig_suffix, write_trust_and_sig_json, RevisionTrustAndSig, SigStatus,
    TrustStatus,
};
use super::super::RunContext;
use super::{
    hex_prefix, Listing, LogArgs, LogFormat, RevisionQuery, HEX_PREFIX, LOG_JSON_SCHEMA, RUN_PREFIX,
};
use crate::display::escape;
use crate::error::CliError;
use crate::json;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ShortlogIdentity {
    Human([u8; 48]),
    Agent(Vec<u8>),
    Unknown,
}

struct ShortlogRevision {
    change_id: String,
    revision: String,
    title: String,
}

struct ShortlogGroup {
    kind: &'static str,
    is_you: bool,
    sort_key: Vec<u8>,
    signer: String,
    label: Option<String>,
    key_id: Option<String>,
    key_prefix: Option<String>,
    run_id: Option<String>,
    run_prefix: Option<String>,
    workload: Option<String>,
    trust_and_sig: RevisionTrustAndSig,
    revisions: Vec<ShortlogRevision>,
}

/// Validates `--shortlog`, `--summary`, and `--numbered` flag combinations.
pub(super) fn validate_shortlog_args(args: &LogArgs) -> Result<(), CliError> {
    if (args.summary || args.numbered) && !args.shortlog {
        return Err(CliError::InvalidUsage(
            "--summary and --numbered require --shortlog".to_owned(),
        ));
    }
    if !args.shortlog {
        return Ok(());
    }
    if args.ops {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with --ops".to_owned(),
        ));
    }
    if args.patch {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with --patch".to_owned(),
        ));
    }
    if args.stat || args.name_status {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with --stat or --name-status".to_owned(),
        ));
    }
    if args.format != LogFormat::Text {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with non-text --format".to_owned(),
        ));
    }
    if args.template.is_some() {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with --template".to_owned(),
        ));
    }
    if !args.line_ranges.is_empty() {
        return Err(CliError::InvalidUsage(
            "--shortlog cannot be combined with -L".to_owned(),
        ));
    }
    Ok(())
}

/// Emits empty `--shortlog --json` output directly to `ctx`.
pub(super) fn print_empty_shortlog_json(ctx: &RunContext) -> Result<(), CliError> {
    json::print_success_stream(ctx, "log", |w| {
        w.object(|data| {
            data.field_str("schema", LOG_JSON_SCHEMA);
            data.field_str("mode", "shortlog");
            data.field_u64("total_revisions", 0);
            data.field_array("groups", |_| {});
        });
    })
}

fn first_line_escaped(description: &[u8]) -> String {
    let first = description.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let trimmed = first.strip_suffix(b"\r").unwrap_or(first);
    escape(trimmed)
}

fn merge_sig_status(existing: Option<SigStatus>, incoming: Option<SigStatus>) -> Option<SigStatus> {
    match (existing, incoming) {
        (None, other) | (other, None) => other,
        (Some(inv @ SigStatus::Invalid { .. }), _) | (_, Some(inv @ SigStatus::Invalid { .. })) => {
            Some(inv)
        }
        (Some(SigStatus::Unsigned), _) | (_, Some(SigStatus::Unsigned)) => {
            Some(SigStatus::Unsigned)
        }
        (Some(v @ SigStatus::Verified { .. }), Some(SigStatus::Verified { .. })) => Some(v),
    }
}

fn merge_trust_status(existing: &TrustStatus, incoming: TrustStatus) -> TrustStatus {
    match (existing, incoming) {
        (rev @ TrustStatus::Revoked { .. }, _) => rev.clone(),
        (_, rev @ TrustStatus::Revoked { .. }) => rev,
        (TrustStatus::Untrusted, _) | (_, TrustStatus::Untrusted) => TrustStatus::Untrusted,
        (TrustStatus::Trusted, _) | (_, TrustStatus::Trusted) => TrustStatus::Trusted,
        (TrustStatus::Unknown, TrustStatus::Unknown) => TrustStatus::Unknown,
    }
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "human" => 0,
        "agent" => 1,
        _ => 2,
    }
}

fn cmp_group_identity(a: &ShortlogGroup, b: &ShortlogGroup) -> Ordering {
    kind_rank(a.kind)
        .cmp(&kind_rank(b.kind))
        .then_with(|| b.is_you.cmp(&a.is_you))
        .then_with(|| a.sort_key.cmp(&b.sort_key))
        .then_with(|| a.signer.cmp(&b.signer))
}

impl<S: ObjectStore> Listing<'_, S> {
    /// Groups `ordered` revisions by signer identity (human device key or
    /// delegated agent run) and streams `pqvcs/log/v1` JSON output directly.
    pub(super) fn print_shortlog_json(
        &mut self,
        ordered: &[ObjectId],
        changes: &HashMap<ObjectId, Change>,
        query: &RevisionQuery<'_>,
        ctx: &RunContext,
    ) -> Result<(), CliError> {
        let (groups, total_revisions) = self.collect_shortlog_groups(ordered, changes, query);
        print_shortlog_groups_json(ctx, &groups, total_revisions, query.summary)
    }

    /// Groups `ordered` revisions by signer identity and renders text output.
    pub(super) fn render_shortlog_text_output(
        &mut self,
        ordered: &[ObjectId],
        changes: &HashMap<ObjectId, Change>,
        query: &RevisionQuery<'_>,
    ) -> String {
        let (groups, _) = self.collect_shortlog_groups(ordered, changes, query);
        render_shortlog_text(
            &groups,
            self.presentation.style(),
            query.summary,
            query.show_signature,
        )
    }

    fn collect_shortlog_groups(
        &mut self,
        ordered: &[ObjectId],
        changes: &HashMap<ObjectId, Change>,
        query: &RevisionQuery<'_>,
    ) -> (Vec<ShortlogGroup>, usize) {
        let mut group_map: HashMap<ShortlogIdentity, ShortlogGroup> = HashMap::new();
        let mut total_revisions: usize = 0;

        for id in ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            total_revisions = total_revisions.saturating_add(1);
            let creator = self.idx.creator(id);
            let trust_and_sig = self.evaluate_trust_and_sig(creator, query.show_signature);
            let rev_item = ShortlogRevision {
                change_id: change.id.render(),
                revision: id.render(),
                title: first_line_escaped(&change.description),
            };

            let identity = match creator {
                Some(op) => match &op.run {
                    Some(run_id) => ShortlogIdentity::Agent(run_id.clone()),
                    None => ShortlogIdentity::Human(*op.signer.as_bytes()),
                },
                None => ShortlogIdentity::Unknown,
            };

            if let Some(group) = group_map.get_mut(&identity) {
                group.trust_and_sig.trust =
                    merge_trust_status(&group.trust_and_sig.trust, trust_and_sig.trust);
                group.trust_and_sig.signature = merge_sig_status(
                    group.trust_and_sig.signature.take(),
                    trust_and_sig.signature,
                );
                group.revisions.push(rev_item);
                continue;
            }

            let group = match creator {
                Some(op) => {
                    let signer_str = self.signer(op);
                    let key_hex = hex::encode(op.signer.as_bytes());
                    let key_pfx = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
                    if let Some(run_id) = &op.run {
                        let workload = self.workload(op, run_id).map(|w| escape(&w));
                        ShortlogGroup {
                            kind: "agent",
                            is_you: false,
                            sort_key: run_id.clone(),
                            signer: signer_str,
                            label: None,
                            key_id: Some(key_hex),
                            key_prefix: Some(key_pfx),
                            run_id: Some(hex::encode(run_id)),
                            run_prefix: Some(hex_prefix(run_id, RUN_PREFIX)),
                            workload,
                            trust_and_sig,
                            revisions: vec![rev_item],
                        }
                    } else {
                        let is_you = self.you() == Some(&op.signer);
                        let label = self.trust().label(&op.signer).map(|l| escape(l.as_bytes()));
                        ShortlogGroup {
                            kind: "human",
                            is_you,
                            sort_key: op.signer.as_bytes().to_vec(),
                            signer: signer_str,
                            label,
                            key_id: Some(key_hex),
                            key_prefix: Some(key_pfx),
                            run_id: None,
                            run_prefix: None,
                            workload: None,
                            trust_and_sig,
                            revisions: vec![rev_item],
                        }
                    }
                }
                None => ShortlogGroup {
                    kind: "unknown",
                    is_you: false,
                    sort_key: Vec::new(),
                    signer: "unknown signer".to_owned(),
                    label: None,
                    key_id: None,
                    key_prefix: None,
                    run_id: None,
                    run_prefix: None,
                    workload: None,
                    trust_and_sig,
                    revisions: vec![rev_item],
                },
            };
            group_map.insert(identity, group);
        }

        let mut groups: Vec<ShortlogGroup> = group_map.into_values().collect();
        if query.numbered {
            groups.sort_by(|a, b| {
                b.revisions
                    .len()
                    .cmp(&a.revisions.len())
                    .then_with(|| cmp_group_identity(a, b))
            });
        } else {
            groups.sort_by(cmp_group_identity);
        }

        (groups, total_revisions)
    }
}

fn render_shortlog_text(
    groups: &[ShortlogGroup],
    style: crate::term::Style,
    summary: bool,
    show_signature: bool,
) -> String {
    let mut out = String::new();
    for (idx, group) in groups.iter().enumerate() {
        let badges = render_trust_and_sig_suffix(&group.trust_and_sig, style, show_signature);
        if summary {
            let _ = writeln!(
                out,
                "{:>6}  {}{}",
                group.revisions.len(),
                style.signer(&group.signer),
                badges,
            );
            continue;
        }
        if idx > 0 {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "{}{} ({}):",
            style.signer(&group.signer),
            badges,
            group.revisions.len(),
        );
        for rev in &group.revisions {
            let title = if rev.title.is_empty() {
                style.dim("(no description)")
            } else {
                rev.title.clone()
            };
            let _ = writeln!(out, "      {title}");
        }
    }
    out
}

fn print_shortlog_groups_json(
    ctx: &RunContext,
    groups: &[ShortlogGroup],
    total_revisions: usize,
    summary: bool,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "log", |w| {
        w.object(|data| {
            data.field_str("schema", LOG_JSON_SCHEMA);
            data.field_str("mode", "shortlog");
            data.field_u64(
                "total_revisions",
                u64::try_from(total_revisions).unwrap_or(u64::MAX),
            );
            data.field_array("groups", |arr| {
                for group in groups {
                    arr.object(|item| {
                        item.field_str("kind", group.kind);
                        item.field_str("signer", &group.signer);
                        item.field_opt_str("label", group.label.as_deref());
                        item.field_bool("is_you", group.is_you);
                        item.field_opt_str("key_id", group.key_id.as_deref());
                        item.field_opt_str("key_prefix", group.key_prefix.as_deref());
                        item.field_opt_str("run_id", group.run_id.as_deref());
                        item.field_opt_str("run_prefix", group.run_prefix.as_deref());
                        item.field_opt_str("workload", group.workload.as_deref());
                        write_trust_and_sig_json(item, &group.trust_and_sig);
                        item.field_u64(
                            "count",
                            u64::try_from(group.revisions.len()).unwrap_or(u64::MAX),
                        );
                        item.field_array("revisions", |revs| {
                            if !summary {
                                for rev in &group.revisions {
                                    revs.object(|ro| {
                                        ro.field_str("change_id", &rev.change_id);
                                        ro.field_str("revision", &rev.revision);
                                        ro.field_str("title", &rev.title);
                                    });
                                }
                            }
                        });
                    });
                }
            });
        });
    })
}

//! `ord bundle inspect <PATH> [--json]`: verify and inspect a draft `.ordb`
//! change bundle completely offline and read-only without taking a repository
//! write lock.

use std::fmt::Write as _;

use pqvcs_keystore::KeyStore;

use super::verify::{verify_bundle_file, VerifiedBundle};
use super::BundleInspectArgs;
use crate::commands::log::{hex_prefix, prefix, print, CHANGE_PREFIX, HEX_PREFIX};
use crate::commands::verify::SignerKind;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::trust::TrustStore;

/// Runs `ord bundle inspect <PATH> [--json]` completely read-only.
pub fn inspect(args: &BundleInspectArgs, ctx: &RunContext) -> Result<(), CliError> {
    let path = ctx.resolve_external(&args.path);

    // Open the repository read-only if we are inside one so repo-local trust
    // entries are merged with user-global trust. Never take a write lock.
    let repo = match Repo::open(ctx.repo_dir(), LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let global_store = KeyStore::device_default().ok();
    let trust = TrustStore::load_merged(repo.as_ref(), global_store.as_ref())?;

    let (_, verified) = verify_bundle_file(&path, &trust)?;

    if args.json {
        print(&json::success("bundle inspect", inspect_json(&verified)))
    } else {
        print(&render_inspect(&verified))
    }
}

pub(crate) fn inspect_json(verified: &VerifiedBundle) -> Json {
    let digest_hex = hex::encode(verified.decoded.transport_digest);
    let source_repo_hex = hex::encode(verified.decoded.bundle.source_repository);
    let profile_str = match verified.profile {
        pqvcs_kernel::crypto::Profile::Default => "default",
        pqvcs_kernel::crypto::Profile::Strict => "strict",
    };

    let revisions: Vec<Json> = verified
        .revisions
        .iter()
        .map(|rev| {
            Json::Object(vec![
                ("revision", Json::text(rev.revision_id.render())),
                ("change_id", Json::text(rev.change_id.clone())),
                ("description", Json::text(escape(&rev.description))),
                ("time", Json::Number(rev.time)),
                ("signer", Json::text(hex::encode(rev.signer.as_bytes()))),
                (
                    "agent_run",
                    Json::opt_text(rev.agent_run.as_deref().map(hex::encode).as_deref()),
                ),
                ("requested", Json::Bool(rev.requested)),
            ])
        })
        .collect();

    let signers: Vec<Json> = verified
        .signers
        .iter()
        .map(|signer| {
            let key_id = hex::encode(signer.key_id.as_bytes());
            match &signer.kind {
                SignerKind::Device => Json::Object(vec![
                    ("key_id", Json::text(key_id)),
                    ("kind", Json::text("device")),
                    ("label", Json::opt_text(signer.label.as_deref())),
                    ("trusted", Json::Bool(signer.trusted)),
                ]),
                SignerKind::Agent { run } => {
                    let mut fields = vec![
                        ("key_id", Json::text(key_id)),
                        ("kind", Json::text("agent")),
                        ("run", Json::text(hex::encode(run))),
                    ];
                    if let Some(delegator) = &signer.delegator {
                        fields.push(("delegator", Json::text(hex::encode(delegator.as_bytes()))));
                    }
                    fields.push(("label", Json::opt_text(signer.label.as_deref())));
                    fields.push(("trusted", Json::Bool(signer.trusted)));
                    Json::Object(fields)
                }
            }
        })
        .collect();

    let agent_runs: Vec<Json> = verified
        .agent_runs
        .iter()
        .map(|run| {
            Json::Object(vec![
                ("run_id", Json::text(hex::encode(run.run_id))),
                (
                    "agent_key_id",
                    Json::text(hex::encode(run.agent_key_id.as_bytes())),
                ),
                (
                    "delegator",
                    Json::text(hex::encode(run.delegator.as_bytes())),
                ),
                ("workload", Json::text(escape(&run.workload))),
                ("not_before", Json::Number(run.not_before)),
                ("expiry", Json::Number(run.expiry)),
                ("trusted", Json::Bool(run.trusted)),
            ])
        })
        .collect();

    let untrusted = verified.untrusted_key_ids();
    let all_trusted = untrusted.is_empty();

    Json::Object(vec![
        ("format", Json::text("pqvcs/change-bundle/v1")),
        ("draft", Json::Bool(true)),
        ("verified", Json::Bool(true)),
        ("bytes", Json::Number(verified.decoded.byte_len)),
        ("transport_digest", Json::text(digest_hex)),
        ("profile", Json::text(profile_str)),
        ("hash", Json::text(verified.hash.name())),
        ("source_repository", Json::text(source_repo_hex)),
        (
            "requested_revisions",
            Json::Array(
                verified
                    .requested_revisions
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        (
            "objects",
            Json::Number(u64::try_from(verified.decoded.bundle.objects.len()).unwrap_or(u64::MAX)),
        ),
        (
            "compressed_objects",
            Json::Number(u64::try_from(verified.decoded.compressed_objects).unwrap_or(u64::MAX)),
        ),
        (
            "operations",
            Json::Number(
                u64::try_from(verified.decoded.bundle.operations.len()).unwrap_or(u64::MAX),
            ),
        ),
        ("all_trusted", Json::Bool(all_trusted)),
        (
            "untrusted_signers",
            Json::Array(untrusted.into_iter().map(Json::text).collect()),
        ),
        ("revisions", Json::Array(revisions)),
        ("signers", Json::Array(signers)),
        ("agent_runs", Json::Array(agent_runs)),
    ])
}

fn render_inspect(verified: &VerifiedBundle) -> String {
    let mut out = String::new();
    let digest_hex = hex::encode(verified.decoded.transport_digest);
    let _ = writeln!(
        out,
        "Draft change bundle (pqvcs/change-bundle/v1): verified offline"
    );
    let _ = writeln!(
        out,
        "  Transport digest: sha384:{digest_hex} ({} bytes)",
        verified.decoded.byte_len
    );
    let _ = writeln!(
        out,
        "  Source repository: {}",
        hex::encode(verified.decoded.bundle.source_repository)
    );
    let _ = writeln!(
        out,
        "  Contents: {} revision(s), {} object(s) ({} compressed), {} operation(s)",
        verified.revisions.len(),
        verified.decoded.bundle.objects.len(),
        verified.decoded.compressed_objects,
        verified.decoded.bundle.operations.len(),
    );

    let _ = writeln!(out, "\nSigners ({}):", verified.signers.len());
    for signer in &verified.signers {
        let key_hex = hex::encode(signer.key_id.as_bytes());
        let trust_str = if signer.trusted {
            "trusted"
        } else {
            "untrusted"
        };
        let label_str = signer
            .label
            .as_deref()
            .map(|l| format!(" ({l})"))
            .unwrap_or_default();
        match &signer.kind {
            SignerKind::Device => {
                let _ = writeln!(out, "  - device {key_hex}{label_str} [{trust_str}]");
            }
            SignerKind::Agent { run } => {
                let run_hex = hex::encode(run);
                let del_hex = signer
                    .delegator
                    .map(|d| hex::encode(d.as_bytes()))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  - agent {key_hex} run {run_hex} (delegated by {del_hex}{label_str}) [{trust_str}]"
                );
            }
        }
    }

    if !verified.agent_runs.is_empty() {
        let _ = writeln!(out, "\nAgent runs ({}):", verified.agent_runs.len());
        for run in &verified.agent_runs {
            let trust_str = if run.trusted { "trusted" } else { "untrusted" };
            let _ = writeln!(
                out,
                "  - run {} workload {} (delegator {}) [{trust_str}]",
                hex::encode(run.run_id),
                escape(&run.workload),
                hex_prefix(run.delegator.as_bytes(), HEX_PREFIX),
            );
        }
    }

    let _ = writeln!(out, "\nRevisions ({}):", verified.revisions.len());
    for rev in &verified.revisions {
        let change_short = prefix(&rev.change_id, CHANGE_PREFIX);
        let rev_short = hex_prefix(rev.revision_id.digest(), HEX_PREFIX);
        let desc = if rev.description.is_empty() {
            "(no description)".to_owned()
        } else {
            escape(&rev.description)
        };
        let tip = if rev.requested { " [tip]" } else { "" };
        let actor = match &rev.agent_run {
            Some(run) => format!("agent {}", hex_prefix(run, HEX_PREFIX)),
            None => format!("device {}", hex_prefix(rev.signer.as_bytes(), HEX_PREFIX)),
        };
        let _ = writeln!(out, "  - {change_short} {rev_short}{tip}  {actor}  {desc}");
    }

    out
}

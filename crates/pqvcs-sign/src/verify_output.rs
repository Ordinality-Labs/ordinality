//! Human and JSON output formatting helpers for `verify` and `inspect`.

use std::path::Path;

use pqvcs_kernel::artifact::{ArtifactStatement, Claims, VerifiedArtifact};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::Payload;

use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::json::{JsonObject, JsonSink};
use crate::keys::profile_name;
use crate::oidc::VerifiedOidcAttestation;
use crate::output::BatchOut;
use crate::tlog::VerifiedTlogProof;
use crate::verify::VerifyArgs;

/// Streams the JSON object fields for a single verified file.
pub(crate) fn write_verified_fields<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    input: &Path,
    sig_path: &Path,
    v: &VerifiedArtifact,
    attested: Option<&VerifiedOidcAttestation>,
    tlog: Option<&VerifiedTlogProof>,
) {
    let file_str = input.display().to_string();
    let sig_str = sig_path.display().to_string();
    let digest = v.digest.render();
    let key_id = hex::encode(v.key_id.as_bytes());
    let alg = escape(v.alg.id());
    let statement_id = v.statement_id.to_string();
    obj.field_bool("verified", true);
    obj.field_str("file", &file_str);
    obj.field_str("signature", &sig_str);
    obj.field_str("digest", &digest);
    obj.field_u64("length", v.length);
    obj.field_str("key_id", &key_id);
    obj.field_str("profile", profile_name(v.profile));
    obj.field_str("algorithm", &alg);
    obj.field_str("statement_id", &statement_id);
    obj.field_object("claims", |claims| write_claims_fields(claims, &v.claims));
    if let Some(att) = attested {
        obj.field_object("oidc", |oidc| {
            oidc.field_str("issuer", &att.issuer);
            oidc.field_opt_str("repository", att.repository.as_deref());
            oidc.field_opt_str("subject", att.subject.as_deref());
            oidc.field_opt_str("workflow", att.workflow.as_deref());
            oidc.field_bool("has_timestamp_token", att.has_timestamp_token);
            if let Some(ts) = att.verified_timestamp_secs {
                oidc.field_u64("verified_timestamp_secs", ts);
            }
        });
    }
    if let Some(proof) = tlog {
        obj.field_object("tlog", |t| {
            t.field_str("origin", &proof.origin);
            t.field_u64("log_index", proof.log_index);
            t.field_u64("tree_size", proof.tree_size);
            t.field_u64("integrated_time_ms", proof.integrated_time_ms);
            t.field_u64("checkpoint_time_ms", proof.checkpoint_time_ms);
            t.field_str("root_hash", &proof.root_hash_hex);
            t.field_str("log_key_id", &hex::encode(proof.log_key_id.as_bytes()));
        });
    }
}

/// Writes the human-readable verification block for one file into `out`,
/// separating claims checked by `verify` from unchecked signer claims.
pub(crate) fn write_verified_human(
    out: &mut BatchOut,
    input: &Path,
    v: &VerifiedArtifact,
    attested: Option<&VerifiedOidcAttestation>,
    tlog: Option<&VerifiedTlogProof>,
    args: &VerifyArgs,
) {
    out.line(format_args!("verified {}", input.display()));
    out.line(format_args!("  digest     {}", v.digest));
    out.line(format_args!("  length     {}", v.length));
    out.line(format_args!(
        "  key        {}",
        hex::encode(v.key_id.as_bytes())
    ));
    out.line(format_args!(
        "  profile    {} ({})",
        profile_name(v.profile),
        escape(v.alg.id())
    ));
    out.line(format_args!("  statement  {}", v.statement_id));
    if let Some(att) = attested {
        out.line(format_args!("  oidc       issuer={}", att.issuer));
        if let Some(repo) = &att.repository {
            out.line(format_args!("  oidc_repo  {repo}"));
        }
        if let Some(ts) = att.verified_timestamp_secs {
            out.line(format_args!(
                "  timestamp  {}",
                utc_time(ts.saturating_mul(1000))
            ));
        }
    }
    if let Some(proof) = tlog {
        out.line(format_args!(
            "  tlog       {} index={} tree_size={} root={}",
            proof.origin, proof.log_index, proof.tree_size, proof.root_hash_hex
        ));
    }
    write_verified_claims_batch(out, &v.claims, args);
}

/// Streams untrusted Claims for JSON output, escaping bytes before JSON string
/// encoding so control characters and invalid UTF-8 remain deterministic
/// printable text.
pub(crate) fn write_claims_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, c: &Claims) {
    let name = c.name.as_deref().map(escape);
    let repository = c.source_repository.as_deref().map(escape);
    let revision = c.source_revision.as_deref().map(escape);
    let tag = c.release_tag.as_deref().map(escape);
    let run = c.ci_run.as_deref().map(escape);
    let signed_at_utc = utc_time(c.signing_time);
    obj.field_opt_str("name", name.as_deref());
    obj.field_opt_str("repository", repository.as_deref());
    obj.field_opt_str("revision", revision.as_deref());
    obj.field_opt_str("tag", tag.as_deref());
    obj.field_opt_str("run", run.as_deref());
    obj.field_str("signed_at_utc", &signed_at_utc);
    obj.field_u64("signed_at_ms", c.signing_time);
}

/// Writes the Claims into `BatchOut`, escaped; an absent claim shows as `(none)`.
pub(crate) fn print_claims(out: &mut BatchOut, c: &Claims) {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    out.line(format_args!("  name       {}", show(&c.name)));
    out.line(format_args!("  repository {}", show(&c.source_repository)));
    out.line(format_args!("  revision   {}", show(&c.source_revision)));
    out.line(format_args!("  tag        {}", show(&c.release_tag)));
    out.line(format_args!("  run        {}", show(&c.ci_run)));
    out.line(format_args!(
        "  signed at  {} (UTC)",
        utc_time(c.signing_time)
    ));
}

/// Writes the Claims into `BatchOut`, separating claims checked against the
/// caller's inputs/flags from unchecked signer claims. All claim values are
/// escaped; an absent claim shows as `(none)`.
fn write_verified_claims_batch(out: &mut BatchOut, c: &Claims, args: &VerifyArgs) {
    let show = |v: &Option<Vec<u8>>| match v {
        Some(b) => format!("\"{}\"", escape(b)),
        None => "(none)".to_owned(),
    };
    let optional = [
        ("repository", &c.source_repository, args.repo.is_some()),
        ("revision  ", &c.source_revision, args.revision.is_some()),
        ("tag       ", &c.release_tag, args.tag.is_some()),
        ("run       ", &c.ci_run, args.run.is_some()),
    ];

    out.line(format_args!(
        "claims checked (matched against your inputs; not attested by a third-party log):"
    ));
    out.line(format_args!("  name       {}", show(&c.name)));
    for (label, value, checked) in &optional {
        if *checked {
            out.line(format_args!("  {label} {}", show(value)));
        }
    }

    out.line(format_args!(
        "unchecked signer claims (not checked by anyone):"
    ));
    for (label, value, checked) in &optional {
        if !*checked {
            out.line(format_args!("  {label} {}", show(value)));
        }
    }
    out.line(format_args!(
        "  signed at  {} (UTC)",
        utc_time(c.signing_time)
    ));
}

/// Writes the human-readable output for `pqvcs-sign inspect`.
pub(crate) fn write_inspect_human(
    signature_path: &Path,
    statement: &Payload<ArtifactStatement>,
    statement_id: &ObjectId,
) -> Result<(), ToolError> {
    let s = &statement.record;
    let mut out = BatchOut::default();
    out.line(format_args!(
        "not verified: this only shows what the file says"
    ));
    out.line(format_args!("  file       {}", signature_path.display()));
    out.line(format_args!(
        "  profile    {} ({})",
        profile_name(statement.header.profile),
        escape(statement.header.alg.id())
    ));
    out.line(format_args!(
        "  key        {}",
        hex::encode(s.signer.key_id().as_bytes())
    ));
    out.line(format_args!("  digest     {}", s.digest));
    out.line(format_args!("  length     {}", s.length));
    out.line(format_args!("  statement  {statement_id}"));
    out.line(format_args!(
        "claims made by the signer (not checked by anyone):"
    ));
    print_claims(&mut out, &s.claims);
    out.line(format_args!(
        "To trust this file, check it with `pqvcs-sign verify <file> --key <Key_ID>`, using a \
         Key_ID the project publishes, not the one above."
    ));
    out.finish()
}

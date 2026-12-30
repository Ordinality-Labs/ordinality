use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::ArtifactError;

use super::{read_sig, InspectArgs};
use crate::bundle::{
    looks_like_bundle_bytes, parse_bundle_json, BundleContent, PqBundle, BUNDLE_SCHEMA,
    MAX_BUNDLE_LEN,
};
use crate::display::escape;
use crate::dsse::summarize_dsse_for_inspect;
use crate::error::ToolError;
use crate::json;
use crate::keys::profile_name;
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::read_regular_file_bounded;
use crate::verify_output::{print_claims, write_claims_fields};

/// `pqvcs-sign inspect`: shows a `.pqsig` or `.pqbundle` file without trusting
/// it (Requirement 10), formatting output according to `mode`.
pub fn inspect_with_mode(args: &InspectArgs, mode: OutputMode) -> Result<(), ToolError> {
    let raw = match read_regular_file_bounded(&args.signature, MAX_BUNDLE_LEN as u64)? {
        Some(b) => b,
        None => {
            return Err(ToolError::Bundle(format!(
                "{} exceeds maximum inspectable size of 1 MiB",
                args.signature.display()
            )));
        }
    };
    if looks_like_bundle_bytes(&raw)
        && let Ok(text) = std::str::from_utf8(&raw)
        && let Ok(bundle) = parse_bundle_json(text)
    {
        return inspect_bundle(args, &bundle, mode);
    }
    let bytes = if raw.len() <= pqvcs_kernel::artifact::MAX_SIGNATURE_FILE_LEN {
        raw
    } else {
        read_sig(&args.signature)?
    };
    inspect_signature_bytes(args, &bytes, None, mode)
}

fn inspect_bundle(
    args: &InspectArgs,
    bundle: &PqBundle,
    mode: OutputMode,
) -> Result<(), ToolError> {
    match &bundle.content {
        BundleContent::Signature(sig_bytes) => {
            inspect_signature_bytes(args, sig_bytes, Some(bundle), mode)
        }
        BundleContent::DsseEnvelope(env) => inspect_dsse_bundle(args, env, bundle, mode),
    }
}

fn inspect_dsse_bundle(
    args: &InspectArgs,
    env: &crate::json::JsonValue,
    bundle: &PqBundle,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let summary = summarize_dsse_for_inspect(env)?;
    let vm = &bundle.verification_material;
    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            let mut out = BatchOut::default();
            out.line(format_args!(
                "{}",
                style.warn("not verified: this only shows what the bundle says")
            ));
            out.line(format_args!(
                "  {}       {}",
                style.label("file"),
                args.signature.display()
            ));
            out.line(format_args!(
                "  {}     {} (dsse_attestation)",
                style.label("bundle"),
                BUNDLE_SCHEMA
            ));
            out.line(format_args!(
                "  {}    {}",
                style.label("payload"),
                escape(summary.payload_type.as_bytes())
            ));
            if let Some(ref pt) = summary.predicate_type {
                out.line(format_args!(
                    "  {}  {}",
                    style.label("predicate"),
                    escape(pt.as_bytes())
                ));
            }
            for subj in &summary.subjects {
                out.line(format_args!(
                    "  {}    {}",
                    style.label("subject"),
                    escape(subj.as_bytes())
                ));
            }
            for kid in &summary.signer_key_ids {
                out.line(format_args!(
                    "  {}        {}",
                    style.label("key"),
                    style.key_id(&escape(kid.as_bytes()))
                ));
            }
            out.line(format_args!(
                "  {}  oidc={} tlog={} timestamp={} revocation={}",
                style.label("materials"),
                vm.oidc_attestation.is_some(),
                vm.tlog_proof.is_some(),
                vm.rfc3161_timestamp_b64.is_some(),
                vm.revocation_manifest.is_some(),
            ));
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let file_str = args.signature.display().to_string();
            json::write_success_stream("inspect", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", false);
                    obj.field_str("file", &file_str);
                    obj.field_str("bundle_schema", BUNDLE_SCHEMA);
                    obj.field_str("bundle_kind", "dsse_attestation");
                    obj.field_str("payload_type", &escape(summary.payload_type.as_bytes()));
                    obj.field_opt_str(
                        "predicate_type",
                        summary
                            .predicate_type
                            .as_deref()
                            .map(|s| escape(s.as_bytes()))
                            .as_deref(),
                    );
                    obj.field_array("subjects", |arr| {
                        for s in &summary.subjects {
                            arr.str(&escape(s.as_bytes()));
                        }
                    });
                    obj.field_array("signer_key_ids", |arr| {
                        for k in &summary.signer_key_ids {
                            arr.str(&escape(k.as_bytes()));
                        }
                    });
                    obj.field_object("verification_material", |m| {
                        m.field_bool("has_oidc_attestation", vm.oidc_attestation.is_some());
                        m.field_bool("has_tlog_proof", vm.tlog_proof.is_some());
                        m.field_bool("has_rfc3161_timestamp", vm.rfc3161_timestamp_b64.is_some());
                        m.field_bool("has_revocation_manifest", vm.revocation_manifest.is_some());
                    });
                });
            })
        }
    }
}

fn inspect_signature_bytes(
    args: &InspectArgs,
    bytes: &[u8],
    bundle: Option<&PqBundle>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let malformed = |e| ToolError::Verify(ArtifactError::Malformed(e));
    let file = SignatureFile::decode(bytes).map_err(malformed)?;
    let statement = file.statement().map_err(malformed)?;
    let s = &statement.record;
    let statement_id = file.statement_id()?;

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            let mut out = BatchOut::default();
            out.line(format_args!(
                "{}",
                style.warn("not verified: this only shows what the file says")
            ));
            out.line(format_args!(
                "  {}       {}",
                style.label("file"),
                args.signature.display()
            ));
            if let Some(b) = bundle {
                let vm = &b.verification_material;
                out.line(format_args!(
                    "  {}     {} (signature)",
                    style.label("bundle"),
                    BUNDLE_SCHEMA
                ));
                out.line(format_args!(
                    "  {}  oidc={} tlog={} timestamp={} revocation={}",
                    style.label("materials"),
                    vm.oidc_attestation.is_some(),
                    vm.tlog_proof.is_some(),
                    vm.rfc3161_timestamp_b64.is_some(),
                    vm.revocation_manifest.is_some(),
                ));
            }
            out.line(format_args!(
                "  {}    {} ({})",
                style.label("profile"),
                profile_name(statement.header.profile),
                escape(statement.header.alg.id())
            ));
            out.line(format_args!(
                "  {}        {}",
                style.label("key"),
                style.key_id(&hex::encode(s.signer.key_id().as_bytes()))
            ));
            out.line(format_args!("  {}     {}", style.label("digest"), s.digest));
            out.line(format_args!("  {}     {}", style.label("length"), s.length));
            out.line(format_args!(
                "  {}  {statement_id}",
                style.label("statement")
            ));
            out.line(format_args!(
                "{}",
                style.unchecked("claims made by the signer (not checked by anyone):")
            ));
            print_claims(&mut out, &s.claims, style);
            out.line(format_args!(
                "{}",
                style.dim(
                    "To trust this file, check it with `pqvcs-sign verify <file> --key <Key_ID>`, \
                     using a Key_ID the project publishes, not the one above."
                )
            ));
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let file_str = args.signature.display().to_string();
            let alg = escape(statement.header.alg.id());
            let key_id = hex::encode(s.signer.key_id().as_bytes());
            let digest = s.digest.render();
            let stmt_id = statement_id.to_string();
            json::write_success_stream("inspect", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", false);
                    obj.field_str("file", &file_str);
                    if let Some(b) = bundle {
                        let vm = &b.verification_material;
                        obj.field_str("bundle_schema", BUNDLE_SCHEMA);
                        obj.field_str("bundle_kind", "signature");
                        obj.field_object("verification_material", |m| {
                            m.field_bool("has_oidc_attestation", vm.oidc_attestation.is_some());
                            m.field_bool("has_tlog_proof", vm.tlog_proof.is_some());
                            m.field_bool(
                                "has_rfc3161_timestamp",
                                vm.rfc3161_timestamp_b64.is_some(),
                            );
                            m.field_bool(
                                "has_revocation_manifest",
                                vm.revocation_manifest.is_some(),
                            );
                        });
                    }
                    obj.field_str("profile", profile_name(statement.header.profile));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("key_id", &key_id);
                    obj.field_str("digest", &digest);
                    obj.field_u64("length", s.length);
                    obj.field_str("statement_id", &stmt_id);
                    obj.field_object("claims", |claims| write_claims_fields(claims, &s.claims));
                });
            })
        }
    }
}

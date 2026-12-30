//! Single-file `.pqbundle` signing pipeline for `pqvcs-sign sign --bundle`.

use std::io::BufReader;
use std::path::Path;

use pqvcs_kernel::artifact::{verify_artifact, ArtifactDigest, SignatureFile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_keystore::SignerBackend;

use crate::bundle::{
    load_verification_material, write_bundle_atomic, BundleVerificationMaterial, PqBundle,
};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json};
use crate::keys::profile_name;
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::sign::{hash_algorithm_from_arg, BatchPlan, SignArgs};
use crate::sign_plan::{build_claims, io_error, shell_quote, verify_options};
use crate::tlog::{submit_statement_to_tlog, TlogSubmissionContext};

/// Signs every planned artifact and writes one self-contained `.pqbundle`
/// (`ordinality.bundle.v1`) per input file.
pub(super) fn sign_bundles(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let base_vm = load_verification_material(
        args.oidc_attestation.as_deref(),
        None,
        args.revocation_file.as_deref(),
        args.timestamp_token.as_deref(),
    )?;
    let tlog_ctx = tlog_url.map(|_| TlogSubmissionContext::default());
    let key_id_hex = hex::encode(key.key_id().as_bytes());
    let mut out = BatchOut::default();
    let mut bundles: Vec<&Path> = Vec::with_capacity(plans.len());
    let mut json_entries: Vec<(&Path, &Path, String)> = Vec::with_capacity(plans.len());

    for bp in plans {
        let p = &bp.plan;
        let mut input_file = open_regular_file(p.input)?;
        let (digest, length) = ArtifactDigest::of_reader(
            hash_algorithm_from_arg(args.hash),
            &mut BufReader::new(&mut input_file),
        )
        .map_err(|source| io_error(p.input, source))?;
        let rendered_digest = digest.render();
        let claims = build_claims(p, args);
        let sig_bytes =
            SignatureFile::sign_with(key.public_key(), digest, length, claims, |msg| {
                key.sign(msg)
            })?
            .encode()?;

        // Self-verify the signed `.pqsig` bytes against a fresh read of the artifact.
        let pins = [key.key_id()];
        let opts = verify_options(p, args, &pins);
        let verify_file = open_regular_file(p.input)?;
        verify_artifact(&sig_bytes, &mut BufReader::new(verify_file), &opts)?;

        let mut vm: BundleVerificationMaterial = base_vm.clone();
        if let (Some(url), Some(ctx)) = (tlog_url, tlog_ctx.as_ref()) {
            let (proof_json, _verified) =
                submit_statement_to_tlog(url, &sig_bytes, args.ca_bundle.as_deref(), ctx)?;
            let proof_val = parse_json(&proof_json)
                .map_err(|e| ToolError::Bundle(format!("invalid tlog proof JSON: {e}")))?;
            vm.tlog_proof = Some(proof_val);
        }

        let bundle = PqBundle::from_signature(sig_bytes, vm);
        write_bundle_atomic(&p.out, &bundle.to_json_string(), args.force)?;

        bundles.push(&p.out);
        match mode.format() {
            OutputFormat::Human => {
                let style = mode.stdout_style();
                out.line(format_args!("{} {}", style.ok("signed"), p.input.display()));
                out.line(format_args!(
                    "  {} {rendered_digest}",
                    style.label("digest")
                ));
                out.line(format_args!(
                    "  {} {}",
                    style.label("key"),
                    style.key_id(&key_id_hex)
                ));
                out.line(format_args!(
                    "  {} {}",
                    style.label("bundle"),
                    p.out.display()
                ));
            }
            OutputFormat::Json => {
                json_entries.push((p.input, p.out.as_path(), rendered_digest));
            }
            OutputFormat::Quiet => {}
        }
    }

    let upload_command = args.tag.as_ref().map(|tag| {
        let mut command = String::from("gh release upload -- ");
        command.push_str(&shell_quote(tag));
        for b in &bundles {
            command.push(' ');
            command.push_str(&shell_quote(&b.to_string_lossy()));
        }
        command
    });

    match mode.format() {
        OutputFormat::Human => {
            if let Some(command) = &upload_command {
                let style = mode.stdout_style();
                out.line(format_args!(
                    "{}\n  {command}",
                    style.dim("Attach the bundles to the release with:")
                ));
            }
            out.finish()?;
        }
        OutputFormat::Quiet => {}
        OutputFormat::Json => {
            let alg = escape(key.alg().id());
            let backend = key.kind().as_str();
            json::write_success_stream("sign", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("profile", profile_name(key.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("backend", backend);
                    obj.field_array("files", |arr| {
                        for (input, bundle_path, digest) in &json_entries {
                            let file_str = input.display().to_string();
                            let bundle_str = bundle_path.display().to_string();
                            arr.object(|item| {
                                item.field_str("file", &file_str);
                                item.field_str("signature", &bundle_str);
                                item.field_str("bundle", &bundle_str);
                                item.field_str("digest", digest);
                            });
                        }
                    });
                    obj.field_opt_str("upload_command", upload_command.as_deref());
                });
            })?;
        }
    }
    Ok(())
}

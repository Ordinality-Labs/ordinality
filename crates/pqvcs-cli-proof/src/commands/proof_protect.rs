//! `ord proof protect`: compose an offline protected v2 proof.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_wire_proofs::change_proof::{
    self, missing_dependencies, MissingDependency, PCC_V2_MAX_BYTES,
};
use pqvcs_wire_proofs::protected_proof::WitnessEvidenceDescriptor;

use super::proof_trust;
use super::RunContext;
use crate::protected_compose::{compose_protected_v2, ProtectedComposeInput};
use crate::CliError;

/// Arguments of `ord proof protect`.
#[derive(Debug)]
pub struct ProofProtectArgs {
    /// Verified canonical v1 proof produced by `ord proof create`.
    pub proof: PathBuf,
    /// Canonical witness evidence descriptor (`witnessevidence/v1`).
    pub descriptor: PathBuf,
    /// Canonical witness/intake reconciliation state.
    pub reconciliation: PathBuf,
    /// Explicit logical evaluation time in milliseconds.
    pub evaluation_time: u64,
    /// Content-addressed evidence object root; repeat for disjoint roots.
    pub object_roots: Vec<PathBuf>,
    /// Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable.
    pub trust_anchors: Vec<PathBuf>,
    /// Optional read-only repository path whose `.ord/signers` directory supplies trust anchors.
    pub repo: Option<PathBuf>,
    /// Output path for the protected v2 proof; must not already exist.
    pub output: PathBuf,
    /// Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    pub witness_trust_anchors: Option<PathBuf>,
    /// Compose non-strict protected evidence when policy permits it.
    pub non_strict_witness: bool,
}

fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, CliError> {
    proof_trust::read_bounded_with_limit_message(
        path,
        PCC_V2_MAX_BYTES as u64,
        what,
        "exceeds the protected proof input byte limit",
    )
}

fn required_protect_objects(v1: &[u8], descriptor: &[u8]) -> BTreeSet<[u8; 48]> {
    let mut required = BTreeSet::new();
    if let Ok(envelope) = change_proof::decode(v1) {
        let missing = missing_dependencies(&envelope, &BTreeSet::new());
        for item in missing {
            if let MissingDependency::Object { object_id, .. } = item
                && let Ok(id) = <[u8; 48]>::try_from(object_id.as_slice())
            {
                required.insert(id);
            }
        }
    }
    if let Ok(descriptor) = WitnessEvidenceDescriptor::decode(descriptor) {
        for object_id in descriptor.required_external_objects() {
            if let Ok(id) = <[u8; 48]>::try_from(object_id.as_slice()) {
                required.insert(id);
            }
        }
    }
    required
}

/// Compose a protected proof without network access or repository mutation.
pub fn protect(args: &ProofProtectArgs, ctx: &RunContext) -> Result<(), CliError> {
    let trust_anchors =
        proof_trust::load_required_trust_anchors(&args.trust_anchors, args.repo.as_deref(), ctx)?;
    let proof_path = ctx.resolve_external(&args.proof);
    let descriptor_path = ctx.resolve_external(&args.descriptor);
    let reconciliation_path = ctx.resolve_external(&args.reconciliation);
    let output_path = ctx.resolve_external(&args.output);
    let object_roots: Vec<PathBuf> = args
        .object_roots
        .iter()
        .map(|root| ctx.resolve_external(root))
        .collect();
    for root in &object_roots {
        super::proof_verify::validate_read_only(root)?;
    }

    let v1 = read_bounded(&proof_path, "source proof")?;
    let descriptor = read_bounded(&descriptor_path, "witness evidence descriptor")?;
    let reconciliation = read_bounded(&reconciliation_path, "reconciliation state")?;
    let required = required_protect_objects(&v1, &descriptor);
    let objects = if object_roots.is_empty() || required.is_empty() {
        BTreeMap::new()
    } else {
        super::proof_verify::resolve_objects_from_roots(&object_roots, &required)?
    };
    let witness_anchors = match &args.witness_trust_anchors {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            Some(super::proof_verify::load_witness_trust_anchors(&resolved)?)
        }
        None => None,
    };
    let protected = compose_protected_v2(
        ProtectedComposeInput {
            v1_proof: &v1,
            witness_descriptor: &descriptor,
            reconciliation: &reconciliation,
            witness_trust_anchors: witness_anchors.as_ref(),
            evaluation_time: args.evaluation_time,
            strict_witness: !args.non_strict_witness,
        },
        &objects,
        &trust_anchors,
    )
    .map_err(CliError::ProofProtect)?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
        .map_err(|source| CliError::Io {
            path: output_path.clone(),
            source,
        })?;
    output
        .write_all(&protected)
        .map_err(|source| CliError::Io {
            path: output_path.clone(),
            source,
        })?;
    output.sync_all().map_err(|source| CliError::Io {
        path: output_path.clone(),
        source,
    })?;
    if ctx.is_json() {
        crate::json::print_success_stream(ctx, "proof protect", |w| {
            w.object(|obj| {
                obj.field_str("output_path", &output_path.to_string_lossy());
                obj.field_u64(
                    "bytes_written",
                    u64::try_from(protected.len()).unwrap_or(u64::MAX),
                );
                obj.field_u64("evaluation_time", args.evaluation_time);
                obj.field_bool("strict_witness", !args.non_strict_witness);
            });
        })?;
    } else {
        ctx.print_human("protected proof written\n")?;
    }
    Ok(())
}

impl clap::Args for ProofProtectArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("proof")
                .required(true)
                .value_name("PROOF")
                .help("Verified canonical v1 proof produced by `ord proof create`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("descriptor")
                .long("descriptor")
                .required(true)
                .value_name("DESCRIPTOR")
                .help("Canonical witness evidence descriptor (`witnessevidence/v1`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("reconciliation")
                .long("reconciliation")
                .required(true)
                .value_name("RECONCILIATION")
                .help("Canonical witness/intake reconciliation state"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("evaluation_time")
                .long("evaluation-time")
                .required(true)
                .value_name("EVALUATION_TIME")
                .help("Explicit logical evaluation time in milliseconds"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("object_roots")
                .long("object-root")
                .value_name("OBJECT_ROOTS")
                .help("Content-addressed evidence object root; repeat for disjoint roots"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("trust_anchors").long("trust-anchors").value_name("PATH").help("Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("repo").long("repo").value_name("PATH").help("Optional read-only repository path whose `.ord/signers` directory supplies trust anchors"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .help("Output path for the protected v2 proof; must not already exist"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("witness_trust_anchors")
                .long("witness-trust-anchors")
                .value_name("PATH")
                .help("Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("non_strict_witness")
                .long("non-strict-witness")
                .help("Compose non-strict protected evidence when policy permits it"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProofProtectArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            proof: pqvcs_cli_runtime::cli_args::take_req(matches, "proof")?,
            descriptor: pqvcs_cli_runtime::cli_args::take_req(matches, "descriptor")?,
            reconciliation: pqvcs_cli_runtime::cli_args::take_req(matches, "reconciliation")?,
            evaluation_time: pqvcs_cli_runtime::cli_args::take_req(matches, "evaluation_time")?,
            object_roots: pqvcs_cli_runtime::cli_args::take_vec(matches, "object_roots")?,
            trust_anchors: pqvcs_cli_runtime::cli_args::take_vec(matches, "trust_anchors")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            output: pqvcs_cli_runtime::cli_args::take_req(matches, "output")?,
            witness_trust_anchors: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "witness_trust_anchors",
            )?,
            non_strict_witness: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "non_strict_witness",
            ),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

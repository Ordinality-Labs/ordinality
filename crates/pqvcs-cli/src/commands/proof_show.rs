//! `ord proof show PATH`: print an explicitly diagnostic view of a proof.

use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire::change_proof::{self, ProofEnvelope, ProofRecord, RecordKind, PCC_MAX_BYTES};

use super::RunContext;
use crate::display::escape;
use crate::json::{self, JsonObject, JsonSink};
use crate::CliError;

/// Create, warrant, verify, protect, or show proof bundles.
#[derive(Debug, Subcommand)]
pub enum ProofCommand {
    /// Create a proof-carrying change from the working copy.
    Create(super::proof_create::ProofCreateArgs),
    /// Issue a device-signed agent change warrant for an active agent run.
    Warrant(super::proof_create::ProofWarrantArgs),
    /// Verify one portable proof bundle offline (with optional local `--repo` or `--object-root` lookups).
    Verify(super::proof_verify::ProofVerifyArgs),
    /// Compose a protected proof from explicit local evidence.
    Protect(super::proof_protect::ProofProtectArgs),
    /// Show IDs and producer-reported evidence without verifying acceptance.
    Show(ShowArgs),
}

/// Arguments of `ord proof show`.
#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Canonical `.ocp` proof bundle to inspect.
    pub path: PathBuf,
    /// Emit the stable JSON diagnostic projection (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
}

/// Runs a proof command.
pub fn proof(command: &ProofCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ProofCommand::Create(args) => super::proof_create::create(args, ctx),
        ProofCommand::Warrant(args) => super::proof_create::warrant(args, ctx),
        ProofCommand::Verify(args) => super::proof_verify::verify(args, ctx),
        ProofCommand::Protect(args) => super::proof_protect::protect(args, ctx),
        ProofCommand::Show(args) => show(args, ctx),
    }
}

fn show(args: &ShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let path = ctx.resolve_external(&args.path);
    let bytes = match regular_file::read_bounded(&path, PCC_MAX_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::ProofShowInvalid(
                "proof bundle exceeds the canonical byte limit".to_owned(),
            ));
        }
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path,
                source: io::Error::from(io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path,
                source: io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
            });
        }
        Err(source) => return Err(CliError::Io { path, source }),
    };
    let envelope = change_proof::decode(&bytes).map_err(|error| {
        CliError::ProofShowInvalid(format!("{} at {}", error.code_str(), error.field))
    })?;
    if args.json {
        json::print_success_stream("proof show", |w| {
            w.object(|obj| write_projection_json(obj, &envelope));
        })
    } else {
        crate::term::print_human(&render(&envelope), ctx.presentation())
    }
}

fn write_hex_field<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    key: &str,
    record: Option<&ProofRecord>,
    id: u64,
) {
    match record.and_then(|record| record.bytes(id)) {
        Some(bytes) => w.field_str(key, &hex::encode(bytes)),
        None => w.field_null(key),
    }
}

fn write_text_field<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    key: &str,
    record: Option<&ProofRecord>,
    id: u64,
) {
    match record.and_then(|record| record.bytes(id)) {
        Some(bytes) => w.field_str(key, &String::from_utf8_lossy(bytes)),
        None => w.field_null(key),
    }
}

fn write_list_text_field<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    key: &str,
    record: Option<&ProofRecord>,
    id: u64,
) {
    match record.and_then(|record| record.bytes_list(id)) {
        Some(items) => w.field_array(key, |arr| {
            for bytes in items {
                arr.str(&String::from_utf8_lossy(bytes));
            }
        }),
        None => w.field_null(key),
    }
}

fn write_bool_field<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    key: &str,
    record: Option<&ProofRecord>,
    id: u64,
) {
    match record.and_then(|record| record.bool(id)) {
        Some(v) => w.field_bool(key, v),
        None => w.field_null(key),
    }
}

fn write_projection_json<S: JsonSink>(w: &mut JsonObject<'_, S>, envelope: &ProofEnvelope) {
    let record = |kind| envelope.record(kind);
    let header = record(RecordKind::Header);
    let repository = record(RecordKind::Repository);
    let proposal = record(RecordKind::Proposal);
    let warrant = record(RecordKind::Warrant);
    let publication = record(RecordKind::Publication);
    let result = record(RecordKind::Result);
    let result_code = result.and_then(|r| r.bytes(2)).unwrap_or_default();
    let result_field = result.and_then(|r| r.bytes(3)).unwrap_or_default();
    let no_refusal = (result_code.is_empty() || result_code == b"OK") && result_field.is_empty();

    w.field_bool("diagnosticOnly", true);
    write_text_field(w, "schema", header, 1);
    w.field_object("ids", |obj| {
        write_hex_field(obj, "bundleId", header, 2);
        obj.field_str("proofDigest", &hex::encode(envelope.transport_digest));
        write_hex_field(obj, "repositoryId", repository, 2);
        write_hex_field(obj, "changeId", proposal, 1);
        write_hex_field(obj, "proposalDigest", proposal, 9);
        write_hex_field(obj, "warrantId", warrant, 3);
    });
    w.field_object("evidenceStatuses", |obj| {
        obj.field_str("repository", "present_unverified");
        obj.field_str("proposal", "present_unverified");
        obj.field_str("policy", "present_unverified");
        obj.field_str("warrant", "present_unverified");
        obj.field_str("authorization", "present_unverified");
        obj.field_str("integration", "present_unverified");
        obj.field_str("durability", "present_unverified");
        obj.field_str("publication", "present_unverified");
    });
    write_text_field(w, "producerStatusClaim", result, 5);
    w.field_object("warrantScope", |obj| {
        write_bool_field(obj, "present", warrant, 1);
        write_list_text_field(obj, "paths", warrant, 13);
    });
    w.field_object("publication", |obj| {
        write_text_field(obj, "kind", publication, 1);
        write_text_field(obj, "targetRef", publication, 2);
        write_hex_field(obj, "beforeGitHead", publication, 3);
        write_hex_field(obj, "afterGitCommit", publication, 4);
        write_hex_field(obj, "gitTree", publication, 5);
        write_hex_field(obj, "ordinalHead", publication, 6);
        write_hex_field(obj, "mappingRecord", publication, 7);
        write_hex_field(obj, "receipt", publication, 8);
        write_bool_field(obj, "reread", publication, 9);
        write_text_field(obj, "producerStatus", publication, 10);
    });
    if no_refusal {
        w.field_null("firstRefusal");
    } else {
        w.field_object("firstRefusal", |obj| {
            obj.field_str("source", "producer_result_record");
            obj.field_str("code", &String::from_utf8_lossy(result_code));
            obj.field_str("field", &String::from_utf8_lossy(result_field));
        });
    }
}

fn hex_display(record: Option<&ProofRecord>, id: u64) -> String {
    record
        .and_then(|record| record.bytes(id))
        .map(hex::encode)
        .unwrap_or_else(|| "(none)".to_owned())
}

fn text_display(record: Option<&ProofRecord>, id: u64) -> String {
    record
        .and_then(|record| record.bytes(id))
        .map(escape)
        .unwrap_or_else(|| "(none)".to_owned())
}

fn bool_display(record: Option<&ProofRecord>, id: u64) -> &'static str {
    match record.and_then(|record| record.bool(id)) {
        Some(true) => "true",
        Some(false) => "false",
        None => "(none)",
    }
}

fn render(envelope: &ProofEnvelope) -> String {
    let record = |kind| envelope.record(kind);
    let header = record(RecordKind::Header);
    let repository = record(RecordKind::Repository);
    let proposal = record(RecordKind::Proposal);
    let warrant = record(RecordKind::Warrant);
    let publication = record(RecordKind::Publication);
    let result = record(RecordKind::Result);

    let result_code = result.and_then(|r| r.bytes(2)).unwrap_or_default();
    let result_field = result.and_then(|r| r.bytes(3)).unwrap_or_default();
    let has_refusal =
        !((result_code.is_empty() || result_code == b"OK") && result_field.is_empty());

    let mut out = String::new();
    let _ = writeln!(
        out,
        "diagnostic proof projection (not a verification result)"
    );
    let _ = writeln!(out, "Schema:                {}", text_display(header, 1));
    let _ = writeln!(out, "Producer status claim: {}", text_display(result, 5));

    let _ = writeln!(out, "\nIDs:");
    let _ = writeln!(out, "  bundle_id:       {}", hex_display(header, 2));
    let _ = writeln!(
        out,
        "  proof_digest:    {}",
        hex::encode(envelope.transport_digest)
    );
    let _ = writeln!(out, "  repository_id:   {}", hex_display(repository, 2));
    let _ = writeln!(out, "  change_id:       {}", hex_display(proposal, 1));
    let _ = writeln!(out, "  proposal_digest: {}", hex_display(proposal, 9));
    let _ = writeln!(out, "  warrant_id:      {}", hex_display(warrant, 3));

    let _ = writeln!(out, "\nEvidence statuses (unverified):");
    for name in [
        "repository",
        "proposal",
        "policy",
        "warrant",
        "authorization",
        "integration",
        "durability",
        "publication",
    ] {
        let _ = writeln!(out, "  {name:<15} present_unverified");
    }

    let _ = writeln!(out, "\nWarrant scope:");
    let _ = writeln!(out, "  present: {}", bool_display(warrant, 1));
    match warrant.and_then(|r| r.bytes_list(13)) {
        Some(items) if !items.is_empty() => {
            let _ = writeln!(out, "  paths:");
            for item in items {
                let _ = writeln!(out, "    - {}", escape(item));
            }
        }
        Some(_) => {
            let _ = writeln!(out, "  paths:   (empty)");
        }
        None => {
            let _ = writeln!(out, "  paths:   (none)");
        }
    }

    let _ = writeln!(out, "\nPublication:");
    let _ = writeln!(out, "  kind:             {}", text_display(publication, 1));
    let _ = writeln!(out, "  target_ref:       {}", text_display(publication, 2));
    let _ = writeln!(out, "  before_git_head:  {}", hex_display(publication, 3));
    let _ = writeln!(out, "  after_git_commit: {}", hex_display(publication, 4));
    let _ = writeln!(out, "  git_tree:         {}", hex_display(publication, 5));
    let _ = writeln!(out, "  ordinal_head:     {}", hex_display(publication, 6));
    let _ = writeln!(out, "  mapping_record:   {}", hex_display(publication, 7));
    let _ = writeln!(out, "  receipt:          {}", hex_display(publication, 8));
    let _ = writeln!(out, "  reread:           {}", bool_display(publication, 9));
    let _ = writeln!(out, "  producer_status:  {}", text_display(publication, 10));

    let _ = writeln!(out, "\nFirst refusal:");
    if has_refusal {
        let _ = writeln!(out, "  source: producer_result_record");
        let _ = writeln!(out, "  code:   {}", escape(result_code));
        let _ = writeln!(out, "  field:  {}", escape(result_field));
    } else {
        let _ = writeln!(out, "  (none)");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire::change_proof::{PccField, PccValue};

    fn record(kind: RecordKind, fields: &[(u64, PccValue)]) -> ProofRecord {
        ProofRecord {
            kind,
            fields: fields
                .iter()
                .map(|(id, value)| PccField {
                    id: *id,
                    value: value.clone(),
                })
                .collect(),
        }
    }

    fn sample() -> ProofEnvelope {
        ProofEnvelope {
            version: pqvcs_wire::change_proof::ProofVersion::V1,
            records: vec![
                record(
                    RecordKind::Header,
                    &[
                        (1, PccValue::Bytes(b"pqvcs/change-proof/v1".to_vec())),
                        (2, PccValue::Bytes(vec![0x11; 48])),
                    ],
                ),
                record(
                    RecordKind::Repository,
                    &[(2, PccValue::Bytes(vec![0x22; 16]))],
                ),
                record(
                    RecordKind::Proposal,
                    &[
                        (1, PccValue::Bytes(vec![0x33; 48])),
                        (3, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                        (9, PccValue::Bytes(vec![0x44; 48])),
                    ],
                ),
                record(
                    RecordKind::Warrant,
                    &[
                        (1, PccValue::Bool(true)),
                        (3, PccValue::Bytes(vec![0x55; 48])),
                        (13, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                    ],
                ),
                record(
                    RecordKind::Publication,
                    &[
                        (1, PccValue::Bytes(b"git-colocation".to_vec())),
                        (2, PccValue::Bytes(b"refs/heads/main".to_vec())),
                        (9, PccValue::Bool(true)),
                        (10, PccValue::Bytes(b"published".to_vec())),
                    ],
                ),
                record(
                    RecordKind::Result,
                    &[
                        (2, PccValue::Bytes(b"ERR_ACW_SCOPE".to_vec())),
                        (3, PccValue::Bytes(b"warrant.paths".to_vec())),
                        (5, PccValue::Bytes(b"producer-status-bytes".to_vec())),
                    ],
                ),
            ],
            transport_digest: [0; 48],
        }
    }

    #[test]
    fn proof_show_human_snapshot_is_diagnostic_and_includes_first_refusal() {
        let rendered = render(&sample());
        let id = |byte: u8, count: usize| hex::encode(vec![byte; count]);
        let proof_digest = hex::encode([0; 48]);
        let expected = format!(
            concat!(
                "diagnostic proof projection (not a verification result)\n",
                "Schema:                pqvcs/change-proof/v1\n",
                "Producer status claim: producer-status-bytes\n",
                "\n",
                "IDs:\n",
                "  bundle_id:       {bundle}\n",
                "  proof_digest:    {proof_digest}\n",
                "  repository_id:   {repository}\n",
                "  change_id:       {change}\n",
                "  proposal_digest: {proposal}\n",
                "  warrant_id:      {warrant}\n",
                "\n",
                "Evidence statuses (unverified):\n",
                "  repository      present_unverified\n",
                "  proposal        present_unverified\n",
                "  policy          present_unverified\n",
                "  warrant         present_unverified\n",
                "  authorization   present_unverified\n",
                "  integration     present_unverified\n",
                "  durability      present_unverified\n",
                "  publication     present_unverified\n",
                "\n",
                "Warrant scope:\n",
                "  present: true\n",
                "  paths:\n",
                "    - src/lib.rs\n",
                "\n",
                "Publication:\n",
                "  kind:             git-colocation\n",
                "  target_ref:       refs/heads/main\n",
                "  before_git_head:  (none)\n",
                "  after_git_commit: (none)\n",
                "  git_tree:         (none)\n",
                "  ordinal_head:     (none)\n",
                "  mapping_record:   (none)\n",
                "  receipt:          (none)\n",
                "  reread:           true\n",
                "  producer_status:  published\n",
                "\n",
                "First refusal:\n",
                "  source: producer_result_record\n",
                "  code:   ERR_ACW_SCOPE\n",
                "  field:  warrant.paths\n",
            ),
            bundle = id(0x11, 48),
            proof_digest = proof_digest,
            repository = id(0x22, 16),
            change = id(0x33, 48),
            proposal = id(0x44, 48),
            warrant = id(0x55, 48),
        );
        assert_eq!(rendered, expected);
        assert!(rendered.contains("ERR_ACW_SCOPE"));
        assert!(rendered.contains("src/lib.rs"));
        assert!(!rendered.contains("\"accepted\""));
    }

    fn render_projection_json(envelope: &ProofEnvelope) -> String {
        let mut w = crate::json::JsonWriter::with_capacity(512);
        w.object(|obj| write_projection_json(obj, envelope));
        w.into_string()
    }

    #[test]
    fn proof_show_json_shape_never_exposes_acceptance_as_verified() {
        let json = render_projection_json(&sample());
        assert!(json.starts_with("{\"diagnosticOnly\":true,"));
        for key in [
            "ids",
            "evidenceStatuses",
            "producerStatusClaim",
            "warrantScope",
            "publication",
            "firstRefusal",
        ] {
            assert!(json.contains(&format!("\"{key}\":")));
        }
        assert!(json.contains("producer_result_record"));
        assert!(!json.contains("\"accepted\""));
    }

    #[test]
    fn proof_show_omits_an_ok_result_from_first_refusal() {
        let mut envelope = sample();
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result.fields.retain(|field| field.id != 2 && field.id != 3);
        result.fields.push(PccField {
            id: 2,
            value: PccValue::Bytes(b"OK".to_vec()),
        });
        result.fields.push(PccField {
            id: 3,
            value: PccValue::Bytes(Vec::new()),
        });
        assert!(render_projection_json(&envelope).ends_with("\"firstRefusal\":null}"));
    }
}

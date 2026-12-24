//! `ord proof show PATH`: print an explicitly diagnostic view of a proof.

use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    self, ProofEnvelope, ProofRecord, RecordKind, PCC_MAX_BYTES,
};

use super::RunContext;
use crate::display::escape;
use crate::json::{self, Json};
use crate::term::Style;
use crate::CliError;

/// Create, warrant, verify, protect, or show proof bundles.
#[derive(Debug, Subcommand)]
pub enum ProofCommand {
    /// Create a proof-carrying change from the working copy.
    Create(super::proof_create::ProofCreateArgs),
    /// Issue a device-signed agent change warrant for an active agent run.
    Warrant(super::proof_create::ProofWarrantArgs),
    /// Verify one portable proof bundle offline (with optional local `--repo` or `--object-root` lookups).
    ///
    /// With `--json`, emits the `pqvcs/proof-verify-result/v1` payload inside the `ordinality.cli.v1` envelope.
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
    let projection = projection_json(&envelope);
    if ctx.json() {
        super::log::print(&json::success("proof show", projection))
    } else {
        let rendered = render_styled(&envelope, ctx.presentation().style());
        super::log::print_paged(&rendered, ctx)
    }
}

fn hex_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes(id))
        .map(|bytes| Json::text(hex::encode(bytes)))
        .unwrap_or(Json::Null)
}

fn text_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes(id))
        .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
        .unwrap_or(Json::Null)
}

fn list_text_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes_list(id))
        .map(|items| {
            Json::Array(
                items
                    .iter()
                    .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
                    .collect(),
            )
        })
        .unwrap_or(Json::Null)
}

fn bool_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bool(id))
        .map(Json::Bool)
        .unwrap_or(Json::Null)
}

fn projection_json(envelope: &ProofEnvelope) -> Json {
    let record = |kind| envelope.record(kind);
    let header = record(RecordKind::Header);
    let repository = record(RecordKind::Repository);
    let proposal = record(RecordKind::Proposal);
    let warrant = record(RecordKind::Warrant);
    let publication = record(RecordKind::Publication);
    let result = record(RecordKind::Result);
    let result_code = result.and_then(|r| r.bytes(2)).unwrap_or_default();
    let result_field = result.and_then(|r| r.bytes(3)).unwrap_or_default();
    let first_refusal =
        if (result_code.is_empty() || result_code == b"OK") && result_field.is_empty() {
            Json::Null
        } else {
            Json::Object(vec![
                ("source", Json::text("producer_result_record")),
                (
                    "code",
                    Json::text(String::from_utf8_lossy(result_code).into_owned()),
                ),
                (
                    "field",
                    Json::text(String::from_utf8_lossy(result_field).into_owned()),
                ),
            ])
        };
    let status = result
        .and_then(|r| r.bytes(5))
        .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
        .unwrap_or(Json::Null);
    Json::Object(vec![
        ("diagnosticOnly", Json::Bool(true)),
        ("schema", text_field(header, 1)),
        (
            "ids",
            Json::Object(vec![
                ("bundleId", hex_field(header, 2)),
                (
                    "proofDigest",
                    Json::text(hex::encode(envelope.transport_digest)),
                ),
                ("repositoryId", hex_field(repository, 2)),
                ("changeId", hex_field(proposal, 1)),
                ("proposalDigest", hex_field(proposal, 9)),
                ("warrantId", hex_field(warrant, 3)),
            ]),
        ),
        (
            "evidenceStatuses",
            Json::Object(vec![
                ("repository", Json::text("present_unverified")),
                ("proposal", Json::text("present_unverified")),
                ("policy", Json::text("present_unverified")),
                ("warrant", Json::text("present_unverified")),
                ("authorization", Json::text("present_unverified")),
                ("integration", Json::text("present_unverified")),
                ("durability", Json::text("present_unverified")),
                ("publication", Json::text("present_unverified")),
            ]),
        ),
        ("producerStatusClaim", status),
        (
            "warrantScope",
            Json::Object(vec![
                ("present", bool_field(warrant, 1)),
                ("paths", list_text_field(warrant, 13)),
            ]),
        ),
        (
            "publication",
            Json::Object(vec![
                ("kind", text_field(publication, 1)),
                ("targetRef", text_field(publication, 2)),
                ("beforeGitHead", hex_field(publication, 3)),
                ("afterGitCommit", hex_field(publication, 4)),
                ("gitTree", hex_field(publication, 5)),
                ("ordinalHead", hex_field(publication, 6)),
                ("mappingRecord", hex_field(publication, 7)),
                ("receipt", hex_field(publication, 8)),
                ("reread", bool_field(publication, 9)),
                ("producerStatus", text_field(publication, 10)),
            ]),
        ),
        ("firstRefusal", first_refusal),
    ])
}

fn hex_display_styled(
    record: Option<&ProofRecord>,
    id: u64,
    style: Style,
    highlight: fn(Style, &str) -> String,
) -> String {
    record
        .and_then(|record| record.bytes(id))
        .map(|bytes| highlight(style, &hex::encode(bytes)))
        .unwrap_or_else(|| style.dim("(none)"))
}

fn text_display_styled(record: Option<&ProofRecord>, id: u64, style: Style) -> String {
    record
        .and_then(|record| record.bytes(id))
        .map(escape)
        .unwrap_or_else(|| style.dim("(none)"))
}

fn bool_display_styled(record: Option<&ProofRecord>, id: u64, style: Style) -> String {
    match record.and_then(|record| record.bool(id)) {
        Some(true) => style.ok("true"),
        Some(false) => style.dim("false"),
        None => style.dim("(none)"),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn render(envelope: &ProofEnvelope) -> String {
    render_styled(envelope, Style::plain())
}

fn render_styled(envelope: &ProofEnvelope, style: Style) -> String {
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
        "{}",
        style.warning("diagnostic proof projection (not a verification result)")
    );
    let _ = writeln!(
        out,
        "{}                {}",
        style.header("Schema:"),
        text_display_styled(header, 1, style),
    );
    let _ = writeln!(
        out,
        "{} {}",
        style.header("Producer status claim:"),
        text_display_styled(result, 5, style),
    );

    let _ = writeln!(out, "\n{}", style.header("IDs:"));
    let _ = writeln!(
        out,
        "  bundle_id:       {}",
        hex_display_styled(header, 2, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  proof_digest:    {}",
        style.revision_id_unique(&hex::encode(envelope.transport_digest)),
    );
    let _ = writeln!(
        out,
        "  repository_id:   {}",
        hex_display_styled(repository, 2, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  change_id:       {}",
        hex_display_styled(proposal, 1, style, Style::change_id_unique),
    );
    let _ = writeln!(
        out,
        "  proposal_digest: {}",
        hex_display_styled(proposal, 9, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  warrant_id:      {}",
        hex_display_styled(warrant, 3, style, Style::revision_id_unique),
    );

    let _ = writeln!(out, "\n{}", style.header("Evidence statuses (unverified):"));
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
        let _ = writeln!(out, "  {name:<15} {}", style.warning("present_unverified"));
    }

    let _ = writeln!(out, "\n{}", style.header("Warrant scope:"));
    let _ = writeln!(out, "  present: {}", bool_display_styled(warrant, 1, style));
    match warrant.and_then(|r| r.bytes_list(13)) {
        Some(items) if !items.is_empty() => {
            let _ = writeln!(out, "  paths:");
            for item in items {
                let _ = writeln!(out, "    - {}", style.path(&escape(item)));
            }
        }
        Some(_) => {
            let _ = writeln!(out, "  paths:   {}", style.dim("(empty)"));
        }
        None => {
            let _ = writeln!(out, "  paths:   {}", style.dim("(none)"));
        }
    }

    let _ = writeln!(out, "\n{}", style.header("Publication:"));
    let _ = writeln!(
        out,
        "  kind:             {}",
        text_display_styled(publication, 1, style),
    );
    let target_ref = publication
        .and_then(|record| record.bytes(2))
        .map(|bytes| style.branch_badge(&escape(bytes)))
        .unwrap_or_else(|| style.dim("(none)"));
    let _ = writeln!(out, "  target_ref:       {target_ref}");
    let _ = writeln!(
        out,
        "  before_git_head:  {}",
        hex_display_styled(publication, 3, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  after_git_commit: {}",
        hex_display_styled(publication, 4, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  git_tree:         {}",
        hex_display_styled(publication, 5, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  ordinal_head:     {}",
        hex_display_styled(publication, 6, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  mapping_record:   {}",
        hex_display_styled(publication, 7, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  receipt:          {}",
        hex_display_styled(publication, 8, style, Style::revision_id_unique),
    );
    let _ = writeln!(
        out,
        "  reread:           {}",
        bool_display_styled(publication, 9, style),
    );
    let _ = writeln!(
        out,
        "  producer_status:  {}",
        text_display_styled(publication, 10, style),
    );

    let _ = writeln!(out, "\n{}", style.header("First refusal:"));
    if has_refusal {
        let _ = writeln!(out, "  source: {}", style.dim("producer_result_record"));
        let _ = writeln!(out, "  code:   {}", style.conflict(&escape(result_code)));
        let _ = writeln!(out, "  field:  {}", style.conflict(&escape(result_field)));
    } else {
        let _ = writeln!(out, "  {}", style.dim("(none)"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire_proofs::change_proof::{PccField, PccValue};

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
            version: pqvcs_wire_proofs::change_proof::ProofVersion::V1,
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
        assert!(!rendered.contains('\x1b'));
    }

    #[test]
    fn proof_show_render_styled_emits_ansi_and_preserves_plain_parity() {
        let env = sample();
        let plain = render_styled(&env, Style::plain());
        assert_eq!(plain, render(&env));
        assert!(!plain.contains('\x1b'));

        let colored = render_styled(&env, Style::colored());
        assert!(colored.contains("\x1b[1;33mdiagnostic proof projection"));
        assert!(colored.contains("\x1b[1mIDs:\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mpresent_unverified\x1b[0m"));
        assert!(colored.contains("\x1b[35msrc/lib.rs\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mERR_ACW_SCOPE\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mwarrant.paths\x1b[0m"));
    }

    #[test]
    fn proof_show_json_shape_never_exposes_acceptance_as_verified() {
        let json = projection_json(&sample()).render();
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
        assert!(projection_json(&envelope)
            .render()
            .ends_with("\"firstRefusal\":null}"));
    }
}

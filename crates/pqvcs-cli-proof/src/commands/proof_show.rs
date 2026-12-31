//! `ord proof show PATH`: print an explicitly diagnostic view of a proof.

use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    self, ProofEnvelope, ProofRecord, RecordKind, PCC_MAX_BYTES,
};

use super::RunContext;
use crate::display::escape;
use crate::json::{self, JsonObject, JsonSink};
use crate::term::Style;
use crate::CliError;

/// Create, warrant, verify, protect, or show proof bundles.
#[derive(Debug)]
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
#[derive(Debug)]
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
    if ctx.is_json() {
        json::print_success_stream(ctx, "proof show", |w| {
            w.object(|obj| write_projection_json(obj, &envelope));
        })
    } else {
        let rendered = render_styled(&envelope, ctx.presentation().style());
        super::log::print_paged(&rendered, ctx)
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

    w.field_bool("diagnostic_only", true);
    write_text_field(w, "schema", header, 1);
    w.field_object("ids", |obj| {
        write_hex_field(obj, "bundle_id", header, 2);
        obj.field_str("proof_digest", &hex::encode(envelope.transport_digest));
        write_hex_field(obj, "repository_id", repository, 2);
        write_hex_field(obj, "change_id", proposal, 1);
        write_hex_field(obj, "proposal_digest", proposal, 9);
        write_hex_field(obj, "warrant_id", warrant, 3);
    });
    w.field_object("evidence_statuses", |obj| {
        obj.field_str("repository", "present_unverified");
        obj.field_str("proposal", "present_unverified");
        obj.field_str("policy", "present_unverified");
        obj.field_str("warrant", "present_unverified");
        obj.field_str("authorization", "present_unverified");
        obj.field_str("integration", "present_unverified");
        obj.field_str("durability", "present_unverified");
        obj.field_str("publication", "present_unverified");
    });
    write_text_field(w, "producer_status_claim", result, 5);
    w.field_object("warrant_scope", |obj| {
        write_bool_field(obj, "present", warrant, 1);
        write_list_text_field(obj, "paths", warrant, 13);
    });
    w.field_object("publication", |obj| {
        write_text_field(obj, "kind", publication, 1);
        write_text_field(obj, "target_ref", publication, 2);
        write_hex_field(obj, "before_git_head", publication, 3);
        write_hex_field(obj, "after_git_commit", publication, 4);
        write_hex_field(obj, "git_tree", publication, 5);
        write_hex_field(obj, "ordinal_head", publication, 6);
        write_hex_field(obj, "mapping_record", publication, 7);
        write_hex_field(obj, "receipt", publication, 8);
        write_bool_field(obj, "reread", publication, 9);
        write_text_field(obj, "producer_status", publication, 10);
    });
    if no_refusal {
        w.field_null("first_refusal");
    } else {
        w.field_object("first_refusal", |obj| {
            obj.field_str("source", "producer_result_record");
            obj.field_str("code", &String::from_utf8_lossy(result_code));
            obj.field_str("field", &String::from_utf8_lossy(result_field));
        });
    }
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

impl clap::Subcommand for ProofCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(
            <super::proof_create::ProofCreateArgs as clap::Args>::augment_args(
                clap::Command::new("create")
                    .about("Create a proof-carrying change from the working copy"),
            ),
        );
        cmd = cmd.subcommand(
            <super::proof_create::ProofWarrantArgs as clap::Args>::augment_args(
                clap::Command::new("warrant")
                    .about("Issue a device-signed agent change warrant for an active agent run"),
            ),
        );
        cmd = cmd.subcommand(<super::proof_verify::ProofVerifyArgs as clap::Args>::augment_args(clap::Command::new("verify").about("Verify one portable proof bundle offline (with optional local `--repo` or `--object-root` lookups)")));
        cmd = cmd.subcommand(
            <super::proof_protect::ProofProtectArgs as clap::Args>::augment_args(
                clap::Command::new("protect")
                    .about("Compose a protected proof from explicit local evidence"),
            ),
        );
        cmd = cmd.subcommand(<ShowArgs as clap::Args>::augment_args(
            clap::Command::new("show")
                .about("Show IDs and producer-reported evidence without verifying acceptance"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "create" | "warrant" | "verify" | "protect" | "show")
    }
}

impl clap::FromArgMatches for ProofCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "create" => Ok(Self::Create(<super::proof_create::ProofCreateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?)),
            "warrant" => Ok(Self::Warrant(<super::proof_create::ProofWarrantArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?)),
            "verify" => Ok(Self::Verify(<super::proof_verify::ProofVerifyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?)),
            "protect" => Ok(Self::Protect(<super::proof_protect::ProofProtectArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?)),
            "show" => Ok(Self::Show(<ShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?)),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Canonical `.ocp` proof bundle to inspect"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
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
        let rendered = render_styled(&sample(), Style::plain());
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
        assert!(plain.contains("diagnostic proof projection (not a verification result)"));
        assert!(!plain.contains('\x1b'));

        let colored = render_styled(&env, Style::colored());
        assert!(colored.contains("\x1b[1;33mdiagnostic proof projection"));
        assert!(colored.contains("\x1b[1mIDs:\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mpresent_unverified\x1b[0m"));
        assert!(colored.contains("\x1b[35msrc/lib.rs\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mERR_ACW_SCOPE\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mwarrant.paths\x1b[0m"));
    }

    fn render_projection_json(envelope: &ProofEnvelope) -> String {
        let mut w = crate::json::JsonWriter::with_capacity(512);
        w.object(|obj| write_projection_json(obj, envelope));
        w.into_string()
    }

    #[test]
    fn proof_show_json_shape_never_exposes_acceptance_as_verified() {
        let json = render_projection_json(&sample());
        assert!(json.starts_with("{\"diagnostic_only\":true,"));
        for key in [
            "ids",
            "evidence_statuses",
            "producer_status_claim",
            "warrant_scope",
            "publication",
            "first_refusal",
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
        assert!(render_projection_json(&envelope).ends_with("\"first_refusal\":null}"));
    }
}

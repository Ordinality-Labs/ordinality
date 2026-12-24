//! Clap argument types and value parsers for `ord hosted`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedGrant, TransferKind};

use super::{hosted_error, names, ALL_EVIDENCE, ALL_GRANTS, ALL_TRANSFERS};
use crate::error::CliError;

/// Local-only enrollment pin, signed policy, and sync-gate management.
///
/// These subcommands manage local pins and policy state and never contact a remote host.
#[derive(Debug, Subcommand)]
pub(crate) enum HostedCommand {
    /// Preview the exact enrollment scope and pin digest without writing anything.
    Preview(PreviewArgs),
    /// Install the previewed pin after repeating its digest.
    Enroll(EnrollArgs),
    /// Remove the local enrollment pin while keeping local proofs and staged policies.
    Unenroll(UnenrollArgs),
    /// Show the installed enrollment pin and sync state.
    Status(StatusArgs),
    /// Validate and install a trusted policy publisher public key into `.ord/signers/`.
    TrustPublisher(TrustPublisherArgs),
    /// Verify and activate a signed policy release from a local file.
    PolicyImport(PolicyImportArgs),
    /// Disable the offline local transfer gate without contacting a host or changing policy or local proofs.
    DisableSync,
    /// Re-enable the offline local transfer gate for the pinned enrollment without contacting a host.
    EnableSync,
}

/// Arguments for `ord hosted preview`.
#[derive(Debug, Args)]
pub(crate) struct PreviewArgs {
    /// Exact enrollment parameters.
    #[command(flatten)]
    pub enrollment: EnrollmentArgs,
    /// Optional path to write the canonical `EnrollmentPreview` artifact.
    #[arg(
        short = 'o',
        long = "output",
        visible_alias = "out",
        value_name = "PATH"
    )]
    pub out: Option<PathBuf>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted enroll`.
#[derive(Debug, Args)]
pub(crate) struct EnrollArgs {
    /// Path to a canonical preview file written by `ord hosted preview --out`.
    #[arg(long)]
    pub from_preview: Option<PathBuf>,
    /// Exact inline enrollment parameters (mutually exclusive with `--from-preview`).
    #[command(flatten)]
    pub enrollment: OptionalEnrollmentArgs,
    /// Hexadecimal digest printed by `ord hosted preview`.
    #[arg(long, value_parser = parse_hex48)]
    pub approve_digest: [u8; 48],
    /// Replace an existing different enrollment pin after verifying `--approve-digest`.
    #[arg(long)]
    pub replace: bool,
}

/// Arguments for `ord hosted unenroll`.
#[derive(Debug, Args)]
pub(crate) struct UnenrollArgs {
    /// Confirm removal of the local enrollment pin without repeating its digest.
    #[arg(
        short = 'y',
        long,
        conflicts_with = "confirm_digest",
        required_unless_present = "confirm_digest"
    )]
    pub yes: bool,
    /// Confirm removal by repeating the pinned preview digest (hexadecimal).
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "yes",
        required_unless_present = "yes"
    )]
    pub confirm_digest: Option<[u8; 48]>,
}

/// Arguments for `ord hosted status`.
#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted trust-publisher`.
#[derive(Debug, Args)]
pub(crate) struct TrustPublisherArgs {
    /// Path to a `pqvcs/publickey/v1` publisher public key file.
    pub key_file: PathBuf,
}

/// Arguments for `ord hosted policy-import`.
#[derive(Debug, Args)]
pub(crate) struct PolicyImportArgs {
    /// Path to a `pqvcs/storedrecord/v1` signed hosted policy release.
    pub release: PathBuf,
    /// Verify signature, chain, and rule delta preview without staging or activating.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Complete enrollment input. Repository identity is read from `.ord/config`;
/// every hosted identity and opt-in remains explicit on the command line.
#[derive(Debug, Args)]
pub(crate) struct EnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub team: [u8; 16],
    /// Hexadecimal 16-byte authority journal identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub authority_journal: [u8; 16],
    /// Hexadecimal 16-byte target log or ref identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub target_log: [u8; 16],
    /// Exact branch or target-log name bytes pinned for policy activation.
    #[arg(long)]
    pub target: String,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    #[arg(long, value_parser = parse_hex48)]
    pub trusted_policy_publisher: [u8; 48],
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    #[arg(long, value_parser = parse_hex48)]
    pub witness_roster_digest: [u8; 48],
    /// Independent grant to request; repeat for each grant.
    #[arg(long = "grant", value_parser = parse_grant, required = true)]
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    #[arg(long = "transfer", value_parser = parse_transfer, required = true)]
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    #[arg(long = "evidence", value_parser = parse_evidence, required = true)]
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    #[arg(long)]
    pub retention_ms: u64,
    /// Post-cancellation export window in logical milliseconds.
    #[arg(long)]
    pub cancellation_export_ms: u64,
}

/// Optional inline enrollment input for `ord hosted enroll`, mutually exclusive
/// with `--from-preview`.
#[derive(Debug, Args)]
pub(crate) struct OptionalEnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub team: Option<[u8; 16]>,
    /// Hexadecimal 16-byte authority journal identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub authority_journal: Option<[u8; 16]>,
    /// Hexadecimal 16-byte target log or ref identifier.
    #[arg(
        long,
        value_parser = parse_hex16,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub target_log: Option<[u8; 16]>,
    /// Exact branch or target-log name bytes pinned for policy activation.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub target: Option<String>,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub trusted_policy_publisher: Option<[u8; 48]>,
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    #[arg(
        long,
        value_parser = parse_hex48,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub witness_roster_digest: Option<[u8; 48]>,
    /// Independent grant to request; repeat for each grant.
    #[arg(
        long = "grant",
        value_parser = parse_grant,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    #[arg(
        long = "transfer",
        value_parser = parse_transfer,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    #[arg(
        long = "evidence",
        value_parser = parse_evidence,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub retention_ms: Option<u64>,
    /// Post-cancellation export window in logical milliseconds.
    #[arg(
        long,
        conflicts_with = "from_preview",
        required_unless_present = "from_preview"
    )]
    pub cancellation_export_ms: Option<u64>,
}

impl OptionalEnrollmentArgs {
    pub(super) fn to_enrollment_args(&self) -> Result<EnrollmentArgs, CliError> {
        let missing = || hosted_error("missing required enrollment parameters");
        Ok(EnrollmentArgs {
            team: self.team.ok_or_else(missing)?,
            authority_journal: self.authority_journal.ok_or_else(missing)?,
            target_log: self.target_log.ok_or_else(missing)?,
            target: self.target.clone().ok_or_else(missing)?,
            trusted_policy_publisher: self.trusted_policy_publisher.ok_or_else(missing)?,
            witness_roster_digest: self.witness_roster_digest.ok_or_else(missing)?,
            grants: self.grants.clone(),
            transfers: self.transfers.clone(),
            evidence: self.evidence.clone(),
            retention_ms: self.retention_ms.ok_or_else(missing)?,
            cancellation_export_ms: self.cancellation_export_ms.ok_or_else(missing)?,
        })
    }
}

fn parse_grant(text: &str) -> Result<HostedGrant, String> {
    HostedGrant::parse(text).ok_or_else(|| {
        format!(
            "unknown hosted grant {text}; valid values: {}",
            names(ALL_GRANTS.iter().copied(), HostedGrant::name)
        )
    })
}

fn parse_transfer(text: &str) -> Result<TransferKind, String> {
    TransferKind::parse(text).ok_or_else(|| {
        format!(
            "unknown transfer choice {text}; valid values: {}",
            names(ALL_TRANSFERS.iter().copied(), TransferKind::name)
        )
    })
}

fn parse_evidence(text: &str) -> Result<EvidenceClass, String> {
    EvidenceClass::parse(text).ok_or_else(|| {
        format!(
            "unknown evidence class {text}; valid values: {}",
            names(ALL_EVIDENCE.iter().copied(), EvidenceClass::name)
        )
    })
}

fn parse_hex16(text: &str) -> Result<[u8; 16], String> {
    parse_hex(text)
}

fn parse_hex48(text: &str) -> Result<[u8; 48], String> {
    parse_hex(text)
}

fn parse_hex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    if hex::decode_to_slice(text, &mut out).is_err() {
        return Err(format!(
            "expected {N} hexadecimal bytes ({} hex characters)",
            N.saturating_mul(2)
        ));
    }
    Ok(out)
}

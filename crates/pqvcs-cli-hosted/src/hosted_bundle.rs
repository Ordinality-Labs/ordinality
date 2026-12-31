//! Signed enrollment bundle loading, verification, and transport profile persistence
//! for `ord hosted preview` and `ord hosted enroll`.

use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::keys::SigAlgorithm;
use pqvcs_kernel::crypto::{verify_signature, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire::hosted_bundle::{
    HostedBundleError, SignedEnrollmentBundle, MAX_BUNDLE_CERT_BYTES, MAX_BUNDLE_TEXT_BYTES,
};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedGrant, TransferKind};

use super::hosted::{
    hosted_error, parse_evidence, parse_grant, parse_hex16, parse_hex48, parse_transfer,
    read_bounded, write_atomic, EnrollmentArgs, TRANSPORT_PROFILE_FILE,
};
use super::RunContext;
use crate::error::CliError;
use crate::repo::Repo;

const TRANSPORT_PROFILE_SCHEMA: &str = "pqvcs/hosted-transport-profile/v1";

/// Optional inline enrollment input for `ord hosted preview`, mutually exclusive
/// with `--from-bundle`.
#[derive(Debug)]
pub(crate) struct OptionalPreviewEnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    pub team: Option<[u8; 16]>,
    /// Hexadecimal 16-byte authority journal identifier.
    pub authority_journal: Option<[u8; 16]>,
    /// Hexadecimal 16-byte target log or ref identifier.
    pub target_log: Option<[u8; 16]>,
    /// Exact branch or target-log name bytes pinned for policy activation.
    pub target: Option<String>,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    pub trusted_policy_publisher: Option<[u8; 48]>,
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    pub witness_roster_digest: Option<[u8; 48]>,
    /// Independent grant to request; repeat for each grant.
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    pub retention_ms: Option<u64>,
    /// Post-cancellation export window in logical milliseconds.
    pub cancellation_export_ms: Option<u64>,
}

impl OptionalPreviewEnrollmentArgs {
    pub(crate) fn to_enrollment_args(&self) -> Result<EnrollmentArgs, CliError> {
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

/// Optional inline enrollment input for `ord hosted enroll`, mutually exclusive
/// with `--from-preview` and `--from-bundle`.
#[derive(Debug)]
pub(crate) struct OptionalEnrollmentArgs {
    /// Hexadecimal 16-byte hosted team identifier.
    pub team: Option<[u8; 16]>,
    /// Hexadecimal 16-byte authority journal identifier.
    pub authority_journal: Option<[u8; 16]>,
    /// Hexadecimal 16-byte target log or ref identifier.
    pub target_log: Option<[u8; 16]>,
    /// Exact branch or target-log name bytes pinned for policy activation.
    pub target: Option<String>,
    /// Hexadecimal 48-byte trusted policy publisher key identifier.
    pub trusted_policy_publisher: Option<[u8; 48]>,
    /// Hexadecimal 48-byte policy-pinned witness roster digest.
    pub witness_roster_digest: Option<[u8; 48]>,
    /// Independent grant to request; repeat for each grant.
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    pub retention_ms: Option<u64>,
    /// Post-cancellation export window in logical milliseconds.
    pub cancellation_export_ms: Option<u64>,
}

impl OptionalEnrollmentArgs {
    pub(crate) fn to_enrollment_args(&self) -> Result<EnrollmentArgs, CliError> {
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

pub(crate) fn load_and_verify_bundle(
    source: &str,
    bundle_ca: Option<&PathBuf>,
    ctx: &RunContext,
) -> Result<(SignedEnrollmentBundle, PublicKeyFile), CliError> {
    let raw = if source.starts_with("https://") {
        fetch_bundle_over_https(source, bundle_ca, ctx)?
    } else if source.starts_with("http://") {
        return Err(hosted_error(
            "plaintext http:// enrollment bundles are refused; use https:// or a local file",
        ));
    } else {
        let path = ctx.resolve_external(Path::new(source));
        let limit = u64::try_from(MAX_BUNDLE_TEXT_BYTES)
            .map_err(|_| hosted_error("bundle size limit overflow"))?;
        read_bounded(&path, limit)?
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| hosted_error("enrollment bundle is not valid UTF-8"))?;
    let bundle =
        SignedEnrollmentBundle::decode_text(text).map_err(|error: HostedBundleError| {
            hosted_error(&format!("invalid enrollment bundle: {error}"))
        })?;
    let key_file =
        PublicKeyFile::decode(&bundle.payload.publisher_public_key).map_err(|error| {
            hosted_error(&format!(
                "invalid publisher public key in enrollment bundle: {error}"
            ))
        })?;
    if key_file.key.key_id().as_bytes() != &bundle.payload.trusted_policy_publisher {
        return Err(hosted_error(
            "enrollment bundle publisher public key does not match trusted_policy_publisher",
        ));
    }
    let alg = SigAlgorithm::from_id(&bundle.signature_algorithm)
        .ok_or_else(|| hosted_error("unsupported signature algorithm in enrollment bundle"))?;
    if alg != key_file.key.alg() {
        return Err(hosted_error(
            "enrollment bundle signature algorithm does not match publisher key",
        ));
    }
    let canonical = bundle.payload.canonical_bytes().map_err(|error| {
        hosted_error(&format!("cannot canonicalize enrollment bundle: {error}"))
    })?;
    let sig = Signature::new(alg, bundle.signature.clone());
    verify_signature(&key_file.key, &canonical, &sig).map_err(|error| {
        hosted_error(&format!(
            "enrollment bundle signature verification failed: {error}"
        ))
    })?;
    Ok((bundle, key_file))
}

#[cfg(feature = "hosted-client")]
fn fetch_bundle_over_https(
    url: &str,
    bundle_ca: Option<&PathBuf>,
    ctx: &RunContext,
) -> Result<Vec<u8>, CliError> {
    let ca_bytes = match bundle_ca {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            let limit = u64::try_from(MAX_BUNDLE_CERT_BYTES)
                .map_err(|_| hosted_error("CA certificate size limit overflow"))?;
            Some(read_bounded(&resolved, limit)?)
        }
        None => None,
    };
    pqvcs_hosted_client::fetch_https_bundle(
        url,
        ca_bytes.as_deref(),
        std::time::Duration::from_secs(15),
        MAX_BUNDLE_TEXT_BYTES,
    )
    .map_err(|error| hosted_error(&format!("HTTPS enrollment bundle fetch failed: {error}")))
}

#[cfg(not(feature = "hosted-client"))]
fn fetch_bundle_over_https(
    _url: &str,
    _bundle_ca: Option<&PathBuf>,
    _ctx: &RunContext,
) -> Result<Vec<u8>, CliError> {
    let _ = MAX_BUNDLE_CERT_BYTES;
    Err(hosted_error(
        "HTTPS enrollment bundle fetch is not enabled in default offline builds; download the bundle locally and pass a local file path to --from-bundle, or rebuild ord with --features hosted-client",
    ))
}

pub(crate) fn write_transport_profile(
    repo: &Repo,
    bundle: &SignedEnrollmentBundle,
    credentials_path: Option<&PathBuf>,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let mut out = String::new();
    out.push_str("schema = ");
    out.push_str(TRANSPORT_PROFILE_SCHEMA);
    out.push('\n');
    out.push_str("endpoint = ");
    out.push_str(&bundle.payload.endpoint);
    out.push('\n');
    out.push_str("service_identity = ");
    out.push_str(&bundle.payload.service_identity);
    out.push('\n');
    out.push_str("ca_cert_der_hex = ");
    out.push_str(&hex::encode(&bundle.payload.ca_cert_der));
    out.push('\n');
    out.push_str("service_leaf_digest = ");
    out.push_str(&hex::encode(bundle.payload.service_leaf_digest));
    out.push('\n');
    if let Some(creds) = credentials_path {
        let resolved = ctx.resolve_external(creds);
        let text = resolved
            .to_str()
            .ok_or_else(|| hosted_error("client credentials path is not valid UTF-8"))?;
        out.push_str("credentials_path = ");
        out.push_str(text);
        out.push('\n');
    }
    write_atomic(&repo.dir().join(TRANSPORT_PROFILE_FILE), out.as_bytes())
}

impl clap::Args for OptionalPreviewEnrollmentArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            clap::Arg::new("team")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("team")
                .value_name("TEAM")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Hexadecimal 16-byte hosted team identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("authority_journal")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("authority-journal")
                .value_name("AUTHORITY_JOURNAL")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Hexadecimal 16-byte authority journal identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("target_log")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("target-log")
                .value_name("TARGET_LOG")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Hexadecimal 16-byte target log or ref identifier"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("target")
                .long("target")
                .value_name("TARGET")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Exact branch or target-log name bytes pinned for policy activation"),
        );
        cmd = cmd.arg(
            clap::Arg::new("trusted_policy_publisher")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("trusted-policy-publisher")
                .value_name("TRUSTED_POLICY_PUBLISHER")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Hexadecimal 48-byte trusted policy publisher key identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("witness_roster_digest")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("witness-roster-digest")
                .value_name("WITNESS_ROSTER_DIGEST")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Hexadecimal 48-byte policy-pinned witness roster digest"),
        );
        cmd = cmd.arg(
            clap::Arg::new("grants")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_grant))
                .long("grant")
                .value_name("GRANTS")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Independent grant to request; repeat for each grant"),
        );
        cmd = cmd.arg(
            clap::Arg::new("transfers")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_transfer))
                .long("transfer")
                .value_name("TRANSFERS")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Transfer class to opt in; repeat for each independent choice"),
        );
        cmd = cmd.arg(
            clap::Arg::new("evidence")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_evidence))
                .long("evidence")
                .value_name("EVIDENCE")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Evidence class approved for transfer; repeat for each class"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("retention_ms")
                .long("retention-ms")
                .value_name("RETENTION_MS")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Evidence retention term in logical milliseconds"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("cancellation_export_ms")
                .long("cancellation-export-ms")
                .value_name("CANCELLATION_EXPORT_MS")
                .conflicts_with("from_bundle")
                .required_unless_present("from_bundle")
                .help("Post-cancellation export window in logical milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OptionalPreviewEnrollmentArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            team: pqvcs_cli_runtime::cli_args::take_opt(matches, "team")?,
            authority_journal: pqvcs_cli_runtime::cli_args::take_opt(matches, "authority_journal")?,
            target_log: pqvcs_cli_runtime::cli_args::take_opt(matches, "target_log")?,
            target: pqvcs_cli_runtime::cli_args::take_opt(matches, "target")?,
            trusted_policy_publisher: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "trusted_policy_publisher",
            )?,
            witness_roster_digest: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "witness_roster_digest",
            )?,
            grants: pqvcs_cli_runtime::cli_args::take_vec(matches, "grants")?,
            transfers: pqvcs_cli_runtime::cli_args::take_vec(matches, "transfers")?,
            evidence: pqvcs_cli_runtime::cli_args::take_vec(matches, "evidence")?,
            retention_ms: pqvcs_cli_runtime::cli_args::take_opt(matches, "retention_ms")?,
            cancellation_export_ms: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "cancellation_export_ms",
            )?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OptionalEnrollmentArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            clap::Arg::new("team")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("team")
                .value_name("TEAM")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Hexadecimal 16-byte hosted team identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("authority_journal")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("authority-journal")
                .value_name("AUTHORITY_JOURNAL")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Hexadecimal 16-byte authority journal identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("target_log")
                .value_parser(clap::builder::ValueParser::new(parse_hex16))
                .long("target-log")
                .value_name("TARGET_LOG")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Hexadecimal 16-byte target log or ref identifier"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("target")
                .long("target")
                .value_name("TARGET")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Exact branch or target-log name bytes pinned for policy activation"),
        );
        cmd = cmd.arg(
            clap::Arg::new("trusted_policy_publisher")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("trusted-policy-publisher")
                .value_name("TRUSTED_POLICY_PUBLISHER")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Hexadecimal 48-byte trusted policy publisher key identifier"),
        );
        cmd = cmd.arg(
            clap::Arg::new("witness_roster_digest")
                .value_parser(clap::builder::ValueParser::new(parse_hex48))
                .long("witness-roster-digest")
                .value_name("WITNESS_ROSTER_DIGEST")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Hexadecimal 48-byte policy-pinned witness roster digest"),
        );
        cmd = cmd.arg(
            clap::Arg::new("grants")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_grant))
                .long("grant")
                .value_name("GRANTS")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Independent grant to request; repeat for each grant"),
        );
        cmd = cmd.arg(
            clap::Arg::new("transfers")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_transfer))
                .long("transfer")
                .value_name("TRANSFERS")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Transfer class to opt in; repeat for each independent choice"),
        );
        cmd = cmd.arg(
            clap::Arg::new("evidence")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_evidence))
                .long("evidence")
                .value_name("EVIDENCE")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Evidence class approved for transfer; repeat for each class"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("retention_ms")
                .long("retention-ms")
                .value_name("RETENTION_MS")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Evidence retention term in logical milliseconds"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("cancellation_export_ms")
                .long("cancellation-export-ms")
                .value_name("CANCELLATION_EXPORT_MS")
                .conflicts_with_all(["from_preview", "from_bundle"])
                .required_unless_present_any(["from_preview", "from_bundle"])
                .help("Post-cancellation export window in logical milliseconds"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OptionalEnrollmentArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            team: pqvcs_cli_runtime::cli_args::take_opt(matches, "team")?,
            authority_journal: pqvcs_cli_runtime::cli_args::take_opt(matches, "authority_journal")?,
            target_log: pqvcs_cli_runtime::cli_args::take_opt(matches, "target_log")?,
            target: pqvcs_cli_runtime::cli_args::take_opt(matches, "target")?,
            trusted_policy_publisher: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "trusted_policy_publisher",
            )?,
            witness_roster_digest: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "witness_roster_digest",
            )?,
            grants: pqvcs_cli_runtime::cli_args::take_vec(matches, "grants")?,
            transfers: pqvcs_cli_runtime::cli_args::take_vec(matches, "transfers")?,
            evidence: pqvcs_cli_runtime::cli_args::take_vec(matches, "evidence")?,
            retention_ms: pqvcs_cli_runtime::cli_args::take_opt(matches, "retention_ms")?,
            cancellation_export_ms: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "cancellation_export_ms",
            )?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

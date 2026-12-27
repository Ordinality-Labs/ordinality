//! Opt-in online subcommands for `ord hosted` (`policy-pull`, `proof-push`, `sync-status`).
//!
//! Every network call routes through [`HostedClient::exchange_permitted`] so the
//! local sync gate (`disable-sync` / transfer choices) fails locally with
//! `SyncDisabled` before any socket or TLS handshake is attempted.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use pqvcs_hosted_client::{ClientCredentials, ClientTransportProfile, HostedClient};
use pqvcs_hosted_net::{HostedRequest, HostedScope as WireScope, TransportError};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, StoredRecord};
use pqvcs_wire::hosted_enrollment::{EvidenceClass, LocalEnrollmentPin, TransferKind};
use pqvcs_wire::rec_codec::{put_b, put_n, put_u64};
use pqvcs_wire_proofs::change_proof;

use super::hosted::{
    hosted_error, read_bounded, read_pin, verify_and_activate_policy_bytes, TRANSPORT_PROFILE_FILE,
};
use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::Repo;
use pqvcs_cli_runtime::term::ProgressReporter;

const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MAX_TRANSPORT_FILE_BYTES: u64 = 65_536;
const MAX_CREDENTIALS_FILE_BYTES: u64 = 65_536;
const MAX_PROOF_PUSH_BYTES: u64 = 900_000;
const ARCHIVE_OBJECT_KIND_PROOF: u64 = 1;

/// Arguments for `ord hosted policy-pull`.
#[derive(Debug, Args)]
pub struct PolicyPullArgs {
    /// Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file.
    #[arg(long)]
    pub credentials: Option<PathBuf>,
    /// Network timeout in milliseconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,
    /// Verify the pulled policy release without staging or activating it locally.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments for `ord hosted proof-push`.
#[derive(Debug, Args)]
pub struct ProofPushArgs {
    /// Path to the `.ocp` change proof bundle to push for evidence retention.
    pub proof: PathBuf,
    /// Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file.
    #[arg(long)]
    pub credentials: Option<PathBuf>,
    /// Network timeout in milliseconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,
}

/// Arguments for `ord hosted sync-status`.
#[derive(Debug, Args)]
pub struct SyncStatusArgs {
    /// Path to a `pqvcs/hosted-client-credentials/v1` mTLS credentials file.
    #[arg(long)]
    pub credentials: Option<PathBuf>,
    /// Network timeout in milliseconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,
}

fn wire_scope_from_pin(pin: &LocalEnrollmentPin) -> Result<WireScope, CliError> {
    let target = std::str::from_utf8(&pin.preview.scope.target)
        .map_err(|_| hosted_error("pinned target is not valid UTF-8"))?;
    WireScope::new(
        pin.preview.scope.team_id,
        pin.preview.scope.repository.repository_id,
        pin.preview.scope.authority_journal_id,
        pin.preview.scope.target_log_id,
        target,
    )
    .map_err(|error| hosted_error(&format!("invalid pinned wire scope: {error}")))
}

fn random_request_id(prefix: &str) -> Result<Vec<u8>, CliError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| hosted_error(&format!("failed to generate request id: {error}")))?;
    Ok(format!("{prefix}-{}", hex::encode(nonce)).into_bytes())
}

fn load_transport_profile(repo: &Repo) -> Result<ClientTransportProfile, CliError> {
    let path = repo.dir().join(TRANSPORT_PROFILE_FILE);
    let bytes = read_bounded(&path, MAX_TRANSPORT_FILE_BYTES).map_err(|_| {
        hosted_error(
            "no hosted transport profile installed; enroll with `ord hosted enroll --from-bundle <bundle> --approve-digest <digest>`",
        )
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| hosted_error("hosted transport profile is not valid UTF-8"))?;
    ClientTransportProfile::decode_text(text)
        .map_err(|error| hosted_error(&format!("invalid hosted transport profile: {error}")))
}

fn resolve_credentials_path(
    explicit: Option<&PathBuf>,
    profile: &ClientTransportProfile,
    ctx: &RunContext,
) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit {
        return Ok(ctx.resolve_external(path));
    }
    if let Ok(env_path) = std::env::var("ORD_HOSTED_CREDENTIALS")
        && !env_path.is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    if let Some(path) = &profile.credentials_path {
        return Ok(PathBuf::from(path));
    }
    Err(hosted_error(
        "missing client mTLS credentials; pass --credentials <file> or set ORD_HOSTED_CREDENTIALS",
    ))
}

fn build_hosted_client(
    repo: &Repo,
    pin: &LocalEnrollmentPin,
    transfer: TransferKind,
    explicit_creds: Option<&PathBuf>,
    ctx: &RunContext,
) -> Result<HostedClient, CliError> {
    // Enforce the local sync gate before any DNS resolution or socket setup.
    if !pin.transfer_permitted(transfer) {
        return Err(transport_error(TransportError::SyncDisabled));
    }
    let profile = load_transport_profile(repo)?;
    let creds_path = resolve_credentials_path(explicit_creds, &profile, ctx)?;
    let creds_bytes = read_bounded(&creds_path, MAX_CREDENTIALS_FILE_BYTES)?;
    let creds_text = std::str::from_utf8(&creds_bytes)
        .map_err(|_| hosted_error("client credentials file is not valid UTF-8"))?;
    let creds = ClientCredentials::decode_text(creds_text)
        .map_err(|error| hosted_error(&format!("invalid client credentials: {error}")))?;
    HostedClient::from_profile_and_credentials(&profile, &creds).map_err(transport_error)
}

fn transport_error(error: TransportError) -> CliError {
    match error {
        TransportError::SyncDisabled => hosted_error(
            "SyncDisabled: hosted sync is disabled or transfer class is not permitted by the local enrollment pin",
        ),
        other => hosted_error(&format!("hosted transport error: {other}")),
    }
}

/// Executes `ord hosted policy-pull`.
pub(crate) fn policy_pull(
    repo: &Repo,
    args: &PolicyPullArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("loading hosted credentials...");
    let mut pin = read_pin(repo)?;
    let client = build_hosted_client(
        repo,
        &pin,
        TransferKind::PolicyDistribution,
        args.credentials.as_ref(),
        ctx,
    )?;
    let request = HostedRequest {
        scope: wire_scope_from_pin(&pin)?,
        operation: "policy-fetch".to_owned(),
        request_id: random_request_id("policy-pull")?,
        expected_revision: 0,
        payload: Vec::new(),
    };
    progress.phase("pulling policy from hosted appliance...");
    let response = client
        .exchange_permitted(
            &pin,
            TransferKind::PolicyDistribution,
            request,
            Duration::from_millis(args.timeout_ms),
        )
        .map_err(transport_error)?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(hosted_error(&format!(
            "appliance refused policy-pull with outcome: {}",
            response.outcome
        )));
    }
    if response.result.is_empty() {
        return Err(hosted_error(
            "appliance returned no published policy release for this scope",
        ));
    }
    progress.finish();
    verify_and_activate_policy_bytes(
        repo,
        &mut pin,
        &response.result,
        args.dry_run,
        "hosted policy-pull",
        ctx,
    )
}

/// Encodes a single `.ocp` proof into the canonical `pqvcs/lifecycle-archive-input/v1` payload
/// expected by `pqvcs-m8-production-service` (`archive` operation).
fn encode_proof_archive_payload(
    pin: &LocalEnrollmentPin,
    proof_name: &str,
    proof_bytes: &[u8],
) -> Result<(Vec<u8>, [u8; 48]), CliError> {
    let object_id = change_proof::sha384(proof_bytes);
    let byte_len = u64::try_from(proof_bytes.len())
        .map_err(|_| hosted_error("proof exceeds maximum supported size"))?;

    let mut out = Vec::with_capacity(proof_bytes.len().saturating_add(512));
    out.extend_from_slice(b"pqvcs/lifecycle-archive-input/v1\0");
    pin.preview
        .scope
        .encode(&mut out)
        .map_err(|error| hosted_error(&format!("cannot encode archive scope: {error}")))?;
    put_b(&mut out, &pin.preview.scope.target)
        .map_err(|error| hosted_error(&format!("cannot encode archive target: {error}")))?;
    put_b(&mut out, proof_name.as_bytes())
        .map_err(|error| hosted_error(&format!("cannot encode proof name: {error}")))?;
    put_b(&mut out, proof_bytes)
        .map_err(|error| hosted_error(&format!("cannot encode proof bytes: {error}")))?;
    // Additional objects list (empty; proof_bytes itself is the primary proof object).
    put_n(&mut out, 0)
        .map_err(|error| hosted_error(&format!("cannot encode object count: {error}")))?;
    // evaluation_time_ms = None (0, 0).
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);
    // object_roots = empty.
    put_n(&mut out, 0)
        .map_err(|error| hosted_error(&format!("cannot encode object roots: {error}")))?;
    // ExpectedArchiveInventory: 1 item (the proof itself) + aggregate_bytes.
    put_n(&mut out, 1)
        .map_err(|error| hosted_error(&format!("cannot encode inventory count: {error}")))?;
    put_b(&mut out, proof_name.as_bytes())
        .map_err(|error| hosted_error(&format!("cannot encode inventory name: {error}")))?;
    put_u64(&mut out, ARCHIVE_OBJECT_KIND_PROOF);
    put_u64(&mut out, EvidenceClass::AcceptedProofBytes.code());
    put_b(&mut out, &object_id)
        .map_err(|error| hosted_error(&format!("cannot encode inventory object id: {error}")))?;
    put_u64(&mut out, 1); // in_declared_closure = true
    put_u64(&mut out, byte_len);
    put_u64(&mut out, byte_len); // aggregate_bytes
    Ok((out, object_id))
}

fn proof_file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.contains('\\'))
        .unwrap_or("change.ocp")
        .to_owned()
}

/// Executes `ord hosted proof-push`.
pub(crate) fn proof_push(
    repo: &Repo,
    args: &ProofPushArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("loading hosted credentials...");
    let pin = read_pin(repo)?;
    let client = build_hosted_client(
        repo,
        &pin,
        TransferKind::EvidenceRetention,
        args.credentials.as_ref(),
        ctx,
    )?;
    progress.phase("preparing proof bundle...");
    let proof_path = ctx.resolve_external(&args.proof);
    let proof_bytes = read_bounded(&proof_path, MAX_PROOF_PUSH_BYTES)?;
    change_proof::decode(&proof_bytes)
        .map_err(|error| hosted_error(&format!("invalid .ocp proof bundle: {error}")))?;
    let name = proof_file_name(&proof_path);
    let (payload, proof_id) = encode_proof_archive_payload(&pin, &name, &proof_bytes)?;
    let request = HostedRequest {
        scope: wire_scope_from_pin(&pin)?,
        operation: "archive".to_owned(),
        request_id: random_request_id("proof-push")?,
        expected_revision: 0,
        payload,
    };
    progress.phase("uploading proof to hosted appliance...");
    let response = client
        .exchange_permitted(
            &pin,
            TransferKind::EvidenceRetention,
            request,
            Duration::from_millis(args.timeout_ms),
        )
        .map_err(transport_error)?;
    progress.finish();
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(hosted_error(&format!(
            "appliance refused proof-push with outcome: {}",
            response.outcome
        )));
    }
    let receipt_digest = change_proof::sha384(&response.result);
    if ctx.is_json() {
        ctx.print_stdout(&json::success(
            "hosted proof-push",
            Json::Object(vec![
                ("schema", Json::text("ordinality.hosted-proof-push.v1")),
                ("outcome", Json::text(&response.outcome)),
                ("proof_name", Json::text(&name)),
                ("proof_id", Json::text(hex::encode(proof_id))),
                ("receipt_digest", Json::text(hex::encode(receipt_digest))),
            ]),
        ))?;
    } else {
        ctx.print_human(&proof_push_text(
            &name,
            proof_id,
            &response.outcome,
            receipt_digest,
            ctx.presentation().style(),
        ))?;
    }
    Ok(())
}

/// Executes `ord hosted sync-status`.
pub(crate) fn sync_status(
    repo: &Repo,
    args: &SyncStatusArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("loading hosted credentials...");
    let pin = read_pin(repo)?;
    let client = build_hosted_client(
        repo,
        &pin,
        TransferKind::PolicyDistribution,
        args.credentials.as_ref(),
        ctx,
    )?;
    let request = HostedRequest {
        scope: wire_scope_from_pin(&pin)?,
        operation: "policy-fetch".to_owned(),
        request_id: random_request_id("sync-status")?,
        expected_revision: 0,
        payload: Vec::new(),
    };
    progress.phase("querying hosted appliance...");
    let response = client
        .exchange_permitted(
            &pin,
            TransferKind::PolicyDistribution,
            request,
            Duration::from_millis(args.timeout_ms),
        )
        .map_err(transport_error)?;
    progress.finish();
    let remote_policy = if matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) && !response.result.is_empty()
    {
        let stored = StoredRecord::decode(&response.result)
            .map_err(|error| hosted_error(&format!("invalid remote policy release: {error}")))?;
        let signed = stored
            .to_signed::<HostedPolicyRelease>()
            .map_err(|error| hosted_error(&format!("invalid remote policy release: {error}")))?;
        let record = signed
            .decode_record()
            .map_err(|error| hosted_error(&format!("invalid remote policy release: {error}")))?;
        Some((record.epoch, record.policy_digest))
    } else {
        None
    };

    let policy_sync_state = match (pin.active_policy, &remote_policy) {
        (Some(local), Some((remote_epoch, remote_digest)))
            if local.epoch == *remote_epoch
                && local.digest.as_slice() == remote_digest.as_slice() =>
        {
            "in-sync"
        }
        (_, Some(_)) => "update-available",
        (Some(_), None) => "local-only",
        (None, None) => "no-policy-published",
    };

    if ctx.is_json() {
        ctx.print_stdout(&json::success(
            "hosted sync-status",
            Json::Object(vec![
                ("schema", Json::text("ordinality.hosted-sync-status.v1")),
                ("sync_enabled", Json::Bool(pin.sync_enabled)),
                ("remote_reachable", Json::Bool(true)),
                ("remote_outcome", Json::text(&response.outcome)),
                ("policy_sync", Json::text(policy_sync_state)),
                (
                    "local_policy_epoch",
                    pin.active_policy
                        .map_or(Json::Null, |p| Json::Number(p.epoch)),
                ),
                (
                    "remote_policy_epoch",
                    remote_policy
                        .as_ref()
                        .map_or(Json::Null, |(epoch, _)| Json::Number(*epoch)),
                ),
            ]),
        ))?;
    } else {
        ctx.print_human(&sync_status_text(
            pin.sync_enabled,
            &response.outcome,
            policy_sync_state,
            ctx.presentation().style(),
        ))?;
    }
    Ok(())
}

fn proof_push_text(
    name: &str,
    proof_id: [u8; 48],
    outcome: &str,
    receipt_digest: [u8; 48],
    style: crate::term::Style,
) -> String {
    format!(
        "{} {} ({}={}, {}={}, {}={})\n",
        style.ok("hosted proof pushed:"),
        crate::display::escape(name.as_bytes()),
        style.header("proof_id"),
        style.revision_id_unique(&hex::encode(proof_id)),
        style.header("outcome"),
        style.ok(&crate::display::escape(outcome.as_bytes())),
        style.header("receipt_digest"),
        style.dim(&hex::encode(receipt_digest)),
    )
}

fn sync_status_text(
    sync_enabled: bool,
    remote_outcome: &str,
    policy_sync_state: &str,
    style: crate::term::Style,
) -> String {
    let styled_enabled = if sync_enabled {
        style.ok("true")
    } else {
        style.warning("false")
    };
    let styled_sync_state = match policy_sync_state {
        "in-sync" => style.ok(policy_sync_state),
        "update-available" => style.warning(policy_sync_state),
        "local-only" => style.modified(policy_sync_state),
        "no-policy-published" => style.dim(policy_sync_state),
        other => crate::display::escape(other.as_bytes()),
    };
    format!(
        "{}\n{} = {styled_enabled}\n{} = {}\n{} = {}\n{} = {styled_sync_state}\n",
        style.header("hosted sync status"),
        style.header("sync_enabled"),
        style.header("remote_reachable"),
        style.ok("true"),
        style.header("remote_outcome"),
        crate::display::escape(remote_outcome.as_bytes()),
        style.header("policy_sync"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term::Style;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut bytes = s.bytes().peekable();
        while let Some(b) = bytes.next() {
            if b == 0x1b && bytes.peek() == Some(&b'[') {
                bytes.next();
                for c in bytes.by_ref() {
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
            } else {
                out.push(b as char);
            }
        }
        out
    }

    #[test]
    fn proof_push_text_escapes_fields_and_preserves_strip_ansi_parity() {
        let plain = proof_push_text(
            "proof-\x1b[31mname.ocp",
            [0xaa; 48],
            "host-accepted",
            [0xbb; 48],
            Style::plain(),
        );
        let colored = proof_push_text(
            "proof-\x1b[31mname.ocp",
            [0xaa; 48],
            "host-accepted",
            [0xbb; 48],
            Style::colored(),
        );
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("proof-\\x1b[31mname.ocp"));
        assert!(plain.contains(&hex::encode([0xaa; 48])));
        assert!(plain.contains(&hex::encode([0xbb; 48])));
    }

    #[test]
    fn sync_status_text_styles_all_sync_states_and_preserves_strip_ansi_parity() {
        for state in [
            "in-sync",
            "update-available",
            "local-only",
            "no-policy-published",
        ] {
            let plain = sync_status_text(true, "host-accepted\x1b[1m", state, Style::plain());
            let colored = sync_status_text(true, "host-accepted\x1b[1m", state, Style::colored());
            assert!(!plain.contains('\x1b'));
            assert!(colored.contains('\x1b'));
            assert_eq!(strip_ansi(&colored), plain);
            assert!(plain.contains("remote_outcome = host-accepted\\x1b[1m\n"));
            assert!(plain.contains(&format!("policy_sync = {state}\n")));
        }
    }
}

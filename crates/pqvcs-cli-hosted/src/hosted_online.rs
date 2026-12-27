//! Online subcommands for `ord hosted` (`login`, `policy-pull`, `proof-push`, `sync-status`).
//!
//! Every network call routes through [`HostedClient::exchange_permitted`] or
//! explicit TLS 1.3 OIDC token exchange so the local sync gate (`disable-sync`
//! / transfer choices) fails locally with `SyncDisabled` before any socket or
//! TLS handshake is attempted.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Args;
use pqvcs_hosted_client::{
    post_https_form, post_https_json, ClientCredentials, ClientTransportProfile, HostedClient,
};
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
const MAX_OIDC_RESPONSE_BYTES: usize = 65_536;
const MAX_PROOF_PUSH_BYTES: u64 = 900_000;
const ARCHIVE_OBJECT_KIND_PROOF: u64 = 1;
const DEFAULT_LOGIN_CREDENTIALS_FILE: &str = "hosted-credentials.conf";

/// Arguments for `ord hosted login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// HTTPS URL of the appliance OIDC token exchange endpoint
    /// (e.g. `https://appliance.example:8448/v1/oidc/exchange`).
    /// When omitted, derived from the pinned appliance endpoint on port 8448.
    #[arg(long)]
    pub endpoint: Option<String>,
    /// OIDC ID token (JWT) to exchange directly for short-lived per-user mTLS credentials.
    #[arg(long, conflicts_with = "id_token_env")]
    pub id_token: Option<String>,
    /// Environment variable containing an OIDC ID token (defaults to `ORD_OIDC_ID_TOKEN`
    /// when neither `--id-token` nor `--device-authorization-endpoint` is given).
    #[arg(long, conflicts_with = "id_token")]
    pub id_token_env: Option<String>,
    /// OIDC RFC 8628 device authorization endpoint URL for interactive corporate SSO login.
    #[arg(long, requires_all = ["token_endpoint", "client_id"])]
    pub device_authorization_endpoint: Option<String>,
    /// OIDC token endpoint URL paired with `--device-authorization-endpoint`.
    #[arg(long)]
    pub token_endpoint: Option<String>,
    /// OIDC client identifier paired with `--device-authorization-endpoint`.
    #[arg(long)]
    pub client_id: Option<String>,
    /// Optional DER root CA certificate path for verifying the OIDC provider HTTPS endpoint.
    #[arg(long)]
    pub idp_ca: Option<PathBuf>,
    /// Optional DER root CA certificate path for verifying the appliance HTTPS endpoint
    /// (defaults to the CA pinned in `.ord/hosted-transport`).
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// Optional TLS SNI hostname override when connecting to the appliance by IP address.
    #[arg(long)]
    pub server_name: Option<String>,
    /// Optional output path for the issued per-user mTLS credentials file
    /// (defaults to `.ord/hosted-credentials.conf` with mode 0600).
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Network timeout in milliseconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,
}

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

/// Executes `ord hosted login`.
///
/// Exchanges an OIDC ID token (either supplied directly or obtained via the
/// RFC 8628 OIDC device-code flow) at the pinned self-hosted appliance's TLS
/// 1.3 OIDC exchange endpoint, persists the short-lived per-user mTLS
/// credentials with mode 0600, and points `.ord/hosted-transport` at the new
/// credentials file.
pub(crate) fn login(repo: &Repo, args: &LoginArgs, ctx: &RunContext) -> Result<(), CliError> {
    let pin = read_pin(repo)?;
    if !pin.sync_enabled {
        return Err(transport_error(TransportError::SyncDisabled));
    }
    let mut profile = load_transport_profile(repo)?;
    let ca_der = if let Some(ca_path) = &args.ca {
        read_bounded(&ctx.resolve_external(ca_path), MAX_TRANSPORT_FILE_BYTES)?
    } else {
        profile.ca_cert_der.clone()
    };
    let timeout = Duration::from_millis(args.timeout_ms);

    let id_token = resolve_oidc_id_token(args, &ca_der, timeout, ctx)?;

    let exchange_url = match &args.endpoint {
        Some(url) => url.clone(),
        None => derive_oidc_exchange_url(&profile.endpoint)?,
    };
    let sni_override = args
        .server_name
        .as_deref()
        .or(Some(profile.service_identity.as_str()));
    let repo_hex = hex::encode(pin.preview.scope.repository.repository_id);
    let body = format!(
        "{{\"id_token\":\"{}\",\"repository_id\":\"{}\"}}",
        escape_json_str(&id_token),
        repo_hex
    );

    let response_bytes = post_https_json(
        &exchange_url,
        body.as_bytes(),
        Some(&ca_der),
        sni_override,
        timeout,
        MAX_OIDC_RESPONSE_BYTES,
    )
    .map_err(transport_error)?;
    let response_text = std::str::from_utf8(&response_bytes)
        .map_err(|_| hosted_error("appliance OIDC exchange response is not valid UTF-8"))?;

    let credentials_conf = extract_json_string(response_text, "credentials_conf")
        .ok_or_else(|| hosted_error("appliance OIDC response missing credentials_conf"))?;
    let identity = extract_json_string(response_text, "identity")
        .ok_or_else(|| hosted_error("appliance OIDC response missing identity"))?;
    let subject = extract_json_string(response_text, "subject").unwrap_or_default();
    let expires_at_ms = extract_json_u64(response_text, "expires_at_ms").unwrap_or(0);

    // Validate the returned credentials before writing them to disk.
    ClientCredentials::decode_text(&credentials_conf).map_err(|error| {
        hosted_error(&format!(
            "appliance returned invalid client credentials: {error}"
        ))
    })?;

    let creds_path = match &args.output {
        Some(path) => ctx.resolve_external(path),
        None => repo.dir().join(DEFAULT_LOGIN_CREDENTIALS_FILE),
    };
    write_private_file(&creds_path, credentials_conf.as_bytes())?;

    // Point `.ord/hosted-transport` at the freshly issued per-user credentials.
    let creds_path_str = creds_path.to_string_lossy().into_owned();
    profile.credentials_path = Some(creds_path_str.clone());
    let transport_path = repo.dir().join(TRANSPORT_PROFILE_FILE);
    fs::write(&transport_path, profile.encode_text().as_bytes())
        .map_err(|err| hosted_error(&format!("cannot update hosted transport profile: {err}")))?;

    if ctx.is_json() {
        ctx.print_stdout(&json::success(
            "hosted login",
            Json::Object(vec![
                ("schema", Json::text("ordinality.hosted-login.v1")),
                ("identity", Json::text(&identity)),
                ("subject", Json::text(&subject)),
                ("expires_at_ms", Json::Number(expires_at_ms)),
                ("credentials_path", Json::text(&creds_path_str)),
                ("exchange_endpoint", Json::text(&exchange_url)),
            ]),
        ))?;
    } else {
        ctx.print_human(&format!(
            "hosted login succeeded\nidentity = {identity}\nsubject = {subject}\nexpires_at_ms = {expires_at_ms}\ncredentials = {creds_path_str}\n"
        ))?;
    }
    Ok(())
}

fn resolve_oidc_id_token(
    args: &LoginArgs,
    appliance_ca_der: &[u8],
    timeout: Duration,
    ctx: &RunContext,
) -> Result<String, CliError> {
    if let Some(token) = &args.id_token {
        if token.trim().is_empty() {
            return Err(hosted_error("--id-token cannot be empty"));
        }
        return Ok(token.trim().to_owned());
    }
    if let Some(env_name) = &args.id_token_env {
        let val = std::env::var(env_name)
            .map_err(|_| hosted_error(&format!("environment variable `{env_name}` is not set")))?;
        if val.trim().is_empty() {
            return Err(hosted_error(&format!(
                "environment variable `{env_name}` is empty"
            )));
        }
        return Ok(val.trim().to_owned());
    }
    if let Some(device_ep) = &args.device_authorization_endpoint {
        let token_ep = args
            .token_endpoint
            .as_deref()
            .ok_or_else(|| hosted_error("--token-endpoint is required for device-code login"))?;
        let client_id = args
            .client_id
            .as_deref()
            .ok_or_else(|| hosted_error("--client-id is required for device-code login"))?;
        let idp_ca = match &args.idp_ca {
            Some(p) => read_bounded(&ctx.resolve_external(p), MAX_TRANSPORT_FILE_BYTES)?,
            None => appliance_ca_der.to_vec(),
        };
        return run_device_code_flow(device_ep, token_ep, client_id, &idp_ca, timeout, ctx);
    }
    if let Ok(val) = std::env::var("ORD_OIDC_ID_TOKEN")
        && !val.trim().is_empty()
    {
        return Ok(val.trim().to_owned());
    }
    Err(hosted_error(
        "no OIDC token source provided; pass --id-token <JWT>, --id-token-env <VAR>, set ORD_OIDC_ID_TOKEN, or pass --device-authorization-endpoint with --token-endpoint and --client-id",
    ))
}

fn run_device_code_flow(
    device_ep: &str,
    token_ep: &str,
    client_id: &str,
    idp_ca: &[u8],
    timeout: Duration,
    ctx: &RunContext,
) -> Result<String, CliError> {
    let form = format!("client_id={}&scope=openid%20profile%20email", client_id);
    let resp_bytes = post_https_form(
        device_ep,
        form.as_bytes(),
        Some(idp_ca),
        None,
        timeout,
        MAX_OIDC_RESPONSE_BYTES,
    )
    .map_err(transport_error)?;
    let resp_text = std::str::from_utf8(&resp_bytes)
        .map_err(|_| hosted_error("OIDC device authorization response is not valid UTF-8"))?;
    let device_code = extract_json_string(resp_text, "device_code")
        .ok_or_else(|| hosted_error("OIDC device response missing device_code"))?;
    let user_code = extract_json_string(resp_text, "user_code")
        .ok_or_else(|| hosted_error("OIDC device response missing user_code"))?;
    let verification_uri = extract_json_string(resp_text, "verification_uri")
        .ok_or_else(|| hosted_error("OIDC device response missing verification_uri"))?;
    let interval_secs = extract_json_u64(resp_text, "interval").unwrap_or(1).max(1);

    if !ctx.is_json() {
        ctx.print_human(&format!(
            "Complete corporate SSO login at: {verification_uri}\nEnter user code: {user_code}\n"
        ))?;
    }

    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| hosted_error("OIDC timeout overflow"))?;
    let poll_form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}&client_id={}",
        device_code, client_id
    );
    loop {
        if Instant::now() >= deadline {
            return Err(hosted_error("OIDC device-code login timed out"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match post_https_form(
            token_ep,
            poll_form.as_bytes(),
            Some(idp_ca),
            None,
            remaining,
            MAX_OIDC_RESPONSE_BYTES,
        ) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| hosted_error("OIDC token response is not valid UTF-8"))?;
                if let Some(id_token) = extract_json_string(text, "id_token") {
                    return Ok(id_token);
                }
                if text.contains("authorization_pending") || text.contains("slow_down") {
                    std::thread::sleep(Duration::from_secs(interval_secs));
                    continue;
                }
                return Err(hosted_error("OIDC token response did not include id_token"));
            }
            Err(TransportError::Rejected(msg))
                if msg.contains("authorization_pending") || msg.contains("slow_down") =>
            {
                std::thread::sleep(Duration::from_secs(interval_secs));
            }
            Err(err) => return Err(transport_error(err)),
        }
    }
}

fn derive_oidc_exchange_url(endpoint: &str) -> Result<String, CliError> {
    let host = if let Some(rest) = endpoint.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| hosted_error("invalid IPv6 endpoint in hosted transport profile"))?;
        format!("[{}]", &rest[..end])
    } else if let Some((h, _)) = endpoint.rsplit_once(':') {
        h.to_owned()
    } else {
        endpoint.to_owned()
    };
    if host.is_empty() {
        return Err(hosted_error("empty host in hosted transport profile"));
    }
    Ok(format!("https://{host}:8448/v1/oidc/exchange"))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            hosted_error(&format!(
                "cannot create directory {}: {err}",
                parent.display()
            ))
        })?;
    }
    fs::write(path, bytes)
        .map_err(|err| hosted_error(&format!("cannot write {}: {err}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| hosted_error(&format!("cannot chmod {}: {err}", path.display())))?;
    }
    Ok(())
}

fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)?.checked_add(needle.len())?;
    let rest = json.get(start..)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)?.checked_add(needle.len())?;
    let rest = json.get(start..)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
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

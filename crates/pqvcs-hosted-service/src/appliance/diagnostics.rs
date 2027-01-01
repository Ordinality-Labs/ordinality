//! Permanently unlocked read-only `doctor` and `bugreport` diagnostics for the
//! self-hosted single-tenant Ordinality appliance.
//!
//! Neither command performs any write operation or requires an active
//! commercial write license. All outputs redact private keys, peer secrets,
//! credentials, database passwords, and local filesystem prefixes.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use super::iam::{load_iam_state, load_service_config_json};
use super::observability::{check_license, check_postgres};
use crate::license::{inspect_license_file_with_usage, LicenseInspectionReport};

/// Schema identifier for `pqvcs-appliance doctor --json`.
pub(crate) const APPLIANCE_DOCTOR_SCHEMA: &str = "pqvcs/appliance-doctor/v1";

/// Schema identifier for `pqvcs-appliance bugreport --json`.
pub(crate) const APPLIANCE_BUGREPORT_SCHEMA: &str = "pqvcs/appliance-bugreport/v1";

/// Health status of an individual appliance diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    /// Check passed with no issues.
    Ok,
    /// Check passed with a non-fatal warning.
    Warn,
    /// Check failed.
    Fail,
}

impl CheckStatus {
    /// Canonical lowercase status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One read-only diagnostic check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplianceCheck {
    /// Stable machine-readable check name.
    pub(crate) name: String,
    /// Status of this check.
    pub(crate) status: CheckStatus,
    /// Human-readable, redacted summary message.
    pub(crate) message: String,
    /// Optional redacted remediation hint.
    pub(crate) hint: Option<String>,
}

impl ApplianceCheck {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "status": self.status.as_str(),
            "message": self.message,
            "hint": self.hint,
        })
    }
}

/// Complete read-only diagnostic snapshot of an appliance directory.
#[derive(Debug, Clone)]
pub(crate) struct ApplianceDiagnostics {
    /// Overall status (`fail` if any check failed, `warn` if any warned, else `ok`).
    pub(crate) overall: CheckStatus,
    /// Individual diagnostic checks.
    pub(crate) checks: Vec<ApplianceCheck>,
    /// Redacted summary of `service-config.json` (no secrets).
    pub(crate) service_config_summary: Option<Value>,
    /// Redacted aggregate summary of `iam-state.json` (no secrets or PII).
    pub(crate) iam_summary: Option<Value>,
    /// Offline license inspection report.
    pub(crate) license: LicenseInspectionReport,
    /// Readiness probe results (`license` and `postgres`).
    pub(crate) readiness: Value,
}

impl ApplianceDiagnostics {
    /// Serializes the doctor report to a JSON value.
    #[must_use]
    pub fn to_doctor_json(&self) -> Value {
        json!({
            "schema": APPLIANCE_DOCTOR_SCHEMA,
            "overall": self.overall.as_str(),
            "checks": self.checks.iter().map(ApplianceCheck::to_json).collect::<Vec<_>>(),
            "service_config": self.service_config_summary,
            "iam": self.iam_summary,
            "license": self.license.to_json(),
            "readiness": self.readiness,
        })
    }

    /// Renders a human-readable plain-text doctor report.
    #[must_use]
    pub fn render_doctor_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Appliance Doctor: {}", self.overall.as_str());
        for check in &self.checks {
            let tag = match check.status {
                CheckStatus::Ok => "ok",
                CheckStatus::Warn => "warn",
                CheckStatus::Fail => "fail",
            };
            let _ = writeln!(out, "  [{tag}] {}: {}", check.name, check.message);
            if let Some(hint) = &check.hint {
                let _ = writeln!(out, "         hint: {hint}");
            }
        }
        out
    }

    /// Serializes a redacted bugreport bundle to a JSON value.
    #[must_use]
    pub fn to_bugreport_json(&self, appliance_dir: &Path) -> Value {
        let license_json = redact_json_value(self.license.to_json(), appliance_dir);
        json!({
            "schema": APPLIANCE_BUGREPORT_SCHEMA,
            "appliance_version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "overall": self.overall.as_str(),
            "checks": self.checks.iter().map(ApplianceCheck::to_json).collect::<Vec<_>>(),
            "service_config": self.service_config_summary,
            "iam": self.iam_summary,
            "license": license_json,
            "readiness": self.readiness,
        })
    }

    /// Renders a redacted Markdown bugreport bundle.
    #[must_use]
    pub fn render_bugreport_markdown(&self, appliance_dir: &Path) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Ordinality Appliance Bug Report\n");
        let _ = writeln!(out, "## Environment\n");
        let _ = writeln!(out, "- Appliance version: `{}`", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(
            out,
            "- Platform: `{}/{}`",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let _ = writeln!(out, "- Overall status: `{}`\n", self.overall.as_str());

        let _ = writeln!(out, "## Diagnostic Checks\n");
        for check in &self.checks {
            let _ = writeln!(
                out,
                "- `[{}]` **{}**: {}",
                check.status.as_str(),
                check.name,
                check.message
            );
            if let Some(hint) = &check.hint {
                let _ = writeln!(out, "  - Hint: {hint}");
            }
        }

        let _ = writeln!(out, "\n## License Summary\n");
        let _ = writeln!(out, "- Status: `{}`", self.license.status);
        let _ = writeln!(out, "- Signature valid: `{}`", self.license.signature_valid);
        let _ = writeln!(
            out,
            "- Enterprise writes unlocked: `{}`",
            self.license.enterprise_writes_unlocked
        );
        if let Some(mode) = &self.license.deployment_mode {
            let _ = writeln!(out, "- Deployment mode: `{mode}`");
        }
        if let Some(tier) = &self.license.tier {
            let _ = writeln!(out, "- Tier: `{tier}`");
        }
        if let Some(diag) = &self.license.diagnostic {
            let _ = writeln!(
                out,
                "- Diagnostic: {}",
                redact_appliance_text(diag, appliance_dir)
            );
        }

        if let Some(iam) = &self.iam_summary {
            let _ = writeln!(out, "\n## IAM Summary (Redacted)\n");
            let _ = writeln!(
                out,
                "```json\n{}\n```",
                serde_json::to_string_pretty(iam).unwrap_or_default()
            );
        }

        let _ = writeln!(out, "\n## Readiness Summary\n");
        let _ = writeln!(
            out,
            "```json\n{}\n```",
            serde_json::to_string_pretty(&self.readiness).unwrap_or_default()
        );
        out
    }
}

/// Runs all read-only appliance diagnostics against `appliance_dir` at `now_ms`.
///
/// Permanently unlocked for read-only inspection regardless of license status.
#[must_use]
pub(crate) fn collect_appliance_diagnostics(
    appliance_dir: &Path,
    now_ms: u64,
) -> ApplianceDiagnostics {
    let mut checks = Vec::new();

    // 1. Service configuration check.
    let service_config_summary = match load_service_config_json(appliance_dir) {
        Ok(cfg) => {
            let deployment_mode = cfg
                .get("deploymentMode")
                .and_then(Value::as_str)
                .unwrap_or("unspecified");
            let service_identity = cfg
                .get("serviceIdentity")
                .and_then(Value::as_str)
                .unwrap_or("unspecified");
            let pg_env = cfg
                .get("postgres")
                .and_then(|p| p.get("connectionEnv"))
                .and_then(Value::as_str)
                .unwrap_or("PQVCS_POSTGRES_URL");
            let tenant_id = cfg
                .get("admission")
                .and_then(|a| a.get("tenantIdHex"))
                .and_then(Value::as_str);
            checks.push(ApplianceCheck {
                name: "service_config".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "valid service-config.json (mode={deployment_mode}, identity={service_identity})"
                ),
                hint: None,
            });
            Some(json!({
                "deployment_mode": deployment_mode,
                "service_identity": service_identity,
                "postgres_connection_env": pg_env,
                "tenant_id_present": tenant_id.is_some(),
            }))
        }
        Err(err) => {
            checks.push(ApplianceCheck {
                name: "service_config".to_owned(),
                status: CheckStatus::Fail,
                message: redact_appliance_text(&err, appliance_dir),
                hint: Some("Verify `service-config.json` exists and is valid JSON.".to_owned()),
            });
            None
        }
    };

    // 2. IAM state check (aggregate counts only — no secrets or user PII).
    let iam_summary = match load_iam_state(appliance_dir) {
        Ok(state) => {
            let total_creds = state.issued_credentials.len();
            let revoked_creds = state
                .issued_credentials
                .iter()
                .filter(|c| c.revoked)
                .count();
            let expired_creds = state
                .issued_credentials
                .iter()
                .filter(|c| !c.revoked && c.expires_at_ms <= now_ms)
                .count();
            let active_creds = total_creds
                .saturating_sub(revoked_creds)
                .saturating_sub(expired_creds);
            checks.push(ApplianceCheck {
                name: "iam_state".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "valid iam-state.json (repos={}, oidc={}, saml={}, active_creds={active_creds}, revoked_creds={revoked_creds})",
                    state.repositories.len(),
                    state.oidc.is_some(),
                    state.saml.is_some(),
                ),
                hint: None,
            });
            Some(json!({
                "schema": state.schema,
                "service_identity": state.service_identity,
                "repository_count": state.repositories.len(),
                "oidc_configured": state.oidc.is_some(),
                "saml_configured": state.saml.is_some(),
                "scim_user_count": state.scim_users.len(),
                "scim_group_count": state.scim_groups.len(),
                "credentials_total": total_creds,
                "credentials_active": active_creds,
                "credentials_expired": expired_creds,
                "credentials_revoked": revoked_creds,
            }))
        }
        Err(err) => {
            checks.push(ApplianceCheck {
                name: "iam_state".to_owned(),
                status: CheckStatus::Fail,
                message: redact_appliance_text(&err, appliance_dir),
                hint: Some("Verify `iam-state.json` exists and is readable.".to_owned()),
            });
            None
        }
    };

    // 3. Offline license inspection (always read-only).
    let license_path = appliance_dir.join("license.txt");
    let issuer_key_path = appliance_dir.join("keys").join("license-issuer.pub");
    let license = inspect_license_file_with_usage(
        &license_path,
        &issuer_key_path,
        Some(appliance_dir),
        now_ms,
    );
    let license_check = if license.signature_valid && license.status == "active" {
        if license.non_production_evaluation {
            ApplianceCheck {
                name: "license".to_owned(),
                status: CheckStatus::Warn,
                message: format!(
                    "active non-production local evaluation license (tier={})",
                    license.tier.as_deref().unwrap_or("unknown")
                ),
                hint: Some(
                    "Local evaluation licenses are not for production; install a signed commercial license with `pqvcs-appliance license-install`.".to_owned(),
                ),
            }
        } else {
            ApplianceCheck {
                name: "license".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "valid active license (tier={}, writes_unlocked={})",
                    license.tier.as_deref().unwrap_or("unknown"),
                    license.enterprise_writes_unlocked
                ),
                hint: None,
            }
        }
    } else if license.signature_valid && license.status == "in_grace_period" {
        ApplianceCheck {
            name: "license".to_owned(),
            status: CheckStatus::Warn,
            message: license
                .diagnostic
                .as_deref()
                .map(|d| redact_appliance_text(d, appliance_dir))
                .unwrap_or_else(|| "license is in grace period".to_owned()),
            hint: Some(
                "Renew and install a fresh license via `pqvcs-appliance license-install`."
                    .to_owned(),
            ),
        }
    } else {
        ApplianceCheck {
            name: "license".to_owned(),
            status: CheckStatus::Fail,
            message: license
                .diagnostic
                .as_deref()
                .map(|d| redact_appliance_text(d, appliance_dir))
                .unwrap_or_else(|| format!("license status `{}`", license.status)),
            hint: Some(
                "Install a valid signed license via `pqvcs-appliance license-install`.".to_owned(),
            ),
        }
    };
    checks.push(license_check);

    // 4. Readiness checks (reusing observability helpers).
    let (ready_license_ok, ready_license_detail) = check_license(appliance_dir);
    let (ready_pg_ok, ready_pg_detail) = check_postgres(appliance_dir, None);
    let pg_status_str = ready_pg_detail
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let readiness_check = if ready_pg_ok && pg_status_str == "ok" {
        ApplianceCheck {
            name: "postgres_readiness".to_owned(),
            status: CheckStatus::Ok,
            message: "PostgreSQL endpoint reachable".to_owned(),
            hint: None,
        }
    } else if ready_pg_ok && pg_status_str == "unconfigured" {
        ApplianceCheck {
            name: "postgres_readiness".to_owned(),
            status: CheckStatus::Ok,
            message: "PostgreSQL URL env var not set in current shell (unconfigured)".to_owned(),
            hint: None,
        }
    } else {
        ApplianceCheck {
            name: "postgres_readiness".to_owned(),
            status: CheckStatus::Fail,
            message: format!("PostgreSQL readiness status: {pg_status_str}"),
            hint: Some("Verify PostgreSQL is running and the configured connection env var points to a reachable host:port.".to_owned()),
        }
    };
    checks.push(readiness_check);

    let readiness = json!({
        "license_ok": ready_license_ok,
        "license": ready_license_detail,
        "postgres_ok": ready_pg_ok,
        "postgres": ready_pg_detail,
    });

    // 5. TLS & private key file presence and permissions (never reads secret bytes).
    checks.push(check_tls_and_key_files(appliance_dir));

    // 6. Audit log metadata check.
    checks.push(check_audit_log(appliance_dir));

    let overall = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        CheckStatus::Fail
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };

    ApplianceDiagnostics {
        overall,
        checks,
        service_config_summary,
        iam_summary,
        license,
        readiness,
    }
}

fn check_tls_and_key_files(appliance_dir: &Path) -> ApplianceCheck {
    let required_public = [
        "tls/ca.der",
        "tls/service.der",
        "keys/publisher.pub",
        "keys/license-issuer.pub",
    ];
    let private_files = [
        "tls/ca.key.der",
        "tls/service.key.der",
        "keys/publisher.key",
        "client-credentials.conf",
        "operator-credentials.conf",
    ];

    let mut missing = Vec::new();
    let mut insecure = Vec::new();

    for rel in required_public {
        if !appliance_dir.join(rel).is_file() {
            missing.push(rel);
        }
    }
    for rel in private_files {
        let p = appliance_dir.join(rel);
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    insecure.push(format!("{rel} (symlink)"));
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            insecure.push(format!("{rel} (mode {mode:04o})"));
                        }
                    }
                }
            }
            Err(_) => {
                if rel == "tls/service.key.der" || rel == "keys/publisher.key" {
                    missing.push(rel);
                }
            }
        }
    }

    if !missing.is_empty() {
        ApplianceCheck {
            name: "tls_and_keys".to_owned(),
            status: CheckStatus::Fail,
            message: format!(
                "missing required TLS/key artifact(s): {}",
                missing.join(", ")
            ),
            hint: Some(
                "Re-run `pqvcs-appliance bootstrap` or restore the missing TLS/key files."
                    .to_owned(),
            ),
        }
    } else if !insecure.is_empty() {
        ApplianceCheck {
            name: "tls_and_keys".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "private key/credential file(s) have overly broad permissions or symlinks: {}",
                insecure.join(", ")
            ),
            hint: Some("Restrict private key and credential files to mode 0600.".to_owned()),
        }
    } else {
        ApplianceCheck {
            name: "tls_and_keys".to_owned(),
            status: CheckStatus::Ok,
            message: "required TLS certificates and private keys present with safe permissions"
                .to_owned(),
            hint: None,
        }
    }
}

fn check_audit_log(appliance_dir: &Path) -> ApplianceCheck {
    let audit_path = appliance_dir.join("data/audit/events.jsonl");
    match fs::metadata(&audit_path) {
        Ok(meta) => ApplianceCheck {
            name: "audit_log".to_owned(),
            status: CheckStatus::Ok,
            message: format!("audit log present ({} bytes)", meta.len()),
            hint: None,
        },
        Err(_) => ApplianceCheck {
            name: "audit_log".to_owned(),
            status: CheckStatus::Warn,
            message: "audit log file not yet created".to_owned(),
            hint: None,
        },
    }
}

/// Redacts appliance paths, home directories, PEM blocks, private keys,
/// peer secrets, bearer tokens, URL credentials, and secret key-value assignments.
#[must_use]
pub(crate) fn redact_appliance_text(text: &str, appliance_dir: &Path) -> String {
    let mut out = text.to_owned();

    // 1. Redact appliance directory path.
    let dir_str = appliance_dir.to_string_lossy();
    if !dir_str.is_empty() && dir_str.as_ref() != "/" {
        out = out.replace(dir_str.as_ref(), "<appliance-dir>");
    }

    // 2. Redact PEM blocks.
    out = redact_pem_blocks(&out);

    // 3. Line-by-line redaction for secret assignments, secret keys, URLs, and bearer tokens.
    let lines: Vec<String> = out
        .lines()
        .map(|line| {
            let mut l = redact_url_credentials(line);
            l = redact_bearer_tokens(&l);
            l = redact_secret_assignments(&l);
            l = redact_home_paths(&l);
            l
        })
        .collect();
    let mut joined = lines.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn redact_json_value(val: Value, appliance_dir: &Path) -> Value {
    match val {
        Value::String(s) => Value::String(redact_appliance_text(&s, appliance_dir)),
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|v| redact_json_value(v, appliance_dir))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v, appliance_dir)))
                .collect(),
        ),
        other => other,
    }
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem = false;
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_pem = true;
            out.push_str("<redacted-pem-block>\n");
            continue;
        }
        if in_pem {
            if trimmed.starts_with("-----END ") {
                in_pem = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !input.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn redact_url_credentials(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(scheme_idx) = rest.find("://") {
        let after_scheme = scheme_idx.saturating_add(3);
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let authority = &rest[..end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("<redacted>@");
            out.push_str(&authority[at_pos.saturating_add(1)..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let val_start = pos.saturating_add(7);
        let suffix = &line[val_start..];
        let tok_len = suffix
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
            .unwrap_or(suffix.len());
        let mut out = String::with_capacity(line.len());
        out.push_str(&line[..val_start]);
        out.push_str("<redacted>");
        out.push_str(&suffix[tok_len..]);
        return out;
    }
    line.to_owned()
}

fn redact_secret_assignments(line: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "peer_secret",
        "private_key_pkcs8_der",
        "secret_key_text",
        "secret_key",
        "private_key",
        "passphrase",
        "password",
        "passwd",
        "api_key",
        "token",
        "authorization",
    ];
    let lower = line.to_ascii_lowercase();
    for key in SENSITIVE_KEYS {
        if let Some(pos) = lower.find(key) {
            let after = &line[pos.saturating_add(key.len())..];
            if let Some(sep_idx) = after.find(['=', ':']) {
                let prefix_end = pos
                    .saturating_add(key.len())
                    .saturating_add(sep_idx)
                    .saturating_add(1);
                return format!("{} <redacted>", &line[..prefix_end]);
            }
        }
    }
    line.to_owned()
}

fn redact_home_paths(line: &str) -> String {
    let mut out = line.to_owned();
    for prefix in ["/home/", "/Users/"] {
        while let Some(start) = out.find(prefix) {
            let user_start = start.saturating_add(prefix.len());
            let rest = &out[user_start..];
            let user_len = rest
                .find(|c: char| {
                    c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')')
                })
                .unwrap_or(rest.len());
            if user_len == 0 || rest.starts_with("<user>") {
                break;
            }
            let mut next = String::with_capacity(out.len());
            next.push_str(&out[..user_start]);
            next.push_str("<user>");
            next.push_str(&rest[user_len..]);
            out = next;
        }
    }
    out
}

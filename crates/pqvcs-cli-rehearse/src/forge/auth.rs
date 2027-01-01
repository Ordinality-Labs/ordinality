//! Deterministic forge credential resolution: environment tokens -> `git credential fill` -> CLI fallback.
//!
//! Security guardrails:
//! - Never prints or formats secrets in `Debug`, error messages, or `--dry-run` plans.
//! - Runs `git credential fill` strictly non-interactively (`GIT_TERMINAL_PROMPT=0`, `GCM_INTERACTIVE=never`).

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::ForgeKind;

/// Environment variable disabling `git credential fill` probing (used in tests and isolated CI).
pub(crate) const DISABLE_GIT_CREDENTIAL_HELPER_ENV: &str = "ORD_DISABLE_GIT_CREDENTIAL_HELPER";

/// Resolved authentication credential for native HTTP forge transport.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ForgeAuth {
    /// `Authorization: Bearer <token>`
    Bearer(String),
    /// `Authorization: token <token>` (Gitea / Forgejo)
    Token(String),
    /// `PRIVATE-TOKEN: <token>` (GitLab)
    PrivateToken(String),
    /// `Authorization: Basic <base64(username:password)>`
    Basic { username: String, password: String },
}

impl fmt::Debug for ForgeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("ForgeAuth::Bearer(<redacted>)"),
            Self::Token(_) => f.write_str("ForgeAuth::Token(<redacted>)"),
            Self::PrivateToken(_) => f.write_str("ForgeAuth::PrivateToken(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("ForgeAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

impl ForgeAuth {
    /// Returns the HTTP header `(name, value)` pair for this credential.
    pub(crate) fn header(&self) -> (&'static str, String) {
        match self {
            Self::Bearer(tok) => ("Authorization", format!("Bearer {tok}")),
            Self::Token(tok) => ("Authorization", format!("token {tok}")),
            Self::PrivateToken(tok) => ("PRIVATE-TOKEN", tok.clone()),
            Self::Basic { username, password } => {
                let raw = format!("{username}:{password}");
                (
                    "Authorization",
                    format!("Basic {}", base64_encode(raw.as_bytes())),
                )
            }
        }
    }
}

/// Resolves native HTTP credentials in deterministic order:
/// 1. Forge-specific environment token variables.
/// 2. Non-interactive `git credential fill` for `https://<host>`.
/// 3. `None` (caller falls back to external forge CLI or emits actionable missing-credential error).
pub(crate) fn resolve_auth(kind: ForgeKind, host: &str) -> Option<ForgeAuth> {
    if let Some(auth) = resolve_env_auth(kind) {
        return Some(auth);
    }
    resolve_git_credential(kind, host)
}

/// Resolves native HTTP credentials or returns an actionable authentication error.
pub(crate) fn require_auth(kind: ForgeKind, host: &str) -> Result<ForgeAuth, CliError> {
    resolve_auth(kind, host).ok_or_else(|| missing_auth_error(kind, host))
}

/// Formats an actionable missing-credential error naming exact env vars and Git credential helper.
pub(crate) fn missing_auth_error(kind: ForgeKind, host: &str) -> CliError {
    let vars = env_var_hint(kind);
    CliError::Forge(format!(
        "authentication required for {} ({host}): no token found in {vars} or Git credential helper",
        kind.as_str()
    ))
}

/// Returns the human-readable list of token environment variables for `kind`.
pub(crate) const fn env_var_hint(kind: ForgeKind) -> &'static str {
    match kind {
        ForgeKind::GitHub => "ORD_GITHUB_TOKEN / GITHUB_TOKEN / GH_TOKEN",
        ForgeKind::GitLab => "ORD_GITLAB_TOKEN / GITLAB_TOKEN / GL_TOKEN",
        ForgeKind::Gitea => "ORD_GITEA_TOKEN / GITEA_TOKEN",
        ForgeKind::Forgejo => "ORD_FORGEJO_TOKEN / FORGEJO_TOKEN / GITEA_TOKEN",
        ForgeKind::AzureDevOps => {
            "ORD_AZURE_DEVOPS_TOKEN / AZURE_DEVOPS_EXT_PAT / SYSTEM_ACCESSTOKEN"
        }
        ForgeKind::Bitbucket => {
            "ORD_BITBUCKET_TOKEN / BITBUCKET_TOKEN (or BITBUCKET_USERNAME + BITBUCKET_APP_PASSWORD)"
        }
        ForgeKind::BitbucketDataCenter => {
            "ORD_BITBUCKET_DC_TOKEN / BITBUCKET_DC_TOKEN / BITBUCKET_TOKEN"
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    crate::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn resolve_env_auth(kind: ForgeKind) -> Option<ForgeAuth> {
    match kind {
        ForgeKind::GitHub => ["ORD_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"]
            .into_iter()
            .find_map(non_empty_env)
            .map(ForgeAuth::Bearer),
        ForgeKind::GitLab => ["ORD_GITLAB_TOKEN", "GITLAB_TOKEN", "GL_TOKEN"]
            .into_iter()
            .find_map(non_empty_env)
            .map(ForgeAuth::PrivateToken),
        ForgeKind::Gitea => ["ORD_GITEA_TOKEN", "GITEA_TOKEN"]
            .into_iter()
            .find_map(non_empty_env)
            .map(ForgeAuth::Token),
        ForgeKind::Forgejo => [
            "ORD_FORGEJO_TOKEN",
            "FORGEJO_TOKEN",
            "ORD_GITEA_TOKEN",
            "GITEA_TOKEN",
        ]
        .into_iter()
        .find_map(non_empty_env)
        .map(ForgeAuth::Token),
        ForgeKind::AzureDevOps => {
            if let Some(pat) = ["ORD_AZURE_DEVOPS_TOKEN", "AZURE_DEVOPS_EXT_PAT"]
                .into_iter()
                .find_map(non_empty_env)
            {
                return Some(ForgeAuth::Basic {
                    username: String::new(),
                    password: pat,
                });
            }
            non_empty_env("SYSTEM_ACCESSTOKEN").map(ForgeAuth::Bearer)
        }
        ForgeKind::Bitbucket => {
            if let Some(tok) = ["ORD_BITBUCKET_TOKEN", "BITBUCKET_TOKEN"]
                .into_iter()
                .find_map(non_empty_env)
            {
                return Some(ForgeAuth::Bearer(tok));
            }
            if let (Some(username), Some(password)) = (
                non_empty_env("BITBUCKET_USERNAME"),
                ["BITBUCKET_APP_PASSWORD", "BITBUCKET_PASSWORD"]
                    .into_iter()
                    .find_map(non_empty_env),
            ) {
                return Some(ForgeAuth::Basic { username, password });
            }
            None
        }
        ForgeKind::BitbucketDataCenter => [
            "ORD_BITBUCKET_DC_TOKEN",
            "BITBUCKET_DC_TOKEN",
            "ORD_BITBUCKET_TOKEN",
            "BITBUCKET_TOKEN",
        ]
        .into_iter()
        .find_map(non_empty_env)
        .map(ForgeAuth::Bearer),
    }
}

fn resolve_git_credential(kind: ForgeKind, host: &str) -> Option<ForgeAuth> {
    if crate::forge::runner::has_active_test_hook() {
        return None;
    }
    if matches!(
        non_empty_env(DISABLE_GIT_CREDENTIAL_HELPER_ENV).as_deref(),
        Some("1" | "true" | "TRUE" | "yes")
    ) {
        return None;
    }
    if host.is_empty() || host.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'=') {
        return None;
    }

    let git_exe = crate::env::var_os("ORD_GIT").unwrap_or_else(|| "git".into());
    let mut cmd = Command::new(git_exe);
    cmd.args(["credential", "fill"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::env::apply_to_command(&mut cmd);

    let mut child = cmd.spawn().ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "protocol=https\nhost={host}\n");
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut username = String::new();
    let mut password = String::new();
    for line in stdout.lines() {
        if let Some(u) = line.strip_prefix("username=") {
            username = u.trim().to_owned();
        } else if let Some(p) = line.strip_prefix("password=") {
            password = p.trim().to_owned();
        }
    }
    if password.is_empty() {
        return None;
    }

    Some(match kind {
        ForgeKind::Bitbucket => {
            if username.is_empty() || username == "x-token-auth" {
                ForgeAuth::Bearer(password)
            } else {
                ForgeAuth::Basic { username, password }
            }
        }
        ForgeKind::AzureDevOps => ForgeAuth::Basic { username, password },
        ForgeKind::GitLab => ForgeAuth::PrivateToken(password),
        ForgeKind::Gitea | ForgeKind::Forgejo => ForgeAuth::Token(password),
        ForgeKind::GitHub | ForgeKind::BitbucketDataCenter => ForgeAuth::Bearer(password),
    })
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        if let Some(&c) = TABLE.get(((triple >> 18) & 0x3f) as usize) {
            out.push(char::from(c));
        }
        if let Some(&c) = TABLE.get(((triple >> 12) & 0x3f) as usize) {
            out.push(char::from(c));
        }
        if chunk.len() > 1 {
            if let Some(&c) = TABLE.get(((triple >> 6) & 0x3f) as usize) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            if let Some(&c) = TABLE.get((triple & 0x3f) as usize) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;

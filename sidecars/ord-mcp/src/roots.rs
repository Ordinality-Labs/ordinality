//! MCP 2025-06-18 Roots URI validation, discovery cache, and per-call repository resolution.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::client::ClientError;
use crate::protocol::{RootEntry, ToolDefinition};

/// Maximum time a worker thread waits for an in-flight `roots/list` response before
/// falling back to the last known root set.
const ROOTS_WAIT_TIMEOUT: Duration = Duration::from_millis(500);

/// Validated MCP root entry with its canonical filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRoot {
    pub uri: String,
    pub name: Option<String>,
    pub canonical_path: PathBuf,
}

/// Errors returned when validating a `file://` root URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootUriError {
    UnsupportedScheme(String),
    UnsupportedHost(String),
    InvalidEncoding(String),
    NotAbsolute(String),
    NotFound { uri: String, detail: String },
    NotDirectory(String),
}

impl fmt::Display for RootUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(uri) => {
                write!(f, "root URI `{uri}` must use the `file://` scheme")
            }
            Self::UnsupportedHost(uri) => {
                write!(
                    f,
                    "root URI `{uri}` has a non-local host (only empty host or `localhost` is allowed)"
                )
            }
            Self::InvalidEncoding(uri) => {
                write!(
                    f,
                    "root URI `{uri}` contains invalid percent-encoding or NUL byte"
                )
            }
            Self::NotAbsolute(uri) => {
                write!(f, "root URI `{uri}` does not resolve to an absolute path")
            }
            Self::NotFound { uri, detail } => {
                write!(f, "root URI `{uri}` cannot be resolved on disk: {detail}")
            }
            Self::NotDirectory(uri) => {
                write!(f, "root URI `{uri}` does not point to a directory")
            }
        }
    }
}

impl std::error::Error for RootUriError {}

/// Parses and validates a `file://` URI, returning its canonical directory path.
///
/// Rejects non-`file://` schemes, remote hosts, malformed percent-encoding,
/// NUL bytes, non-absolute paths, missing paths, and non-directories.
pub fn parse_and_validate_file_uri(uri: &str) -> Result<PathBuf, RootUriError> {
    let rest = uri
        .strip_prefix("file://")
        .ok_or_else(|| RootUriError::UnsupportedScheme(uri.to_owned()))?;

    let path_part = if rest.starts_with('/') {
        rest
    } else if let Some(after_localhost) = rest.strip_prefix("localhost/") {
        // Re-include the leading slash via slice from `rest`.
        &rest["localhost".len()..rest.len() - after_localhost.len() + after_localhost.len()]
    } else {
        return Err(RootUriError::UnsupportedHost(uri.to_owned()));
    };

    // Strip any query or fragment if present.
    let path_no_query = path_part.split(['?', '#']).next().unwrap_or(path_part);

    let decoded = percent_decode(path_no_query)
        .ok_or_else(|| RootUriError::InvalidEncoding(uri.to_owned()))?;

    if decoded.contains('\0') {
        return Err(RootUriError::InvalidEncoding(uri.to_owned()));
    }

    let normalized = normalize_windows_drive_path(&decoded);
    let path = Path::new(normalized.as_ref());
    if !path.is_absolute() {
        return Err(RootUriError::NotAbsolute(uri.to_owned()));
    }

    let canonical = fs::canonicalize(path).map_err(|err| RootUriError::NotFound {
        uri: uri.to_owned(),
        detail: err.to_string(),
    })?;

    if !fs::metadata(&canonical).is_ok_and(|m| m.is_dir()) {
        return Err(RootUriError::NotDirectory(uri.to_owned()));
    }

    Ok(canonical)
}

fn normalize_windows_drive_path(decoded: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            return std::borrow::Cow::Owned(decoded[1..].to_owned());
        }
    }
    std::borrow::Cow::Borrowed(decoded)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Converts a canonical filesystem path into a `file://` URI string.
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = if cfg!(windows) {
        let replaced = raw.replace('\\', "/");
        if replaced.starts_with('/') {
            replaced
        } else {
            format!("/{replaced}")
        }
    } else {
        raw.into_owned()
    };
    let mut encoded = String::with_capacity("file://".len() + normalized.len());
    encoded.push_str("file://");
    for b in normalized.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':') {
            encoded.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{b:02X}");
        }
    }
    encoded
}

/// Injects the optional `root` property into the input schema of every MCP tool.
pub(crate) fn attach_root_schema(tools: &mut [ToolDefinition]) {
    let root_prop = json!({
        "type": "string",
        "minLength": 1,
        "description": "Optional target repository root (`file://` URI) for multi-root MCP sessions. Ignored when `ord-mcp` was launched with an explicit `--repo` flag."
    });
    for tool in tools {
        if let Some(props) = tool
            .input_schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
        {
            props.insert("root".to_owned(), root_prop.clone());
        }
    }
}

#[derive(Debug, Default)]
struct RootsState {
    client_supports_roots: bool,
    discovered: Vec<DiscoveredRoot>,
    current_generation: u64,
    pending_generation: Option<u64>,
    shutdown: bool,
}

/// Thread-safe registry of MCP roots discovered via `roots/list`.
#[derive(Debug, Default)]
pub struct RootsManager {
    state: Mutex<RootsState>,
    changed: Condvar,
}

impl RootsManager {
    /// Creates an empty roots manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records whether the MCP client advertised `capabilities.roots` during `initialize`.
    pub fn set_client_supports_roots(&self, supported: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.client_supports_roots = supported;
    }

    /// Returns `true` if the client advertised `capabilities.roots`.
    pub fn client_supports_roots(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.client_supports_roots
    }

    /// Marks a new `roots/list` request as in-flight and returns its generation number.
    pub fn begin_refresh(&self) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next_gen = guard.pending_generation.unwrap_or(guard.current_generation) + 1;
        guard.pending_generation = Some(next_gen);
        next_gen
    }

    /// Applies the validated `roots/list` response for `generation`, ignoring stale responses.
    pub fn apply_roots_response(&self, generation: u64, entries: Vec<RootEntry>) {
        let mut validated = Vec::new();
        for entry in entries {
            match parse_and_validate_file_uri(&entry.uri) {
                Ok(canonical_path) => {
                    validated.push(DiscoveredRoot {
                        uri: entry.uri,
                        name: entry.name,
                        canonical_path,
                    });
                }
                Err(err) => {
                    eprintln!("ord-mcp: ignoring invalid MCP root `{}`: {err}", entry.uri);
                }
            }
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if generation >= guard.current_generation {
            guard.discovered = validated;
            guard.current_generation = generation;
            if guard.pending_generation.is_some_and(|p| p <= generation) {
                guard.pending_generation = None;
            }
        }
        self.changed.notify_all();
    }

    /// Marks an in-flight `roots/list` request as failed without clobbering prior roots.
    pub fn fail_refresh(&self, generation: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pending_generation.is_some_and(|p| p <= generation) {
            guard.pending_generation = None;
        }
        self.changed.notify_all();
    }

    /// Signals shutdown so any threads waiting on an in-flight `roots/list` wake immediately.
    pub fn shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown = true;
        guard.pending_generation = None;
        self.changed.notify_all();
    }

    /// Returns a snapshot of currently discovered roots, waiting briefly if a `roots/list`
    /// refresh is currently in-flight.
    pub fn snapshot_roots(&self) -> Vec<DiscoveredRoot> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + ROOTS_WAIT_TIMEOUT;
        while guard.pending_generation.is_some() && !guard.shutdown {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline.saturating_duration_since(now);
            let (new_guard, result) = self
                .changed
                .wait_timeout(guard, wait)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
            if result.timed_out() {
                break;
            }
        }
        guard.discovered.clone()
    }

    /// Resolves the target repository directory for a single tool call or resource read.
    ///
    /// Precedence:
    /// 1. Explicit `--repo` CLI flag (`explicit_repo`)
    /// 2. Explicit per-call `root` argument (`per_call_root`, validated `file://` URI
    ///    confined to discovered MCP roots when roots are supported/present, or to
    ///    canonicalized `fallback_dir` otherwise)
    /// 3. Single discovered MCP root
    /// 4. Current working directory fallback (`fallback_dir`)
    ///
    /// When multiple MCP roots are discovered and neither `--repo` nor `root` is provided,
    /// returns a structured `ClientError` listing the discovered root URIs.
    pub fn resolve_target_repo(
        &self,
        explicit_repo: Option<&Path>,
        per_call_root: Option<&str>,
        fallback_dir: &Path,
        command: &str,
    ) -> Result<PathBuf, ClientError> {
        if let Some(repo) = explicit_repo {
            return Ok(repo.to_path_buf());
        }

        if let Some(root_uri) = per_call_root {
            let canonical = parse_and_validate_file_uri(root_uri).map_err(|err| {
                ClientError::root_error(
                    command,
                    "invalid_root",
                    err.to_string(),
                    "pass a valid `file://` URI pointing to an existing repository directory",
                    Some(json!({ "root": root_uri })),
                )
            })?;
            let roots = self.snapshot_roots();
            self.verify_per_call_root_containment(
                root_uri,
                &canonical,
                &roots,
                fallback_dir,
                command,
            )?;
            return Ok(canonical);
        }

        let roots = self.snapshot_roots();
        match roots.as_slice() {
            [] => Ok(fallback_dir.to_path_buf()),
            [single] => Ok(single.canonical_path.clone()),
            many => {
                let uris: Vec<String> = many.iter().map(|r| r.uri.clone()).collect();
                let listed = uris.join(", ");
                Err(ClientError::root_error(
                    command,
                    "ambiguous_root",
                    format!(
                        "multiple MCP roots are active ({}); specify the `root` argument to select a target repository",
                        listed
                    ),
                    format!(
                        "pass `root` set to one of the discovered MCP root URIs: {listed}"
                    ),
                    Some(json!({ "roots": uris })),
                ))
            }
        }
    }

    fn verify_per_call_root_containment(
        &self,
        root_uri: &str,
        canonical: &Path,
        roots: &[DiscoveredRoot],
        fallback_dir: &Path,
        command: &str,
    ) -> Result<(), ClientError> {
        if self.client_supports_roots() || !roots.is_empty() {
            if roots
                .iter()
                .any(|root| canonical.starts_with(&root.canonical_path))
            {
                return Ok(());
            }
            let uris: Vec<String> = roots.iter().map(|r| r.uri.clone()).collect();
            let (message, hint) = if uris.is_empty() {
                (
                    format!(
                        "requested root `{root_uri}` is not allowed because no MCP roots are currently authorized"
                    ),
                    "ensure the MCP client exposes at least one allowed root via `roots/list`, or omit `root`"
                        .to_owned(),
                )
            } else {
                let listed = uris.join(", ");
                (
                    format!(
                        "requested root `{root_uri}` is outside the allowed MCP roots ({listed})"
                    ),
                    format!(
                        "pass `root` set to one of the allowed MCP root URIs (or a subdirectory): {listed}"
                    ),
                )
            };
            return Err(ClientError::root_error(
                command,
                "root_not_allowed",
                message,
                hint,
                Some(json!({
                    "root": root_uri,
                    "allowed_roots": uris,
                })),
            ));
        }

        let canonical_fallback = fs::canonicalize(fallback_dir).map_err(|err| {
            ClientError::root_error(
                command,
                "root_not_allowed",
                format!(
                    "requested root `{root_uri}` cannot be verified because the server fallback directory cannot be resolved: {err}"
                ),
                "omit `root` or start `ord-mcp` in an existing repository directory",
                Some(json!({
                    "root": root_uri,
                    "allowed_roots": [],
                })),
            )
        })?;

        if canonical.starts_with(&canonical_fallback) {
            return Ok(());
        }

        let fallback_uri = path_to_file_uri(&canonical_fallback);
        Err(ClientError::root_error(
            command,
            "root_not_allowed",
            format!(
                "requested root `{root_uri}` is outside the allowed server root ({fallback_uri})"
            ),
            format!("pass `root` set to `{fallback_uri}` (or a subdirectory), or omit `root`"),
            Some(json!({
                "root": root_uri,
                "allowed_roots": [fallback_uri],
            })),
        ))
    }
}

//! Native local-only workspaces with durable 16-byte random identities
//! (`docs/m9/requirements.md` R12–R14, `docs/m9/design.md` Section 3).
//!
//! All workspace metadata is stored in local-only canonical bounded UTF-8 JSON
//! files under `.ord` and never enters any M8 signed record, `DomainTag`,
//! `View` version, or `pqvcs/localop/v1` op code.

pub mod durability;
mod json_parse;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::json::JsonWriter;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;

/// Reserved branch prefix for linked workspace heads in `View`.
pub(crate) const WORKSPACE_BRANCH_PREFIX: &str = "workspace:";
/// Reserved branch prefix as raw bytes.
pub(crate) const WORKSPACE_BRANCH_PREFIX_BYTES: &[u8] = b"workspace:";
/// File name of the link file inside a linked workspace's `.ord/` directory.
pub const WORKSPACE_LINK_FILE: &str = "workspace-link";
/// Directory under `<shared>/.ord/` holding per-workspace state directories.
pub const WORKSPACES_DIR: &str = "workspaces";
/// File name of the workspace state file inside `<shared>/.ord/workspaces/<id>/`.
pub const WORKSPACE_STATE_FILE: &str = "state";
/// File name of the per-workspace lock file inside `<shared>/.ord/workspaces/<id>/`.
pub(crate) const WORKSPACE_LOCK_FILE: &str = "lock";
/// Directory under `<shared>/.ord/` holding multi-step recovery journals.
pub const RECOVERY_DIR: &str = "recovery";

/// Schema identifier for `workspace-link`.
pub(crate) const WORKSPACE_LINK_SCHEMA: &str = "pqvcs/workspace-link/v1";
/// Schema identifier for workspace state files.
pub(crate) const WORKSPACE_STATE_SCHEMA: &str = "pqvcs/workspace-state/v1";
/// Schema identifier for multi-step recovery journals.
pub const RECOVERY_JOURNAL_SCHEMA: &str = "pqvcs/recovery-journal/v1";

/// Maximum byte length of `workspace-link` (4 KiB).
pub const MAX_WORKSPACE_LINK_BYTES: usize = 4_096;
/// Maximum byte length of other local workspace files (64 KiB).
pub(crate) const MAX_LOCAL_WORKSPACE_FILE_BYTES: usize = 65_536;
/// Maximum UTF-8 byte length of a workspace name.
pub(crate) const MAX_WORKSPACE_NAME_BYTES: usize = 128;

/// A durable 16-byte random workspace identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(pub [u8; 16]);

impl WorkspaceId {
    /// Generates a new random 16-byte workspace identifier.
    pub fn random() -> Result<Self, CliError> {
        Ok(Self(pqvcs_kernel::history::ChangeId::random()?.0))
    }

    /// Encodes this identifier as 32 lowercase hexadecimal digits.
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// Parses 32 lowercase hexadecimal digits as a [`WorkspaceId`].
    pub fn parse_hex(s: &str) -> Option<Self> {
        if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut bytes = [0u8; 16];
        hex::decode_to_slice(s, &mut bytes).ok()?;
        Some(Self(bytes))
    }
}

/// Role of a workspace within a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceRole {
    /// The primary workspace at the repository's `.ord` root (may be Git-colocated).
    Primary,
    /// A linked local-only workspace pointing to the shared `.ord` directory.
    Linked,
}

impl WorkspaceRole {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Linked => "linked",
        }
    }

    /// Parses a role string strictly.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "primary" => Some(Self::Primary),
            "linked" => Some(Self::Linked),
            _ => None,
        }
    }
}

/// Active linked workspace metadata attached to an opened [`crate::repo::Repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceHandle {
    /// Durable 16-byte workspace identifier.
    pub id: WorkspaceId,
    /// Unique workspace name.
    pub name: String,
    /// Reserved View branch name `workspace:<name>` as UTF-8 bytes.
    pub branch: Vec<u8>,
    /// Per-workspace local state directory `<shared>/.ord/workspaces/<id-hex>`.
    pub state_dir: PathBuf,
    /// Linked workspace's `.ord` directory holding `workspace-link`.
    pub link_dir: PathBuf,
}

/// Parsed contents of `<linked_root>/.ord/workspace-link` (`pqvcs/workspace-link/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLink {
    /// Durable 16-byte workspace identifier.
    pub id: WorkspaceId,
    /// Absolute path to the shared `.ord` repository directory.
    pub shared_dir: PathBuf,
}

impl WorkspaceLink {
    /// Renders canonical minified sorted-key UTF-8 JSON with trailing LF.
    pub fn render(&self) -> Result<String, CliError> {
        let shared = self.shared_dir.to_str().ok_or_else(|| {
            CliError::Workspace("shared repository path is not valid UTF-8".to_owned())
        })?;
        let mut w = JsonWriter::with_capacity(256);
        w.object(|obj| {
            obj.field_str("id", &self.id.to_hex());
            obj.field_str("schema", WORKSPACE_LINK_SCHEMA);
            obj.field_str("shared_dir", shared);
        });
        let mut out = w.into_string();
        out.push('\n');
        if out.len() > MAX_WORKSPACE_LINK_BYTES {
            return Err(CliError::Workspace(format!(
                "workspace-link exceeds {} byte limit",
                MAX_WORKSPACE_LINK_BYTES
            )));
        }
        Ok(out)
    }

    /// Parses a `pqvcs/workspace-link/v1` file strictly, refusing unknown
    /// versions, missing/extra keys, or damaged JSON.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self, CliError> {
        let damaged = |detail: &str| {
            CliError::Workspace(format!(
                "damaged workspace-link at {}: {detail}; run 'ord workspace doctor' or 'ord workspace relink' to repair",
                escape(path.as_os_str().as_encoded_bytes())
            ))
        };
        if bytes.len() > MAX_WORKSPACE_LINK_BYTES {
            return Err(damaged("exceeds 4 KiB size limit"));
        }
        let map = json_parse::parse_object(bytes).map_err(damaged)?;
        for key in map.keys() {
            if !matches!(key.as_str(), "id" | "schema" | "shared_dir") {
                return Err(damaged("unknown field"));
            }
        }
        let schema = map
            .get("schema")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'schema'"))?;
        if schema != WORKSPACE_LINK_SCHEMA {
            return Err(CliError::Workspace(format!(
                "unsupported workspace-link version '{}' at {} (expected '{}'); upgrade ord or run 'ord workspace relink'",
                escape(schema.as_bytes()),
                escape(path.as_os_str().as_encoded_bytes()),
                WORKSPACE_LINK_SCHEMA
            )));
        }
        let id_str = map
            .get("id")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'id'"))?;
        let id = WorkspaceId::parse_hex(id_str)
            .ok_or_else(|| damaged("'id' must be 32 lowercase hex digits"))?;
        let shared_str = map
            .get("shared_dir")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'shared_dir'"))?;
        if shared_str.is_empty() || shared_str.contains('\0') {
            return Err(damaged("empty or invalid 'shared_dir'"));
        }
        Ok(Self {
            id,
            shared_dir: PathBuf::from(shared_str),
        })
    }

    /// Reads and parses `path` with the 4 KiB bound.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match read_bounded(path, MAX_WORKSPACE_LINK_BYTES as u64) {
            Ok(BoundedFile::Bytes(bytes)) => Self::parse(&bytes, path),
            Ok(BoundedFile::NotFound) => Err(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(io::ErrorKind::NotFound, "workspace-link not found"),
            }),
            Ok(BoundedFile::NotRegular) => Err(CliError::Workspace(format!(
                "workspace-link at {} is not a regular file; remove the symlink or special file and run 'ord workspace relink'",
                escape(path.as_os_str().as_encoded_bytes())
            ))),
            Ok(BoundedFile::TooLarge) => Err(CliError::Workspace(format!(
                "workspace-link at {} exceeds {} byte limit; run 'ord workspace doctor' to inspect",
                escape(path.as_os_str().as_encoded_bytes()),
                MAX_WORKSPACE_LINK_BYTES
            ))),
            Err(source) => Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Writes `self` atomically to `path` using durability steps B1–B3.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let rendered = self.render()?;
        durability::write_atomic_b1_b3(path, rendered.as_bytes())
    }
}

/// Parsed contents of `<shared>/.ord/workspaces/<id-hex>/state` (`pqvcs/workspace-state/v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceState {
    /// Durable 16-byte random workspace identifier.
    pub id: WorkspaceId,
    /// Unique workspace name.
    pub name: String,
    /// Primary or linked role.
    pub role: WorkspaceRole,
    /// Workspace owner label (for example OS username or `"local"`).
    pub owner: String,
    /// Recorded working-copy root path.
    pub root: String,
    /// Integration target branch name (for example `"main"`).
    pub integration_target: String,
    /// Reserved View branch name (`Some("workspace:<name>")` for linked, `None` for primary).
    pub branch: Option<String>,
    /// Creation time in milliseconds since the Unix epoch.
    pub created_ms: u64,
}

impl WorkspaceState {
    /// Renders canonical minified sorted-key UTF-8 JSON with trailing LF.
    pub fn render(&self) -> Result<String, CliError> {
        let mut w = JsonWriter::with_capacity(512);
        w.object(|obj| {
            obj.field_opt_str("branch", self.branch.as_deref());
            obj.field_u64("created_ms", self.created_ms);
            obj.field_str("id", &self.id.to_hex());
            obj.field_str("integration_target", &self.integration_target);
            obj.field_str("name", &self.name);
            obj.field_str("owner", &self.owner);
            obj.field_str("role", self.role.as_str());
            obj.field_str("root", &self.root);
            obj.field_str("schema", WORKSPACE_STATE_SCHEMA);
        });
        let mut out = w.into_string();
        out.push('\n');
        if out.len() > MAX_LOCAL_WORKSPACE_FILE_BYTES {
            return Err(CliError::Workspace(format!(
                "workspace state exceeds {} byte limit",
                MAX_LOCAL_WORKSPACE_FILE_BYTES
            )));
        }
        Ok(out)
    }

    /// Parses a `pqvcs/workspace-state/v1` file strictly, refusing unknown
    /// versions, missing/extra keys, or damaged JSON.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self, CliError> {
        let damaged = |detail: &str| {
            CliError::Workspace(format!(
                "damaged workspace state at {}: {detail}; run 'ord workspace doctor' to inspect and recover",
                escape(path.as_os_str().as_encoded_bytes())
            ))
        };
        if bytes.len() > MAX_LOCAL_WORKSPACE_FILE_BYTES {
            return Err(damaged("exceeds 64 KiB size limit"));
        }
        let map = json_parse::parse_object(bytes).map_err(damaged)?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "branch"
                    | "created_ms"
                    | "id"
                    | "integration_target"
                    | "name"
                    | "owner"
                    | "role"
                    | "root"
                    | "schema"
            ) {
                return Err(damaged("unknown field"));
            }
        }
        let schema = map
            .get("schema")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'schema'"))?;
        if schema != WORKSPACE_STATE_SCHEMA {
            return Err(CliError::Workspace(format!(
                "unsupported workspace state version '{}' at {} (expected '{}'); upgrade ord or run 'ord workspace doctor'",
                escape(schema.as_bytes()),
                escape(path.as_os_str().as_encoded_bytes()),
                WORKSPACE_STATE_SCHEMA
            )));
        }
        let id_str = map
            .get("id")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'id'"))?;
        let id = WorkspaceId::parse_hex(id_str)
            .ok_or_else(|| damaged("'id' must be 32 lowercase hex digits"))?;
        let name = map
            .get("name")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'name'"))?
            .to_owned();
        if name.is_empty() {
            return Err(damaged("empty 'name'"));
        }
        let role_str = map
            .get("role")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'role'"))?;
        let role = WorkspaceRole::parse(role_str).ok_or_else(|| damaged("invalid 'role'"))?;
        let owner = map
            .get("owner")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'owner'"))?
            .to_owned();
        let root = map
            .get("root")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'root'"))?
            .to_owned();
        if root.is_empty() {
            return Err(damaged("empty 'root'"));
        }
        let integration_target = map
            .get("integration_target")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'integration_target'"))?
            .to_owned();
        let branch = match map.get("branch") {
            Some(v) => v.as_opt_str().map_err(damaged)?.map(str::to_owned),
            None => return Err(damaged("missing 'branch'")),
        };
        let created_ms = map
            .get("created_ms")
            .and_then(json_parse::JsonValue::as_u64)
            .ok_or_else(|| damaged("missing or invalid 'created_ms'"))?;

        if role == WorkspaceRole::Linked {
            let expected_branch = workspace_branch_name(&name);
            if branch.as_deref() != Some(expected_branch.as_str()) {
                return Err(damaged("linked workspace 'branch' does not match 'name'"));
            }
        }
        Ok(Self {
            id,
            name,
            role,
            owner,
            root,
            integration_target,
            branch,
            created_ms,
        })
    }

    /// Reads and parses `path` with the 64 KiB bound.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match read_bounded(path, MAX_LOCAL_WORKSPACE_FILE_BYTES as u64) {
            Ok(BoundedFile::Bytes(bytes)) => Self::parse(&bytes, path),
            Ok(BoundedFile::NotFound) => Err(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(io::ErrorKind::NotFound, "workspace state not found"),
            }),
            Ok(BoundedFile::NotRegular) => Err(CliError::Workspace(format!(
                "workspace state at {} is not a regular file; run 'ord workspace doctor' to inspect",
                escape(path.as_os_str().as_encoded_bytes())
            ))),
            Ok(BoundedFile::TooLarge) => Err(CliError::Workspace(format!(
                "workspace state at {} exceeds {} byte limit; run 'ord workspace doctor' to inspect",
                escape(path.as_os_str().as_encoded_bytes()),
                MAX_LOCAL_WORKSPACE_FILE_BYTES
            ))),
            Err(source) => Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Writes `self` atomically to `path` using durability steps B1–B3.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let rendered = self.render()?;
        durability::write_atomic_b1_b3(path, rendered.as_bytes())
    }
}

/// Multi-step recovery journal (`pqvcs/recovery-journal/v1`) persisted under
/// `<shared>/.ord/recovery/<id-hex>` so crashes during multi-step recovery or
/// `ord workspace forget --force` resume without duplicating operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryJournal {
    /// Workspace identifier being recovered or forgotten.
    pub workspace_id: WorkspaceId,
    /// Action name (e.g. `"forget-force"`).
    pub action: String,
    /// Whether the rescue snapshot operation has already been recorded.
    pub rescue_recorded: bool,
    /// Optional hex Op_ID of the recorded rescue operation.
    pub rescue_op_id: Option<String>,
    /// Whether the `workspace:<name>` branch has already been removed from `View`.
    pub branch_removed: bool,
    /// Creation timestamp in milliseconds since Unix epoch.
    pub created_ms: u64,
}

impl RecoveryJournal {
    /// Renders canonical minified sorted-key UTF-8 JSON with trailing LF.
    pub fn render(&self) -> Result<String, CliError> {
        let mut w = JsonWriter::with_capacity(256);
        w.object(|obj| {
            obj.field_str("action", &self.action);
            obj.field_bool("branch_removed", self.branch_removed);
            obj.field_u64("created_ms", self.created_ms);
            obj.field_opt_str("rescue_op_id", self.rescue_op_id.as_deref());
            obj.field_bool("rescue_recorded", self.rescue_recorded);
            obj.field_str("schema", RECOVERY_JOURNAL_SCHEMA);
            obj.field_str("workspace_id", &self.workspace_id.to_hex());
        });
        let mut out = w.into_string();
        out.push('\n');
        if out.len() > MAX_LOCAL_WORKSPACE_FILE_BYTES {
            return Err(CliError::Workspace(
                "recovery journal exceeds 64 KiB limit".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Parses a `pqvcs/recovery-journal/v1` file strictly.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self, CliError> {
        let damaged = |detail: &str| {
            CliError::Workspace(format!(
                "damaged recovery journal at {}: {detail}; run 'ord workspace doctor' to inspect",
                escape(path.as_os_str().as_encoded_bytes())
            ))
        };
        if bytes.len() > MAX_LOCAL_WORKSPACE_FILE_BYTES {
            return Err(damaged("exceeds 64 KiB size limit"));
        }
        let map = json_parse::parse_object(bytes).map_err(damaged)?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "action"
                    | "branch_removed"
                    | "created_ms"
                    | "rescue_op_id"
                    | "rescue_recorded"
                    | "schema"
                    | "workspace_id"
            ) {
                return Err(damaged("unknown field"));
            }
        }
        let schema = map
            .get("schema")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'schema'"))?;
        if schema != RECOVERY_JOURNAL_SCHEMA {
            return Err(CliError::Workspace(format!(
                "unsupported recovery journal version '{}' at {} (expected '{}')",
                escape(schema.as_bytes()),
                escape(path.as_os_str().as_encoded_bytes()),
                RECOVERY_JOURNAL_SCHEMA
            )));
        }
        let ws_str = map
            .get("workspace_id")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'workspace_id'"))?;
        let workspace_id = WorkspaceId::parse_hex(ws_str)
            .ok_or_else(|| damaged("'workspace_id' must be 32 lowercase hex digits"))?;
        let action = map
            .get("action")
            .and_then(json_parse::JsonValue::as_str)
            .ok_or_else(|| damaged("missing or invalid 'action'"))?
            .to_owned();
        let rescue_recorded = map
            .get("rescue_recorded")
            .and_then(json_parse::JsonValue::as_bool)
            .ok_or_else(|| damaged("missing or invalid 'rescue_recorded'"))?;
        let rescue_op_id = match map.get("rescue_op_id") {
            Some(v) => v.as_opt_str().map_err(damaged)?.map(str::to_owned),
            None => return Err(damaged("missing 'rescue_op_id'")),
        };
        let branch_removed = map
            .get("branch_removed")
            .and_then(json_parse::JsonValue::as_bool)
            .ok_or_else(|| damaged("missing or invalid 'branch_removed'"))?;
        let created_ms = map
            .get("created_ms")
            .and_then(json_parse::JsonValue::as_u64)
            .ok_or_else(|| damaged("missing or invalid 'created_ms'"))?;
        Ok(Self {
            workspace_id,
            action,
            rescue_recorded,
            rescue_op_id,
            branch_removed,
            created_ms,
        })
    }

    /// Reads and parses a recovery journal if it exists.
    pub fn load_optional(path: &Path) -> Result<Option<Self>, CliError> {
        match read_bounded(path, MAX_LOCAL_WORKSPACE_FILE_BYTES as u64) {
            Ok(BoundedFile::Bytes(bytes)) => Self::parse(&bytes, path).map(Some),
            Ok(BoundedFile::NotFound) => Ok(None),
            Ok(BoundedFile::NotRegular) => Err(CliError::Workspace(format!(
                "recovery journal at {} is not a regular file",
                escape(path.as_os_str().as_encoded_bytes())
            ))),
            Ok(BoundedFile::TooLarge) => Err(CliError::Workspace(format!(
                "recovery journal at {} exceeds {} byte limit",
                escape(path.as_os_str().as_encoded_bytes()),
                MAX_LOCAL_WORKSPACE_FILE_BYTES
            ))),
            Err(source) => Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Writes `self` atomically using B1–B3.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let rendered = self.render()?;
        durability::write_atomic_b1_b3(path, rendered.as_bytes())
    }
}

/// Returns `true` if `branch` uses the reserved `workspace:` prefix.
pub fn is_workspace_branch(branch: &[u8]) -> bool {
    branch.starts_with(WORKSPACE_BRANCH_PREFIX_BYTES)
}

/// Extracts the workspace name from a `workspace:<name>` branch.
pub fn workspace_name_from_branch(branch: &[u8]) -> Option<&str> {
    let rest = branch.strip_prefix(WORKSPACE_BRANCH_PREFIX_BYTES)?;
    let name = std::str::from_utf8(rest).ok()?;
    (!name.is_empty()).then_some(name)
}

/// Formats the reserved View branch name `workspace:<name>`.
pub fn workspace_branch_name(name: &str) -> String {
    format!("{WORKSPACE_BRANCH_PREFIX}{name}")
}

/// Validates a linked workspace name (same safety rules as branch names;
/// refuses reserved `workspace:` and `parked:` prefixes and `"primary"`).
pub fn validate_workspace_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(CliError::Workspace(
            "workspace name must not be empty".to_owned(),
        ));
    }
    if name.len() > MAX_WORKSPACE_NAME_BYTES {
        return Err(CliError::Workspace(format!(
            "workspace name exceeds {} bytes",
            MAX_WORKSPACE_NAME_BYTES
        )));
    }
    if name == "primary" {
        return Err(CliError::Workspace(
            "workspace name 'primary' is reserved for the primary workspace".to_owned(),
        ));
    }
    if name.starts_with(WORKSPACE_BRANCH_PREFIX) || name.starts_with("parked:") {
        return Err(CliError::Workspace(format!(
            "workspace name '{}' uses a reserved prefix",
            escape(name.as_bytes())
        )));
    }
    if name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name.contains("..")
        || name.contains('\\')
        || name.contains(':')
        || name.starts_with('-')
    {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': must not contain '..', ':', '\\', leading '-', or leading/trailing '/'",
            escape(name.as_bytes())
        )));
    }
    if name
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'~' | b'^' | b'?' | b'*' | b'['))
    {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': contains whitespace, control, or ref-metacharacters",
            escape(name.as_bytes())
        )));
    }
    Ok(())
}

/// Rejects user-supplied branch names that use the reserved `workspace:` prefix.
pub fn reject_reserved_branch_name(branch: &[u8]) -> Result<(), CliError> {
    if is_workspace_branch(branch) {
        return Err(CliError::Workspace(format!(
            "branch name '{}' is reserved for native workspaces (prefix '{}')",
            escape(branch),
            WORKSPACE_BRANCH_PREFIX
        )));
    }
    Ok(())
}

/// Path to `<shared>/.ord/workspaces`.
pub(crate) fn workspaces_dir(shared_ord_dir: &Path) -> PathBuf {
    shared_ord_dir.join(WORKSPACES_DIR)
}

/// Path to `<shared>/.ord/workspaces/<id-hex>`.
pub fn workspace_state_dir(shared_ord_dir: &Path, id: WorkspaceId) -> PathBuf {
    workspaces_dir(shared_ord_dir).join(id.to_hex())
}

/// Path to `<shared>/.ord/workspaces/<id-hex>/state`.
pub fn workspace_state_path(shared_ord_dir: &Path, id: WorkspaceId) -> PathBuf {
    workspace_state_dir(shared_ord_dir, id).join(WORKSPACE_STATE_FILE)
}

/// Path to `<shared>/.ord/workspaces/<id-hex>/lock`.
pub fn workspace_lock_path(shared_ord_dir: &Path, id: WorkspaceId) -> PathBuf {
    workspace_state_dir(shared_ord_dir, id).join(WORKSPACE_LOCK_FILE)
}

/// Path to `<shared>/.ord/recovery/<id-hex>`.
pub fn recovery_journal_path(shared_ord_dir: &Path, id: WorkspaceId) -> PathBuf {
    shared_ord_dir.join(RECOVERY_DIR).join(id.to_hex())
}

/// Default workspace owner string derived from the current OS environment.
pub fn default_owner() -> String {
    for key in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return trimmed.to_owned();
            }
        }
    }
    "local".to_owned()
}

/// Diagnosis of a cross-OS foreign path (WSL `/mnt/<drive>/...` on Windows or
/// Windows `C:\...` on Linux).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignPathDiagnosis {
    /// Human-readable reason describing the cross-OS mismatch.
    pub reason: String,
    /// Suggested equivalent path on the current OS.
    pub mapped_path: String,
}

/// Detects whether `recorded_root` is a foreign-OS path for the current host
/// (WSL `/mnt/<drive>/...` on Windows, or Windows `<Drive>:\...` / `<Drive>:/...`
/// on Unix/Linux). Never rewrites the path automatically.
pub fn detect_foreign_path(recorded_root: &str) -> Option<ForeignPathDiagnosis> {
    detect_foreign_path_for_os(recorded_root, cfg!(windows))
}

/// Platform-parameterized helper for [`detect_foreign_path`], exposed for
/// deterministic cross-OS unit tests on both Linux and Windows.
pub(crate) fn detect_foreign_path_for_os(
    recorded_root: &str,
    host_is_windows: bool,
) -> Option<ForeignPathDiagnosis> {
    let bytes = recorded_root.as_bytes();
    if host_is_windows {
        // Detect WSL `/mnt/<drive>/...` or `/mnt/<drive>`
        if let Some(rest) = recorded_root.strip_prefix("/mnt/") {
            let mut chars = rest.chars();
            let drive = chars.next()?;
            if drive.is_ascii_alphabetic() {
                let tail = chars.as_str();
                if tail.is_empty() || tail.starts_with('/') {
                    let mapped = format!(
                        "{}:\\{}",
                        drive.to_ascii_uppercase(),
                        tail.trim_start_matches('/').replace('/', "\\")
                    );
                    return Some(ForeignPathDiagnosis {
                        reason: format!(
                            "WSL path '{recorded_root}' is not a native Windows path (host is Windows)"
                        ),
                        mapped_path: mapped,
                    });
                }
            }
        }
    } else {
        // Detect Windows `<Drive>:\...` or `<Drive>:/...` on Linux/Unix.
        let drive = bytes.first().copied()?;
        let colon = bytes.get(1).copied()?;
        let sep = bytes.get(2).copied();
        if drive.is_ascii_alphabetic() && colon == b':' && matches!(sep, Some(b'\\' | b'/') | None)
        {
            let rest = recorded_root.get(3..).unwrap_or("");
            let mapped = format!(
                "/mnt/{}/{}",
                char::from(drive).to_ascii_lowercase(),
                rest.replace('\\', "/")
            );
            return Some(ForeignPathDiagnosis {
                reason: format!(
                    "Windows path '{recorded_root}' is not a native Unix/WSL path (host is Unix)"
                ),
                mapped_path: mapped,
            });
        }
    }
    None
}

/// An entry discovered under `<shared>/.ord/workspaces/`.
#[derive(Debug)]
pub enum DiscoveredWorkspace {
    /// A valid parsed workspace state.
    Valid(WorkspaceState),
    /// A damaged or unknown-version workspace state entry.
    Damaged {
        /// Directory name under `workspaces/`.
        dir_name: String,
        /// Path to the state file.
        state_path: PathBuf,
        /// Exact error message.
        error: String,
    },
}

/// Lists all entries under `<shared>/.ord/workspaces/` in deterministic order
/// without mutating disk.
pub fn discover_workspaces(shared_ord_dir: &Path) -> Result<Vec<DiscoveredWorkspace>, CliError> {
    let dir = workspaces_dir(shared_ord_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(CliError::Io { path: dir, source });
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy().into_owned();
        // Skip temporary staging directories if any.
        if name_str.starts_with('.') {
            continue;
        }
        names.push((name_str, entry.path()));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(names.len());
    for (dir_name, entry_path) in names {
        let state_path = entry_path.join(WORKSPACE_STATE_FILE);
        match WorkspaceState::load(&state_path) {
            Ok(state) => {
                if state.id.to_hex() != dir_name {
                    out.push(DiscoveredWorkspace::Damaged {
                        dir_name,
                        state_path,
                        error: format!(
                            "workspace state id '{}' does not match directory name",
                            state.id.to_hex()
                        ),
                    });
                } else {
                    out.push(DiscoveredWorkspace::Valid(state));
                }
            }
            Err(err) => {
                out.push(DiscoveredWorkspace::Damaged {
                    dir_name,
                    state_path,
                    error: err.to_string(),
                });
            }
        }
    }
    Ok(out)
}

pub(crate) struct LinkedViewRebaser {
    latest: Option<pqvcs_kernel::history::View>,
}

impl LinkedViewRebaser {
    pub(crate) fn load(
        repo: &crate::repo::Repo,
        previous_view: Option<&pqvcs_kernel::hash::ObjectId>,
    ) -> Result<Self, CliError> {
        let latest = if repo.is_linked_workspace() {
            previous_view
                .map(|id| {
                    pqvcs_kernel::history::View::decode(&repo.store().get(id)?)
                        .map_err(|e| CliError::Kernel(e.into()))
                })
                .transpose()?
        } else {
            None
        };
        Ok(Self { latest })
    }

    pub(crate) fn previous_or_load(
        &self,
        repo: &crate::repo::Repo,
        previous_view: Option<&pqvcs_kernel::hash::ObjectId>,
    ) -> Result<Option<pqvcs_kernel::history::View>, CliError> {
        if let Some(view) = &self.latest {
            return Ok(Some(view.clone()));
        }
        previous_view
            .map(|id| {
                pqvcs_kernel::history::View::decode(&repo.store().get(id)?)
                    .map_err(|e| CliError::Kernel(e.into()))
            })
            .transpose()
    }

    pub(crate) fn effective<'a>(
        &mut self,
        repo: &crate::repo::Repo,
        proposed: &'a pqvcs_kernel::history::View,
        same_view: bool,
    ) -> Result<std::borrow::Cow<'a, pqvcs_kernel::history::View>, CliError> {
        if let Some(ref latest) = self.latest {
            let rebased = rebase_linked_view(repo, latest, proposed, same_view)?;
            self.latest = Some(rebased.clone());
            Ok(std::borrow::Cow::Owned(rebased))
        } else {
            Ok(std::borrow::Cow::Borrowed(proposed))
        }
    }
}

pub(crate) fn rebase_linked_view(
    repo: &crate::repo::Repo,
    latest_view: &pqvcs_kernel::history::View,
    proposed_view: &pqvcs_kernel::history::View,
    same_view: bool,
) -> Result<pqvcs_kernel::history::View, CliError> {
    if same_view {
        return Ok(latest_view.clone());
    }
    let Some(ws) = repo.workspace() else {
        return Ok(proposed_view.clone());
    };
    let mut branches = latest_view.branches().to_vec();
    branches.retain(|(name, _)| name.as_slice() != ws.branch.as_slice());
    if let Some(new_rev) = proposed_view.branch(&ws.branch) {
        branches.push((ws.branch.clone(), new_rev.clone()));
    }
    Ok(pqvcs_kernel::history::View::new_with_tags(
        latest_view.working_copy.clone(),
        branches,
        latest_view.tags().to_vec(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_link_roundtrips_canonical_sorted_json() {
        let id = WorkspaceId([0xab; 16]);
        let link = WorkspaceLink {
            id,
            shared_dir: PathBuf::from("/tmp/repo/.ord"),
        };
        let rendered = link.render().unwrap();
        assert_eq!(
            rendered,
            "{\"id\":\"abababababababababababababababab\",\"schema\":\"pqvcs/workspace-link/v1\",\"shared_dir\":\"/tmp/repo/.ord\"}\n"
        );
        let parsed =
            WorkspaceLink::parse(rendered.as_bytes(), Path::new("workspace-link")).unwrap();
        assert_eq!(parsed, link);
    }

    #[test]
    fn workspace_link_refuses_unknown_version_and_damaged_json() {
        let bad_ver = b"{\"id\":\"abababababababababababababababab\",\"schema\":\"pqvcs/workspace-link/v2\",\"shared_dir\":\"/tmp/repo/.ord\"}\n";
        let err = WorkspaceLink::parse(bad_ver, Path::new("workspace-link")).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported workspace-link version"),
            "{err}"
        );

        let damaged = b"{not json";
        let err = WorkspaceLink::parse(damaged, Path::new("workspace-link")).unwrap_err();
        assert!(err.to_string().contains("damaged workspace-link"), "{err}");
    }

    #[test]
    fn workspace_state_roundtrips_canonical_sorted_json() {
        let id = WorkspaceId([0x12; 16]);
        let state = WorkspaceState {
            id,
            name: "agent-a".to_owned(),
            role: WorkspaceRole::Linked,
            owner: "dev".to_owned(),
            root: "/tmp/ws-a".to_owned(),
            integration_target: "main".to_owned(),
            branch: Some("workspace:agent-a".to_owned()),
            created_ms: 1_700_000_000_000,
        };
        let rendered = state.render().unwrap();
        let parsed = WorkspaceState::parse(rendered.as_bytes(), Path::new("state")).unwrap();
        assert_eq!(parsed, state);
    }

    #[test]
    fn workspace_name_validation_rejects_reserved_and_invalid_names() {
        assert!(validate_workspace_name("agent-1").is_ok());
        assert!(validate_workspace_name("team/agent_2").is_ok());
        assert!(validate_workspace_name("").is_err());
        assert!(validate_workspace_name("primary").is_err());
        assert!(validate_workspace_name("workspace:foo").is_err());
        assert!(validate_workspace_name("parked:main:1").is_err());
        assert!(validate_workspace_name("../escape").is_err());
        assert!(validate_workspace_name("-flag").is_err());
    }

    #[test]
    fn foreign_path_detection_handles_wsl_and_windows_paths() {
        let wsl_on_win = detect_foreign_path_for_os("/mnt/c/Users/dev/repo", true).unwrap();
        assert_eq!(wsl_on_win.mapped_path, "C:\\Users\\dev\\repo");

        let win_on_linux = detect_foreign_path_for_os("C:\\Users\\dev\\repo", false).unwrap();
        assert_eq!(win_on_linux.mapped_path, "/mnt/c/Users/dev/repo");

        assert!(detect_foreign_path_for_os("/home/dev/repo", false).is_none());
        assert!(detect_foreign_path_for_os("C:\\Users\\dev\\repo", true).is_none());
    }
}

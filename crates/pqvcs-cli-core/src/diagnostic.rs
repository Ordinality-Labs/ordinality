//! Structured CLI diagnostic formatting for [`CliError`], [`KernelError`],
//! and [`KeyStoreError`].
//!
//! Every user-facing error emitted by `ord` passes through [`CliDiagnostic`]
//! so terminal stderr and `--json` error envelopes speak plain language, never
//! leak Rust `Debug` syntax or internal enum names, never expose secret key
//! material (Requirement 7.9), and escape terminal control bytes in both
//! `summary` and `hint` (Requirement 18.3).

use std::io::ErrorKind;
use std::path::Path;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::error::{
    ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError,
};
use pqvcs_kernel::identity::KeyState;
use pqvcs_keystore::KeyStoreError;

use crate::display::{escape, escape_controls};
use crate::error::CliError;

/// Maximum number of untrusted bytes shown in a diagnostic message.
const SHOW_LIMIT: usize = 64;

/// A structured, user-facing CLI diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliDiagnostic {
    /// Concise, plain-language summary of what failed.
    pub summary: String,
    /// Optional actionable next step or recovery hint.
    pub hint: Option<String>,
}

impl CliDiagnostic {
    /// Constructs a diagnostic, sanitizing any unsafe terminal control
    /// characters in `summary` and `hint`.
    pub fn new(summary: impl Into<String>, hint: Option<impl Into<String>>) -> Self {
        Self {
            summary: escape_controls(&summary.into()),
            hint: hint.map(|h| escape_controls(&h.into())),
        }
    }

    /// Constructs a diagnostic with no recovery hint.
    pub fn summary_only(summary: impl Into<String>) -> Self {
        Self::new(summary, None::<String>)
    }

    /// Constructs a diagnostic with a recovery hint.
    pub fn with_hint(summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new(summary, Some(hint))
    }

    /// Renders this diagnostic for human terminal stderr output.
    ///
    /// Prints `ord: <summary>` and, when a hint is present, a second line
    /// formatted as `hint: <hint>`.
    pub fn render_terminal(&self) -> String {
        match &self.hint {
            Some(hint) => format!("ord: {}\nhint: {hint}", self.summary),
            None => format!("ord: {}", self.summary),
        }
    }
}

impl From<&CliError> for CliDiagnostic {
    fn from(error: &CliError) -> Self {
        format_cli_diagnostic(error)
    }
}

/// Formats any [`CliError`] into a structured [`CliDiagnostic`].
pub fn format_cli_diagnostic(error: &CliError) -> CliDiagnostic {
    match error {
        CliError::NoRepository => CliDiagnostic::with_hint(
            "not in an ord repository (no .ord directory here or above)",
            "run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository",
        ),
        CliError::RepositoryExists(path) => CliDiagnostic::with_hint(
            format!("a repository already exists at {}", escape_path(path)),
            format!(
                "if it is an empty directory left by an interrupted init, remove it by running 'rmdir .ord' in {}",
                escape_path(containing_dir(path))
            ),
        ),
        CliError::Config { key, value } => CliDiagnostic::with_hint(
            format!(
                "invalid config entry {} = {}",
                escape(key.as_bytes()),
                escape(value.as_bytes())
            ),
            "inspect '.ord/config' or run 'ord config list' to fix the invalid setting",
        ),
        CliError::ConfigUnknownKey(key) => CliDiagnostic::with_hint(
            format!("unknown config key '{}'", escape(key.as_bytes())),
            "run 'ord config list' to see supported configuration keys",
        ),
        CliError::ConfigImmutable { key, reason } => CliDiagnostic::with_hint(
            format!("config key '{key}' cannot be changed after repository initialization: {reason}"),
            "create a new repository with 'ord init' if you need a different setting",
        ),
        CliError::Locked => CliDiagnostic::with_hint(
            "the repository is locked by another ord process",
            "wait for the other 'ord' command to finish and retry; if no 'ord' process is running, check for a stale '.ord/lock'",
        ),
        CliError::Kernel(err) => format_kernel_diagnostic(err),
        CliError::KeyStore(err) => format_keystore_diagnostic(err),
        CliError::KeyStoreInWorkingCopy {
            key_dir,
            repo_root,
            guidance,
        } => CliDiagnostic::with_hint(
            format!("refusing to use key store {key_dir} inside working copy {repo_root}"),
            guidance.clone(),
        ),
        CliError::NothingToSave => CliDiagnostic::with_hint(
            "nothing to save",
            "edit files in the working copy or run 'ord status' to see current changes",
        ),
        CliError::AgentNoVerify => CliDiagnostic::with_hint(
            "refusing --no-verify during an agent run: pre-save hooks are mandatory for agents",
            "retry 'ord save' without '--no-verify'",
        ),
        CliError::HookFailed { hook, reason } => CliDiagnostic::with_hint(
            format!(
                "pre-save hook '{}' failed: {}",
                escape(hook.as_bytes()),
                escape(reason.as_bytes())
            ),
            "fix the issue reported by the hook and retry, or pass '--no-verify' outside an agent run",
        ),
        CliError::Proof(msg) => CliDiagnostic::with_hint(
            format!("proof creation failed: {msg}"),
            "check the requested revision or output path and retry 'ord proof create'",
        ),
        CliError::NothingToUndo => CliDiagnostic::with_hint(
            "nothing to undo",
            "run 'ord op log' to inspect recorded operations",
        ),
        CliError::NothingToRedo => CliDiagnostic::with_hint(
            "nothing to redo",
            "run 'ord op log' to see the current operation state",
        ),
        CliError::PathNotFound(path) => CliDiagnostic::with_hint(
            format!("path not found: {}", escape(path)),
            "run 'ord status' or 'ord file list' to check tracked and working-copy paths",
        ),
        CliError::RestoreFromWorkingCopy => CliDiagnostic::with_hint(
            "cannot restore from the working copy (@)",
            "pass '--from @-' or omit '--from' to restore from the parent revision",
        ),
        CliError::PathConflicted(path) => CliDiagnostic::with_hint(
            format!("path is conflicted: {}", escape(path)),
            "run 'ord resolve --list' or 'ord resolve --extract' to inspect conflict sides",
        ),
        CliError::BinaryFile(path) => CliDiagnostic::with_hint(
            format!("cannot annotate binary file: {}", escape(path)),
            "use 'ord diff' or 'ord file show' to inspect non-text files",
        ),
        CliError::UnknownRevision(rev) => CliDiagnostic::with_hint(
            format!("unknown revision {}", escape(rev.as_bytes())),
            "run 'ord log' to list valid revisions",
        ),
        CliError::InvalidPattern(msg) => CliDiagnostic::with_hint(
            format!("invalid pattern: {msg}"),
            "check the pattern syntax and retry",
        ),
        CliError::InvalidRevset(msg) => CliDiagnostic::with_hint(
            format!("invalid revset: {msg}"),
            "run 'ord log' to inspect revisions and check revset syntax",
        ),
        CliError::AmbiguousRevision { prefix, candidates } => CliDiagnostic::with_hint(
            format!(
                "ambiguous revision {}: {}",
                escape(prefix.as_bytes()),
                candidates.join(", ")
            ),
            "specify a longer revision prefix from 'ord log'",
        ),
        CliError::UnknownRun(run) => CliDiagnostic::with_hint(
            format!("unknown agent run {}", escape(run.as_bytes())),
            "run 'ord agent list' to see recorded agent runs",
        ),
        CliError::PathNotChangedByRun { path, run } => CliDiagnostic::with_hint(
            format!(
                "path {} was not changed by agent run {}",
                escape(path),
                escape(run.as_bytes())
            ),
            format!(
                "run 'ord agent show {}' to see paths changed by that run",
                escape(run.as_bytes())
            ),
        ),
        CliError::UndoRunExistingConflict { path } => CliDiagnostic::with_hint(
            format!("undo --run refused at {path}"),
            "resolve the existing conflict with 'ord resolve', then run 'ord save'",
        ),
        CliError::NotConflicted { path, conflicted } => CliDiagnostic::with_hint(
            format_not_conflicted(path, conflicted),
            "run 'ord resolve --list' to see conflicted paths",
        ),
        CliError::Resolve(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord resolve --list' to inspect current conflicts",
        ),
        CliError::Integrate(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "run 'ord status' or 'ord log' to inspect repository state before retrying",
        ),
        CliError::Apply(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "check the patch file and working-copy state with 'ord status', then retry",
        ),
        CliError::Editor(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "set VISUAL or EDITOR, or pass '-m <message>' directly",
        ),
        CliError::Tag(msg) => {
            CliDiagnostic::with_hint(msg.clone(), "run 'ord tag list' to inspect existing tags")
        }
        CliError::Key(msg) => {
            CliDiagnostic::with_hint(msg.clone(), "run 'ord key list' to inspect configured keys")
        }
        CliError::UntrustedSigner { key_ids } => CliDiagnostic::with_hint(
            format!("untrusted signer key(s): {}", key_ids.join(", ")),
            untrusted_signer_hint(key_ids),
        ),
        CliError::Rehearse(msg) => CliDiagnostic::with_hint(
            msg.clone(),
            "check the arguments passed to 'ord rehearse' and retry",
        ),
        CliError::AgentEnv(msg) => CliDiagnostic::with_hint(
            format!("agent environment: {msg}"),
            "unset both ORD_AGENT_RUN and ORD_AGENT_KEY outside an agent run, or launch via 'ord agent'",
        ),
        CliError::DeadRunRecovery => CliDiagnostic::with_hint(
            "a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available",
            "run 'ord agent close' outside the agent first",
        ),
        CliError::AgentWindow => CliDiagnostic::with_hint(
            "the agent run's delegation is not valid now",
            "start a new 'ord agent' session with a fresh delegation window",
        ),
        CliError::AgentScopeViolation {
            paths,
            allow_patterns,
            deny_patterns,
        } => CliDiagnostic::with_hint(
            format_agent_scope_summary(paths, allow_patterns, deny_patterns),
            format_agent_scope_hint(paths),
        ),
        CliError::BadAgentArgs(msg) => CliDiagnostic::with_hint(
            format!("invalid agent arguments: {msg}"),
            "run 'ord agent --help' to see valid options",
        ),
        CliError::UnknownAgentProfile(profile) => CliDiagnostic::with_hint(
            format!("unknown agent profile '{}'", escape(profile.as_bytes())),
            "run 'ord agent policy' to inspect configured agent profiles and guardrails",
        ),
        CliError::NeedsYes => CliDiagnostic::with_hint(
            "refusing to apply without confirmation",
            "pass --yes to confirm non-interactive execution",
        ),
        CliError::Verify { position, reason } => CliDiagnostic::with_hint(
            format!("verification failed at operation {position}: {reason}"),
            "run 'ord op log' or inspect '.ord/signers' and restore from backup if the log is corrupted",
        ),
        CliError::ProofShowInvalid(msg) => CliDiagnostic::with_hint(
            format!("invalid proof bundle: {msg}"),
            "check that the file is a valid proof bundle created by 'ord proof create'",
        ),
        CliError::RecordedThenFailed { op, source } => {
            let inner = format_cli_diagnostic(source);
            let escaped_op = escape(op.as_bytes());
            CliDiagnostic::with_hint(
                format!(
                    "recorded operation {escaped_op}; follow-up step failed: {}",
                    inner.summary
                ),
                "run 'ord undo' to take it back",
            )
        }
        CliError::Git {
            command,
            status,
            stderr,
        } => {
            let exit_status =
                status.map_or_else(|| "unavailable".to_owned(), |code| code.to_string());
            CliDiagnostic::with_hint(
                format!(
                    "Git command '{}' failed (exit status {exit_status}): {}",
                    escape(command.as_bytes()),
                    escape(stderr.as_bytes())
                ),
                "review the Git error above and retry",
            )
        }
        CliError::GitOwnershipRefused(msg) => CliDiagnostic::with_hint(
            format!("Git refused this repository: {}", escape(msg.as_bytes())),
            "add the repository to Git's safe.directory or fix ownership, then run 'ord git sync'",
        ),
        CliError::GitData(msg) => CliDiagnostic::with_hint(
            format!("invalid Git data: {msg}"),
            "check the Git repository and its configuration, then retry",
        ),
        CliError::GitBusy => CliDiagnostic::with_hint(
            "Git refs kept changing",
            "wait for other Git commands to finish, then run 'ord git sync'",
        ),
        CliError::GitInProgress(op) => CliDiagnostic::with_hint(
            format!("Git {op} is in progress"),
            "finish or abort it in Git, or pass '--force' to proceed",
        ),
        CliError::NotColocatable(reason) => CliDiagnostic::with_hint(
            format!("cannot colocate with Git: {reason}"),
            "use a regular Git clone or keep using ord without Git",
        ),
        CliError::NotColocated => CliDiagnostic::with_hint(
            "repository is not colocated with Git",
            "run 'ord git colocate' to set up Git colocation",
        ),
        CliError::HostedEnrollment(msg) => CliDiagnostic::with_hint(
            format!("hosted enrollment failed: {msg}"),
            "check the enrollment configuration and retry",
        ),
        CliError::Io { path, source } => CliDiagnostic::with_hint(
            format!("{}: {}", escape_path(path), format_io_summary(source)),
            io_recovery_hint(source),
        ),
        CliError::ProofCreate { .. } => CliDiagnostic::summary_only("proof creation failed"),
        CliError::ProofVerify { .. } => CliDiagnostic::summary_only("proof verification failed"),
    }
}

/// Translates any [`KernelError`] into a plain-language [`CliDiagnostic`].
pub fn format_kernel_diagnostic(error: &KernelError) -> CliDiagnostic {
    match error {
        KernelError::Decode(decode) => format_decode_diagnostic(decode),
        KernelError::UnsupportedAlgorithm(alg) => CliDiagnostic::with_hint(
            format!(
                "unsupported hash algorithm '{}'",
                escape_truncated(alg.as_bytes())
            ),
            "use a repository configured with SHA-384 or SHA-512, or upgrade 'ord'",
        ),
        KernelError::NotFound(id) => CliDiagnostic::with_hint(
            format!("repository object {id} is missing from local storage"),
            "run 'ord verify' to inspect repository integrity",
        ),
        KernelError::Integrity(id) => CliDiagnostic::with_hint(
            format!("integrity check failed for repository object {id}"),
            "the stored object is corrupted; run 'ord verify' and restore from a known-good backup",
        ),
        KernelError::InvalidParams(msg) => CliDiagnostic::with_hint(
            format!("invalid operation parameters: {msg}"),
            "retry the command; if the problem persists, please report a bug",
        ),
        KernelError::Signature(sig) => format_sig_diagnostic(sig),
        KernelError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "cryptographic profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                escape_truncated(found)
            ),
            "ensure the key and repository use the same profile (check 'ord config get profile')",
        ),
        KernelError::DuplicateEntry { entry_id, .. } => CliDiagnostic::with_hint(
            format!("log entry {} is already recorded", escape(entry_id.as_bytes())),
            "run 'ord log' or 'ord op log' to confirm the operation is already present",
        ),
        KernelError::KeyState { key, state } => CliDiagnostic::with_hint(
            format!(
                "signing key {} is {} at this point in history",
                hex::encode(key.as_bytes()),
                key_state_label(*state)
            ),
            "run 'ord key list' to inspect keys or rotate to a valid signing key",
        ),
        KernelError::Delegation(del) => format_delegation_diagnostic(del),
        KernelError::Proof(proof) => format_proof_diagnostic(proof),
        KernelError::Certificate(reason) => CliDiagnostic::with_hint(
            format!("log key certificate check failed: {reason}"),
            "verify the repository's trust configuration and run 'ord verify'",
        ),
        KernelError::Policy(reason) => CliDiagnostic::with_hint(
            format!("repository policy check failed: {reason}"),
            "check the repository policy and signers with 'ord key list' or 'ord verify'",
        ),
        KernelError::BrokenChain { position } => CliDiagnostic::with_hint(
            format!("operation log chain is broken at operation {position}"),
            "run 'ord verify' to inspect the operation log and restore from a backup if corrupted",
        ),
        KernelError::Corrupt { index } => CliDiagnostic::with_hint(
            format!("operation log storage is corrupted at entry {index}"),
            "run 'ord verify' to assess the damage and restore from a backup",
        ),
        KernelError::AppendRollbackUncertain { source, rollback } => CliDiagnostic::with_hint(
            format!(
                "failed to record operation ({}) and could not confirm rollback ({})",
                format_io_summary(source),
                format_io_summary(rollback)
            ),
            "run 'ord status' and 'ord verify' before retrying to check whether the operation was recorded",
        ),
        KernelError::AppendStateUncertain => CliDiagnostic::with_hint(
            "operation log state is uncertain after an earlier failed write",
            "run 'ord status' and 'ord verify' before retrying",
        ),
        KernelError::ProductionProfile => CliDiagnostic::with_hint(
            "this operation is disabled when the production profile is active",
            "use a production-compatible command or run in a non-production test environment",
        ),
        KernelError::SecretKey(reason) => CliDiagnostic::with_hint(
            format!("secret key could not be loaded: {reason}"),
            "check your key file or 'ORD_KEY_DIR' setting; if the key is damaged, restore it from backup",
        ),
        KernelError::Artifact(artifact) => format_artifact_diagnostic(artifact),
        KernelError::ContextUnavailable => CliDiagnostic::with_hint(
            "ML-DSA context-string signing is not available in this build",
            "use a full default build of 'ord' or a repository profile supported by this build",
        ),
        KernelError::Io(source) => CliDiagnostic::with_hint(
            format!("repository storage I/O error: {}", format_io_summary(source)),
            io_recovery_hint(source),
        ),
    }
}

/// Translates any [`KeyStoreError`] into a plain-language [`CliDiagnostic`].
pub fn format_keystore_diagnostic(error: &KeyStoreError) -> CliDiagnostic {
    match error {
        KeyStoreError::NoLocation => CliDiagnostic::with_hint(
            "no device key directory was found",
            no_location_hint(),
        ),
        KeyStoreError::Unreadable { entry, source } => CliDiagnostic::with_hint(
            format!(
                "could not read device key '{}': {}",
                escape(entry.as_bytes()),
                format_io_summary(source)
            ),
            "check permissions on the key file and directory, or set ORD_KEY_DIR to a readable private directory",
        ),
        KeyStoreError::Damaged { entry } => CliDiagnostic::with_hint(
            format!(
                "device key '{}' is damaged or incomplete",
                escape(entry.as_bytes())
            ),
            "restore the key file from backup, or if nothing was signed with it, remove it and retry to generate a new key",
        ),
        KeyStoreError::Permissions { path } => CliDiagnostic::with_hint(
            format!(
                "key path '{}' is accessible by group or others",
                escape_path(path)
            ),
            "restrict permissions to the owner only (chmod 600 for key files, chmod 700 for the key directory)",
        ),
        KeyStoreError::WrongOwner { path } => CliDiagnostic::with_hint(
            format!("key path '{}' is owned by a different user", escape_path(path)),
            "fix ownership so it belongs to your user, or set ORD_KEY_DIR to a private directory you own",
        ),
        KeyStoreError::Kernel(err) => format_kernel_diagnostic(err),
        KeyStoreError::Io { path, source } => CliDiagnostic::with_hint(
            format!(
                "key store I/O error at '{}': {}",
                escape_path(path),
                format_io_summary(source)
            ),
            "check that the key directory exists and is writable, or set ORD_KEY_DIR to a private writable directory",
        ),
        KeyStoreError::NoAtomicCreate { entry, dir, source } => CliDiagnostic::with_hint(
            format!(
                "cannot safely create device key '{}' in '{}': filesystem lacks atomic creation ({})",
                escape(entry.as_bytes()),
                escape_path(dir),
                format_io_summary(source)
            ),
            "set ORD_KEY_DIR to a private directory on a local filesystem that supports atomic file creation",
        ),
        KeyStoreError::PublicationUncertain { entry, dir, source } => CliDiagnostic::with_hint(
            format!(
                "device key '{}' in '{}' was written, but directory durability could not be confirmed ({})",
                escape(entry.as_bytes()),
                escape_path(dir),
                format_io_summary(source)
            ),
            "retry the command so 'ord' can load the existing key safely, or check the filesystem hosting ORD_KEY_DIR",
        ),
    }
}

fn format_decode_diagnostic(error: &DecodeError) -> CliDiagnostic {
    match error {
        DecodeError::TrailingBytes => CliDiagnostic::with_hint(
            "stored repository data has unexpected trailing bytes",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::Truncated => CliDiagnostic::with_hint(
            "stored repository data is incomplete or truncated",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::UnknownRecord { tag } => CliDiagnostic::with_hint(
            format!("unrecognized record format '{}'", escape_truncated(tag)),
            "upgrade 'ord' if this repository was created by a newer version, or run 'ord verify'",
        ),
        DecodeError::LengthExceedsInput => CliDiagnostic::with_hint(
            "stored repository data has an invalid length field",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::CountExceedsInput => CliDiagnostic::with_hint(
            "stored repository data has an invalid item count",
            "run 'ord verify' to check repository integrity",
        ),
        DecodeError::InvalidValue { field } => CliDiagnostic::with_hint(
            format!("stored repository data has an invalid value in field '{field}'"),
            "run 'ord verify' to check repository integrity",
        ),
    }
}

fn format_decode_reason(error: &DecodeError) -> String {
    match error {
        DecodeError::TrailingBytes => "unexpected trailing bytes".to_owned(),
        DecodeError::Truncated => "incomplete or truncated data".to_owned(),
        DecodeError::UnknownRecord { tag } => {
            format!("unrecognized record format '{}'", escape_truncated(tag))
        }
        DecodeError::LengthExceedsInput => "invalid length field".to_owned(),
        DecodeError::CountExceedsInput => "invalid item count".to_owned(),
        DecodeError::InvalidValue { field } => format!("invalid value in field '{field}'"),
    }
}

fn format_sig_diagnostic(error: &SigError) -> CliDiagnostic {
    match error {
        SigError::Malformed => CliDiagnostic::with_hint(
            "signature or public key data is malformed",
            "run 'ord verify' to check repository signatures and key files",
        ),
        SigError::AlgorithmMismatch => CliDiagnostic::with_hint(
            "signature algorithm does not match the record's declared algorithm",
            "run 'ord verify' to inspect the affected record",
        ),
        SigError::KeyIdMismatch => CliDiagnostic::with_hint(
            "record key ID does not match the signing public key",
            "run 'ord verify' to inspect signers in '.ord/signers'",
        ),
        SigError::MlDsaFailed | SigError::EcdsaFailed | SigError::StrictFailed => {
            CliDiagnostic::with_hint(
                "cryptographic signature verification failed",
                "run 'ord verify' to check whether repository data was modified or corrupted",
            )
        }
    }
}

fn format_delegation_diagnostic(error: &DelegationError) -> CliDiagnostic {
    match error {
        DelegationError::NotCovered { reason } => CliDiagnostic::with_hint(
            format!("agent delegation does not authorize this action ({reason})"),
            "start a new 'ord agent' session with a policy that covers this action",
        ),
        DelegationError::OutsideWindow => CliDiagnostic::with_hint(
            "the agent delegation is outside its valid time window",
            "start a new 'ord agent' run with a fresh delegation window",
        ),
        DelegationError::TooLong => CliDiagnostic::with_hint(
            "agent delegation duration exceeds the 7-day maximum",
            "retry with a shorter '--hours' duration (at most 168 hours)",
        ),
        DelegationError::BadSignature => CliDiagnostic::with_hint(
            "agent delegation signature is not valid for the delegating device key",
            "run 'ord agent list' and 'ord verify' to check the run's delegation",
        ),
        DelegationError::Missing => CliDiagnostic::with_hint(
            "required agent delegation record is missing",
            "run 'ord agent list' or start a new 'ord agent' session",
        ),
    }
}

fn format_proof_diagnostic(error: &ProofError) -> CliDiagnostic {
    match error {
        ProofError::IndexOutOfRange { index, size } => CliDiagnostic::with_hint(
            format!("proof entry index {index} is outside the log of size {size}"),
            "run 'ord verify' or regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::InvalidSizes { old, new } => CliDiagnostic::with_hint(
            format!("invalid proof log sizes ({old} to {new})"),
            "regenerate the proof bundle with 'ord proof create'",
        ),
        ProofError::WrongLength => CliDiagnostic::with_hint(
            "Merkle proof has an unexpected number of hashes",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::HashLength => CliDiagnostic::with_hint(
            "proof hash has an invalid length for the hash algorithm",
            "regenerate or re-download the proof bundle and retry verification",
        ),
        ProofError::RootMismatch => CliDiagnostic::with_hint(
            "proof root hash does not match the expected log root",
            "the proof bundle does not match the repository history; run 'ord verify'",
        ),
    }
}

fn format_artifact_diagnostic(error: &ArtifactError) -> CliDiagnostic {
    match error {
        ArtifactError::NoPins => CliDiagnostic::with_hint(
            "no signer key ID is pinned for artifact verification",
            "pin at least one trusted key ID and retry",
        ),
        ArtifactError::TooLarge => CliDiagnostic::with_hint(
            "signature file exceeds the 64 KiB size limit",
            "check that you passed the signature file rather than the artifact itself",
        ),
        ArtifactError::Malformed(decode) => CliDiagnostic::with_hint(
            format!("signature file is malformed: {}", format_decode_reason(decode)),
            "re-download or regenerate the signature file and retry",
        ),
        ArtifactError::KeyNotPinned { signer } => CliDiagnostic::with_hint(
            format!(
                "artifact signer key {} is not pinned as trusted",
                hex::encode(signer.as_bytes())
            ),
            "verify the signer key ID out of band and pin it before retrying",
        ),
        ArtifactError::ProfileMismatch { expected, found } => CliDiagnostic::with_hint(
            format!(
                "signature profile mismatch: expected '{}' profile, found '{}'",
                profile_label(*expected),
                profile_label(*found)
            ),
            "verify using the matching cryptographic profile",
        ),
        ArtifactError::UnsupportedInThisBuild { alg } => CliDiagnostic::with_hint(
            format!(
                "signature algorithm '{}' is not supported in this build",
                escape_truncated(alg.id())
            ),
            "use a default build of 'ord' that supports this signature algorithm",
        ),
        ArtifactError::BadSignature(_) => CliDiagnostic::with_hint(
            "artifact signature verification failed",
            "confirm the artifact and signature file match and were not modified",
        ),
        ArtifactError::LengthMismatch {
            statement,
            artifact,
        } => CliDiagnostic::with_hint(
            format!(
                "artifact size mismatch: signature expects {statement} bytes, file has {artifact} bytes"
            ),
            "confirm you are verifying the exact file that was signed",
        ),
        ArtifactError::DigestMismatch => CliDiagnostic::with_hint(
            "artifact digest does not match the signed statement",
            "confirm the file was not modified or truncated since it was signed",
        ),
        ArtifactError::NameMismatch => CliDiagnostic::with_hint(
            "artifact name does not match the signed statement",
            "check the expected artifact name and retry",
        ),
        ArtifactError::RepoMismatch => CliDiagnostic::with_hint(
            "source repository does not match the signed statement",
            "check the expected repository identifier and retry",
        ),
        ArtifactError::RevisionMismatch => CliDiagnostic::with_hint(
            "source revision does not match the signed statement",
            "check the expected revision and retry",
        ),
        ArtifactError::TagMismatch => CliDiagnostic::with_hint(
            "release tag does not match the signed statement",
            "check the expected tag and retry",
        ),
        ArtifactError::RunMismatch => CliDiagnostic::with_hint(
            "CI run does not match the signed statement",
            "check the expected run identifier and retry",
        ),
        ArtifactError::DigestNotPinned => CliDiagnostic::with_hint(
            "artifact digest does not match the pinned digest",
            "verify the pinned digest value and confirm the artifact file",
        ),
        ArtifactError::Io(source) => CliDiagnostic::with_hint(
            format!(
                "could not read artifact or signature file: {}",
                format_io_summary(source)
            ),
            io_recovery_hint(source),
        ),
    }
}

fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

fn key_state_label(state: KeyState) -> &'static str {
    match state {
        KeyState::Valid => "valid",
        KeyState::NotYetAdded => "not yet registered",
        KeyState::Revoked => "revoked",
        KeyState::Expired => "expired",
    }
}

fn no_location_hint() -> &'static str {
    #[cfg(windows)]
    {
        "set ORD_KEY_DIR to a private directory (for example: $env:ORD_KEY_DIR = 'C:\\path\\to\\keys') or ensure LOCALAPPDATA is set"
    }
    #[cfg(not(windows))]
    {
        "set ORD_KEY_DIR to a private directory (for example: export ORD_KEY_DIR=/path/to/keys) or ensure HOME or XDG_DATA_HOME is set"
    }
}

fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

fn escape_truncated(bytes: &[u8]) -> String {
    let shown = bytes.get(..SHOW_LIMIT).unwrap_or(bytes);
    let mut out = escape(shown);
    if bytes.len() > SHOW_LIMIT {
        out.push_str("...");
    }
    out
}

fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

fn untrusted_signer_hint(key_ids: &[String]) -> String {
    match key_ids.first() {
        Some(first) if key_ids.len() == 1 => {
            format!("verify the key ID out of band, then run 'ord key trust {first}'")
        }
        _ => {
            "verify each key ID out of band, then trust it with 'ord key trust <key-id>'".to_owned()
        }
    }
}

fn format_agent_scope_summary(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
) -> String {
    let rejected = if paths.is_empty() {
        "(unknown path)".to_owned()
    } else {
        paths.join(", ")
    };
    let allow = if allow_patterns.is_empty() {
        "(none)".to_owned()
    } else {
        allow_patterns.join(", ")
    };
    let mut details = format!("allowed: {allow}");
    if !deny_patterns.is_empty() {
        details.push_str("; denied: ");
        details.push_str(&deny_patterns.join(", "));
    }
    format!("path(s) out of delegation scope: {rejected} ({details})")
}

fn format_agent_scope_hint(paths: &[String]) -> String {
    match paths.first() {
        Some(first) if paths.len() == 1 => format!("run 'ord restore {first}'"),
        Some(first) => format!("run 'ord restore {first}' (or restore each out-of-scope path)"),
        None => "run 'ord restore <path>'".to_owned(),
    }
}

fn format_io_summary(source: &std::io::Error) -> String {
    escape_controls(&source.to_string())
}

fn io_recovery_hint(source: &std::io::Error) -> &'static str {
    match source.kind() {
        ErrorKind::NotFound => "check that the file or directory exists and retry",
        ErrorKind::PermissionDenied => "check file and directory permissions and retry",
        ErrorKind::AlreadyExists => "remove or rename the existing path and retry",
        ErrorKind::IsADirectory => "pass a file path instead of a directory and retry",
        ErrorKind::NotADirectory => "check the parent directory path and retry",
        ErrorKind::ReadOnlyFilesystem => {
            "run on a writable filesystem or adjust mount permissions and retry"
        }
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            "check the path or file contents and retry"
        }
        _ => "check filesystem permissions, available disk space, and path validity, then retry",
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
    use pqvcs_kernel::error::{
        ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError,
    };
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::identity::KeyState;
    use pqvcs_kernel::log::ServerEnvelope;
    use pqvcs_keystore::KeyStoreError;

    use super::*;

    fn assert_plain_user_diagnostic(label: &str, diag: &CliDiagnostic, require_hint: bool) {
        assert!(!diag.summary.is_empty(), "{label}: empty summary");
        if require_hint {
            let hint = diag.hint.as_deref().unwrap_or("");
            assert!(!hint.is_empty(), "{label}: missing hint");
        }
        for (field, text) in [
            ("summary", diag.summary.as_str()),
            ("hint", diag.hint.as_deref().unwrap_or("")),
        ] {
            assert!(
                !text.contains('\x1b') && !text.contains('\n') && !text.contains('\r'),
                "{label} {field} contains unescaped control char: {text:?}"
            );
            for forbidden in [
                "LockMode::Write",
                "PQVCS_KEY_DIR",
                "reopen the log",
                "KeyId(",
                "NotYetAdded",
                "Profile::",
                "ArtifactError::",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "{label} {field} leaked internal jargon {forbidden:?}: {text:?}"
                );
            }
        }
    }

    fn dummy_object_id() -> ObjectId {
        ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"test")
    }

    fn dummy_key_id() -> KeyId {
        KeyId::from_slice(&[0xab; 48]).unwrap()
    }

    fn dummy_envelope() -> Box<ServerEnvelope> {
        Box::new(ServerEnvelope {
            index: 1,
            prev_entry_hash: vec![0x00; 48],
            entry_id: vec![0xaa; 48],
            sig_hash: vec![0xbb; 48],
            server_time: 1_700_000_000_000,
            identity_position: 1,
            merge_record: None,
        })
    }

    #[test]
    fn every_kernel_error_variant_maps_to_plain_language_with_hint() {
        let kernel_errors: Vec<(&str, KernelError)> = vec![
            ("Decode::TrailingBytes", DecodeError::TrailingBytes.into()),
            ("Decode::Truncated", DecodeError::Truncated.into()),
            (
                "Decode::UnknownRecord",
                DecodeError::UnknownRecord {
                    tag: b"bad\x1b[31m\n".to_vec(),
                }
                .into(),
            ),
            (
                "Decode::LengthExceedsInput",
                DecodeError::LengthExceedsInput.into(),
            ),
            (
                "Decode::CountExceedsInput",
                DecodeError::CountExceedsInput.into(),
            ),
            (
                "Decode::InvalidValue",
                DecodeError::InvalidValue { field: "profile" }.into(),
            ),
            (
                "UnsupportedAlgorithm",
                KernelError::UnsupportedAlgorithm("md5\x1b[31m".to_owned()),
            ),
            ("NotFound", KernelError::NotFound(dummy_object_id())),
            ("Integrity", KernelError::Integrity(dummy_object_id())),
            (
                "InvalidParams",
                KernelError::InvalidParams("internal error: missing write lock"),
            ),
            ("Signature::Malformed", SigError::Malformed.into()),
            (
                "Signature::AlgorithmMismatch",
                SigError::AlgorithmMismatch.into(),
            ),
            ("Signature::KeyIdMismatch", SigError::KeyIdMismatch.into()),
            ("Signature::MlDsaFailed", SigError::MlDsaFailed.into()),
            ("Signature::EcdsaFailed", SigError::EcdsaFailed.into()),
            ("Signature::StrictFailed", SigError::StrictFailed.into()),
            (
                "ProfileMismatch",
                KernelError::ProfileMismatch {
                    expected: Profile::Default,
                    found: b"pqvcs-profile-strict-v1".to_vec(),
                },
            ),
            (
                "DuplicateEntry",
                KernelError::DuplicateEntry {
                    entry_id: "deadbeef".to_owned(),
                    existing: dummy_envelope(),
                },
            ),
            (
                "KeyState::NotYetAdded",
                KernelError::KeyState {
                    key: dummy_key_id(),
                    state: KeyState::NotYetAdded,
                },
            ),
            (
                "KeyState::Revoked",
                KernelError::KeyState {
                    key: dummy_key_id(),
                    state: KeyState::Revoked,
                },
            ),
            (
                "KeyState::Expired",
                KernelError::KeyState {
                    key: dummy_key_id(),
                    state: KeyState::Expired,
                },
            ),
            (
                "Delegation::NotCovered",
                DelegationError::NotCovered { reason: "path" }.into(),
            ),
            (
                "Delegation::OutsideWindow",
                DelegationError::OutsideWindow.into(),
            ),
            ("Delegation::TooLong", DelegationError::TooLong.into()),
            (
                "Delegation::BadSignature",
                DelegationError::BadSignature.into(),
            ),
            ("Delegation::Missing", DelegationError::Missing.into()),
            (
                "Proof::IndexOutOfRange",
                ProofError::IndexOutOfRange { index: 5, size: 3 }.into(),
            ),
            (
                "Proof::InvalidSizes",
                ProofError::InvalidSizes { old: 4, new: 2 }.into(),
            ),
            ("Proof::WrongLength", ProofError::WrongLength.into()),
            ("Proof::HashLength", ProofError::HashLength.into()),
            ("Proof::RootMismatch", ProofError::RootMismatch.into()),
            ("Certificate", KernelError::Certificate("expired")),
            ("Policy", KernelError::Policy("quorum not met")),
            ("BrokenChain", KernelError::BrokenChain { position: 7 }),
            ("Corrupt", KernelError::Corrupt { index: 2 }),
            (
                "AppendRollbackUncertain",
                KernelError::AppendRollbackUncertain {
                    source: io::Error::other("disk full"),
                    rollback: io::Error::other("fsync failed"),
                },
            ),
            ("AppendStateUncertain", KernelError::AppendStateUncertain),
            ("ProductionProfile", KernelError::ProductionProfile),
            ("SecretKey", KernelError::SecretKey("bad prefix")),
            ("Artifact::NoPins", ArtifactError::NoPins.into()),
            ("Artifact::TooLarge", ArtifactError::TooLarge.into()),
            (
                "Artifact::Malformed",
                ArtifactError::Malformed(DecodeError::Truncated).into(),
            ),
            (
                "Artifact::KeyNotPinned",
                ArtifactError::KeyNotPinned {
                    signer: dummy_key_id(),
                }
                .into(),
            ),
            (
                "Artifact::ProfileMismatch",
                ArtifactError::ProfileMismatch {
                    expected: Profile::Default,
                    found: Profile::Strict,
                }
                .into(),
            ),
            (
                "Artifact::UnsupportedInThisBuild",
                ArtifactError::UnsupportedInThisBuild {
                    alg: SigAlgorithm::CompositeMlDsa87EcdsaP384,
                }
                .into(),
            ),
            (
                "Artifact::BadSignature",
                ArtifactError::BadSignature(SigError::MlDsaFailed).into(),
            ),
            (
                "Artifact::LengthMismatch",
                ArtifactError::LengthMismatch {
                    statement: 10,
                    artifact: 12,
                }
                .into(),
            ),
            (
                "Artifact::DigestMismatch",
                ArtifactError::DigestMismatch.into(),
            ),
            ("Artifact::NameMismatch", ArtifactError::NameMismatch.into()),
            ("Artifact::RepoMismatch", ArtifactError::RepoMismatch.into()),
            (
                "Artifact::RevisionMismatch",
                ArtifactError::RevisionMismatch.into(),
            ),
            ("Artifact::TagMismatch", ArtifactError::TagMismatch.into()),
            ("Artifact::RunMismatch", ArtifactError::RunMismatch.into()),
            (
                "Artifact::DigestNotPinned",
                ArtifactError::DigestNotPinned.into(),
            ),
            (
                "Artifact::Io",
                ArtifactError::Io(io::Error::from(ErrorKind::NotFound)).into(),
            ),
            ("ContextUnavailable", KernelError::ContextUnavailable),
            (
                "Io",
                KernelError::Io(io::Error::from(ErrorKind::PermissionDenied)),
            ),
        ];

        for (label, err) in kernel_errors {
            let cli_err = CliError::Kernel(err);
            let diag = cli_err.diagnostic();
            assert_plain_user_diagnostic(label, &diag, true);
        }
    }

    #[test]
    fn every_keystore_error_variant_maps_to_plain_language_and_ord_key_dir() {
        let errors: Vec<(&str, KeyStoreError, bool)> = vec![
            ("NoLocation", KeyStoreError::NoLocation, true),
            (
                "Unreadable",
                KeyStoreError::Unreadable {
                    entry: "device-key-default".to_owned(),
                    source: io::Error::from(ErrorKind::PermissionDenied),
                },
                true,
            ),
            (
                "Damaged",
                KeyStoreError::Damaged {
                    entry: "device-key-default".to_owned(),
                },
                false,
            ),
            (
                "Permissions",
                KeyStoreError::Permissions {
                    path: PathBuf::from("/tmp/keys\x1b[31m\n/device-key"),
                },
                false,
            ),
            (
                "WrongOwner",
                KeyStoreError::WrongOwner {
                    path: PathBuf::from("/tmp/keys/device-key"),
                },
                true,
            ),
            (
                "Kernel",
                KeyStoreError::Kernel(KernelError::ContextUnavailable),
                false,
            ),
            (
                "Io",
                KeyStoreError::Io {
                    path: PathBuf::from("/tmp/keys"),
                    source: io::Error::from(ErrorKind::NotFound),
                },
                true,
            ),
            (
                "NoAtomicCreate",
                KeyStoreError::NoAtomicCreate {
                    entry: "device-key-default".to_owned(),
                    dir: PathBuf::from("/mnt/fat"),
                    source: io::Error::other("unsupported"),
                },
                true,
            ),
            (
                "PublicationUncertain",
                KeyStoreError::PublicationUncertain {
                    entry: "device-key-default".to_owned(),
                    dir: PathBuf::from("/tmp/keys"),
                    source: io::Error::other("fsync error"),
                },
                true,
            ),
        ];

        for (label, err, expects_ord_key_dir) in errors {
            let cli_err = CliError::KeyStore(err);
            let diag = cli_err.diagnostic();
            assert_plain_user_diagnostic(label, &diag, true);
            if expects_ord_key_dir {
                assert!(
                    diag.hint.as_deref().unwrap_or("").contains("ORD_KEY_DIR"),
                    "{label} hint should mention ORD_KEY_DIR: {:?}",
                    diag.hint
                );
            }
        }
    }

    #[test]
    fn dead_end_cli_errors_include_actionable_next_command_hints() {
        let cases: Vec<(&str, CliError, &str)> = vec![
            ("NoRepository", CliError::NoRepository, "ord init"),
            (
                "Config",
                CliError::Config {
                    key: "profile".to_owned(),
                    value: "bad".to_owned(),
                },
                "ord config list",
            ),
            (
                "ConfigUnknownKey",
                CliError::ConfigUnknownKey("bad.key".to_owned()),
                "ord config list",
            ),
            ("Locked", CliError::Locked, ".ord/lock"),
            ("NothingToSave", CliError::NothingToSave, "ord status"),
            ("NothingToUndo", CliError::NothingToUndo, "ord op log"),
            ("NothingToRedo", CliError::NothingToRedo, "ord op log"),
            (
                "PathNotFound",
                CliError::PathNotFound(b"missing.txt".to_vec()),
                "ord status",
            ),
            (
                "UnknownRevision",
                CliError::UnknownRevision("typo".to_owned()),
                "ord log",
            ),
            (
                "UnknownRun",
                CliError::UnknownRun("deadbeef".to_owned()),
                "ord agent list",
            ),
            (
                "UntrustedSigner",
                CliError::UntrustedSigner {
                    key_ids: vec!["0123abcd".to_owned()],
                },
                "ord key trust 0123abcd",
            ),
            ("AgentWindow", CliError::AgentWindow, "ord agent"),
            (
                "UnknownAgentProfile",
                CliError::UnknownAgentProfile("missing".to_owned()),
                "ord agent policy",
            ),
            (
                "Io",
                CliError::Io {
                    path: PathBuf::from("file.txt"),
                    source: io::Error::from(ErrorKind::PermissionDenied),
                },
                "permissions",
            ),
        ];

        for (label, err, expected_hint) in cases {
            let diag = err.diagnostic();
            assert_plain_user_diagnostic(label, &diag, true);
            assert!(
                diag.hint.as_deref().unwrap_or("").contains(expected_hint),
                "{label}: expected hint containing {expected_hint:?}, got {:?}",
                diag.hint
            );
            let rendered = diag.render_terminal();
            assert!(rendered.starts_with("ord: "), "{rendered}");
            assert!(rendered.contains("\nhint: "), "{rendered}");
        }
    }

    #[test]
    fn control_characters_are_escaped_in_summary_and_hint() {
        let err = CliError::PathNotChangedByRun {
            path: b"src/app\x1b[31m\n.rs".to_vec(),
            run: "run\x1b[32m\n1".to_owned(),
        };
        let diag = err.diagnostic();
        assert_plain_user_diagnostic("PathNotChangedByRun", &diag, true);
        assert!(diag.summary.contains("\\x1b[31m\\x0a"), "{}", diag.summary);
        assert!(
            diag.hint
                .as_deref()
                .unwrap_or("")
                .contains("\\x1b[32m\\x0a"),
            "{:?}",
            diag.hint
        );

        let recorded = CliError::RecordedThenFailed {
            op: "op\x1b[31m\n".to_owned(),
            source: Box::new(CliError::Kernel(KernelError::ProfileMismatch {
                expected: Profile::Strict,
                found: b"bad\x1b[0m\n".to_vec(),
            })),
        };
        let rec_diag = recorded.diagnostic();
        assert_plain_user_diagnostic("RecordedThenFailed", &rec_diag, true);
        assert!(rec_diag.summary.contains("strict"), "{}", rec_diag.summary);
        assert!(
            rec_diag.hint.as_deref().unwrap_or("").contains("ord undo"),
            "{:?}",
            rec_diag.hint
        );
    }

    #[test]
    fn terminal_rendering_omits_hint_line_when_hint_is_none() {
        let diag = CliError::ProofCreate { exit_code: 3 }.diagnostic();
        assert_eq!(diag.hint, None);
        assert_eq!(diag.render_terminal(), "ord: proof creation failed");
    }

    #[test]
    fn every_direct_cli_error_variant_produces_plain_user_language() {
        let cases: Vec<(&str, CliError, bool)> = vec![
            ("NoRepository", CliError::NoRepository, true),
            (
                "RepositoryExists",
                CliError::RepositoryExists(PathBuf::from("/tmp/my repo/.ord")),
                true,
            ),
            (
                "Config",
                CliError::Config {
                    key: "profile".to_owned(),
                    value: "invalid".to_owned(),
                },
                true,
            ),
            (
                "ConfigUnknownKey",
                CliError::ConfigUnknownKey("unknown.key".to_owned()),
                true,
            ),
            (
                "ConfigImmutable",
                CliError::ConfigImmutable {
                    key: "profile",
                    reason: "fixed at init",
                },
                true,
            ),
            ("Locked", CliError::Locked, true),
            (
                "Kernel",
                CliError::Kernel(KernelError::AppendStateUncertain),
                true,
            ),
            (
                "KeyStore",
                CliError::KeyStore(KeyStoreError::NoLocation),
                true,
            ),
            (
                "KeyStoreInWorkingCopy",
                CliError::KeyStoreInWorkingCopy {
                    key_dir: "repo/.keys".to_owned(),
                    repo_root: "repo".to_owned(),
                    guidance: "set ORD_KEY_DIR to a private directory outside the repository"
                        .to_owned(),
                },
                true,
            ),
            ("NothingToSave", CliError::NothingToSave, true),
            ("AgentNoVerify", CliError::AgentNoVerify, true),
            (
                "HookFailed",
                CliError::HookFailed {
                    hook: "pre-save".to_owned(),
                    reason: "exited with status 1".to_owned(),
                },
                true,
            ),
            ("Proof", CliError::Proof("missing target".to_owned()), true),
            ("NothingToUndo", CliError::NothingToUndo, true),
            ("NothingToRedo", CliError::NothingToRedo, true),
            (
                "PathNotFound",
                CliError::PathNotFound(b"missing.rs".to_vec()),
                true,
            ),
            (
                "RestoreFromWorkingCopy",
                CliError::RestoreFromWorkingCopy,
                true,
            ),
            (
                "PathConflicted",
                CliError::PathConflicted(b"conflict.rs".to_vec()),
                true,
            ),
            (
                "BinaryFile",
                CliError::BinaryFile(b"image.png".to_vec()),
                true,
            ),
            (
                "UnknownRevision",
                CliError::UnknownRevision("nope".to_owned()),
                true,
            ),
            (
                "InvalidPattern",
                CliError::InvalidPattern("unclosed bracket".to_owned()),
                true,
            ),
            (
                "InvalidRevset",
                CliError::InvalidRevset("unexpected token".to_owned()),
                true,
            ),
            (
                "AmbiguousRevision",
                CliError::AmbiguousRevision {
                    prefix: "ab".to_owned(),
                    candidates: vec!["ab12".to_owned(), "ab34".to_owned()],
                },
                true,
            ),
            (
                "UnknownRun",
                CliError::UnknownRun("deadbeef".to_owned()),
                true,
            ),
            (
                "PathNotChangedByRun",
                CliError::PathNotChangedByRun {
                    path: b"file.txt".to_vec(),
                    run: "abcd1234".to_owned(),
                },
                true,
            ),
            (
                "UndoRunExistingConflict",
                CliError::UndoRunExistingConflict {
                    path: "src/lib.rs".to_owned(),
                },
                true,
            ),
            (
                "NotConflicted",
                CliError::NotConflicted {
                    path: "src/main.rs".to_owned(),
                    conflicted: vec!["src/lib.rs".to_owned()],
                },
                true,
            ),
            ("Resolve", CliError::Resolve("bad side".to_owned()), true),
            (
                "Integrate",
                CliError::Integrate("rebase conflict".to_owned()),
                true,
            ),
            ("Apply", CliError::Apply("corrupt patch".to_owned()), true),
            (
                "Editor",
                CliError::Editor("editor exited 1".to_owned()),
                true,
            ),
            ("Tag", CliError::Tag("invalid tag name".to_owned()), true),
            ("Key", CliError::Key("unknown key id".to_owned()), true),
            (
                "UntrustedSigner",
                CliError::UntrustedSigner {
                    key_ids: vec!["0123".to_owned(), "4567".to_owned()],
                },
                true,
            ),
            (
                "Rehearse",
                CliError::Rehearse("unknown mode".to_owned()),
                true,
            ),
            (
                "AgentEnv",
                CliError::AgentEnv("ORD_AGENT_RUN is set without ORD_AGENT_KEY"),
                true,
            ),
            ("DeadRunRecovery", CliError::DeadRunRecovery, true),
            ("AgentWindow", CliError::AgentWindow, true),
            (
                "AgentScopeViolation",
                CliError::AgentScopeViolation {
                    paths: vec!["Cargo.toml".to_owned()],
                    allow_patterns: vec!["src/**".to_owned()],
                    deny_patterns: vec!["src/secret/**".to_owned()],
                },
                true,
            ),
            (
                "BadAgentArgs",
                CliError::BadAgentArgs("missing command"),
                true,
            ),
            (
                "UnknownAgentProfile",
                CliError::UnknownAgentProfile("dev".to_owned()),
                true,
            ),
            ("NeedsYes", CliError::NeedsYes, true),
            (
                "Verify",
                CliError::Verify {
                    position: 3,
                    reason: "bad signature".to_owned(),
                },
                true,
            ),
            (
                "ProofShowInvalid",
                CliError::ProofShowInvalid("truncated json".to_owned()),
                true,
            ),
            (
                "RecordedThenFailed",
                CliError::RecordedThenFailed {
                    op: "sha384:abcdef".to_owned(),
                    source: Box::new(CliError::Io {
                        path: PathBuf::from("file.txt"),
                        source: io::Error::from(ErrorKind::NotFound),
                    }),
                },
                true,
            ),
            (
                "Git",
                CliError::Git {
                    command: "git update-ref".to_owned(),
                    status: Some(1),
                    stderr: "cannot lock ref".to_owned(),
                },
                true,
            ),
            (
                "GitOwnershipRefused",
                CliError::GitOwnershipRefused("dubious ownership".to_owned()),
                true,
            ),
            ("GitData", CliError::GitData("invalid ref"), true),
            ("GitBusy", CliError::GitBusy, true),
            ("GitInProgress", CliError::GitInProgress("rebase"), true),
            (
                "NotColocatable",
                CliError::NotColocatable("bare repository"),
                true,
            ),
            ("NotColocated", CliError::NotColocated, true),
            (
                "HostedEnrollment",
                CliError::HostedEnrollment("invalid token".to_owned()),
                true,
            ),
            (
                "Io",
                CliError::Io {
                    path: PathBuf::from("file.txt"),
                    source: io::Error::from(ErrorKind::NotFound),
                },
                true,
            ),
            ("ProofCreate", CliError::ProofCreate { exit_code: 3 }, false),
            (
                "ProofVerify",
                CliError::ProofVerify {
                    output: "{}".to_owned(),
                    exit_code: 4,
                },
                false,
            ),
        ];

        assert_eq!(cases.len(), 56);
        for (label, err, require_hint) in cases {
            let diag = err.diagnostic();
            assert_plain_user_diagnostic(label, &diag, require_hint);
        }
    }
}

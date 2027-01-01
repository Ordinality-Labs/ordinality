//! Offline `clap`-backed CI guard that extracts quoted `ord ...` recovery
//! commands from [`CliDiagnostic`] hints and hosted status output, substitutes
//! synthetic values for `<placeholder>` tokens, and verifies every command
//! parses cleanly through [`super::Cli`].

use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::time::Duration;

use clap::error::ErrorKind as ClapErrorKind;
use clap::Parser;
use pqvcs_cli_core::error::{
    CliDiagnostic, CliError, InvalidPathReason, ScopeViolationDisposition,
};
use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::error::{
    ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::identity::KeyState;
use pqvcs_kernel::log::ServerEnvelope;
use pqvcs_keystore::KeyStoreError;

use super::{Cli, Command};

fn dummy_object_id() -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, b"hint-guard")
}

fn dummy_key_id() -> KeyId {
    KeyId::from_slice(&[0xab; 48]).expect("48-byte key id")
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

/// Extracts quoted `ord ...` commands delimited by single quotes or backticks.
pub(super) fn extract_quoted_ord_commands(text: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'\'' || quote == b'`' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                end += 1;
            }
            if end < bytes.len() {
                let candidate = &text[start..end];
                // Ignore JS string concatenation fragments like `'ord diff -r ' + safeRev`.
                let is_concat_fragment = text[end + 1..].trim_start().starts_with('+');
                if !is_concat_fragment && candidate.starts_with("ord ") {
                    commands.push(candidate.to_owned());
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    commands
}

/// Replaces Rust format expressions (`{}`, `{ident}`, `{ident:...}`) in a
/// command template with synthetic values while unescaping `{{` and `}}`.
fn substitute_format_expressions(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    out.push('{');
                    i += 2;
                    continue;
                }
                let mut end = i + 1;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end < chars.len() {
                    let expr: String = chars[i + 1..end].iter().collect();
                    out.push_str(substitute_format_expr(&expr));
                    i = end + 1;
                    continue;
                }
                out.push('{');
                i += 1;
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    out.push('}');
                    i += 2;
                    continue;
                }
                out.push('}');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

fn substitute_format_expr(expr: &str) -> &'static str {
    let name = expr.split(':').next().unwrap_or("").trim();
    if name.contains("path")
        || name.contains("file")
        || name.contains("escaped")
        || name.contains("quoted")
    {
        "file.txt"
    } else if name.contains("prefix")
        || name.contains("short")
        || name.contains("rev")
        || name.contains("change")
    {
        "abcd1234"
    } else if name.contains("side") {
        "ours"
    } else {
        "value"
    }
}

/// Splits a shell-like command line into argv tokens, respecting single and
/// double quotes and substituting synthetic values for format expressions and
/// `<placeholder>` tokens.
fn tokenize_and_fill_placeholders(command: &str) -> Vec<String> {
    let expanded = substitute_format_expressions(command);
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    for ch in expanded.chars() {
        match ch {
            '\'' if !in_double_quote => in_single_quote = !in_single_quote,
            '"' if !in_single_quote => in_double_quote = !in_double_quote,
            c if c.is_ascii_whitespace() && !in_single_quote && !in_double_quote => {
                if !current.is_empty() {
                    if let Some(tok) = substitute_placeholder(&current) {
                        tokens.push(tok);
                    }
                    current.clear();
                }
            }
            other => current.push(other),
        }
    }
    if !current.is_empty()
        && let Some(tok) = substitute_placeholder(&current)
    {
        tokens.push(tok);
    }
    tokens
}

fn substitute_placeholder(token: &str) -> Option<String> {
    if token.starts_with('[') && token.ends_with(']') {
        let inner = &token[1..token.len() - 1];
        if inner.starts_with('-') {
            // Optional flag choice like `[--global|--local]`: omit optional flag.
            return None;
        }
    }
    if token.starts_with('<') && token.ends_with('>') {
        let inner = &token[1..token.len() - 1];
        if inner.contains('|') {
            let alts: Vec<&str> = inner
                .split('|')
                .map(str::trim)
                .filter(|alt| !alt.is_empty() && *alt != "...")
                .collect();
            if alts.contains(&"list") {
                return Some("list".to_owned());
            }
            if let Some(first) = alts.first() {
                return Some((*first).to_owned());
            }
        }
        let replacement = match token {
            "<path>" | "<PATH>" | "<file>" | "<dest>" | "<DEST>" => "file.txt".to_owned(),
            "<dir>" | "<DIR>" => ".".to_owned(),
            "<rev>" | "<REV>" => "@-".to_owned(),
            "<N>" | "<n>" => "1".to_owned(),
            "<prefix>" => "abcd1234".to_owned(),
            "<command>" => "true".to_owned(),
            "<side>" | "<SIDE>" => "ours".to_owned(),
            "<digest>" => "0".repeat(96),
            "<key-id>" => "0123456789abcdef".to_owned(),
            "<preset>" => "vimdiff".to_owned(),
            "<message>" | "<MESSAGE>" => "msg".to_owned(),
            "<key>" | "<KEY>" => "user.name".to_owned(),
            "<value>" | "<VALUE>" => "value".to_owned(),
            "<range>" | "<RANGE>" => "..@".to_owned(),
            "<date>" | "<DATE>" => "30d".to_owned(),
            "<count>" | "<COUNT>" => "10".to_owned(),
            _ => "value".to_owned(),
        };
        return Some(replacement);
    }
    Some(token.to_owned())
}

/// Validates cross-argument requirements enforced outside clap (for example,
/// `apply_resolution` in `crates/pqvcs-cli-mutate/src/commands/resolve.rs`).
fn validate_parsed_command(label: &str, command: &str, cli: &Cli) -> Result<(), String> {
    if let Command::Resolve(args) = &cli.command {
        if args.mark_resolved && !args.all && args.paths.is_empty() {
            return Err(format!(
                "{label}: recovery hint command {command:?} uses --mark-resolved without a path or --all"
            ));
        }
        if args.take.is_some() && !args.all && args.paths.is_empty() {
            return Err(format!(
                "{label}: recovery hint command {command:?} uses --take without a path or --all"
            ));
        }
        if args.all && !args.paths.is_empty() {
            return Err(format!(
                "{label}: recovery hint command {command:?} combines --all with explicit path arguments"
            ));
        }
        if args.hunk.is_some() && args.paths.len() != 1 {
            return Err(format!(
                "{label}: recovery hint command {command:?} uses --hunk without exactly one path"
            ));
        }
    }
    Ok(())
}

pub(super) fn check_command_valid(label: &str, command: &str) -> Result<(), String> {
    let argv = tokenize_and_fill_placeholders(command);
    if argv.first().map(String::as_str) != Some("ord") {
        return Err(format!(
            "{label}: expected command starting with 'ord', got {argv:?}"
        ));
    }
    let os_argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
    if argv == ["ord", "help", "--all"] || super::help_topic_text(&os_argv[1..]).is_some() {
        return Ok(());
    }
    match Cli::try_parse_from(&argv) {
        Ok(cli) => validate_parsed_command(label, command, &cli),
        Err(err) if err.kind() == ClapErrorKind::DisplayHelp => Ok(()),
        Err(err) => Err(format!(
            "{label}: recovery hint command {command:?} (argv={argv:?}) failed clap parsing:\n{err}"
        )),
    }
}

fn assert_command_parses(label: &str, command: &str) {
    if let Err(msg) = check_command_valid(label, command) {
        panic!("{msg}");
    }
}

fn assert_no_debug_leaks(label: &str, text: &str) {
    for forbidden in [
        "ProtectedEvidenceError",
        "OfflineBundleError",
        "MissingDependency",
        "MalformedEvidence",
        "WireError {",
        "PccRefusal {",
        "ObjectFormat::",
        "Origin::",
    ] {
        assert!(
            !text.contains(forbidden),
            "{label}: leaked forbidden Debug marker {forbidden:?} in {text:?}"
        );
    }
}

fn assert_diagnostic_hints_parse(label: &str, diag: &CliDiagnostic) {
    assert_no_debug_leaks(label, &diag.summary);
    if let Some(hint) = &diag.hint {
        assert_no_debug_leaks(label, hint);
        for command in extract_quoted_ord_commands(hint) {
            assert_command_parses(label, &command);
        }
    }
}

fn all_representative_cli_errors() -> Vec<(&'static str, CliError)> {
    vec![
        ("NoRepository", CliError::NoRepository),
        (
            "RepositoryExists",
            CliError::RepositoryExists(PathBuf::from("/tmp/repo/.ord")),
        ),
        (
            "Config",
            CliError::Config {
                key: "profile".to_owned(),
                value: "bad".to_owned(),
            },
        ),
        (
            "ConfigUnknownKey",
            CliError::ConfigUnknownKey("user.nmae".to_owned()),
        ),
        (
            "ConfigImmutable",
            CliError::ConfigImmutable {
                key: "profile",
                reason: "fixed at init",
            },
        ),
        (
            "Locked",
            CliError::Locked {
                waited: Duration::from_millis(250),
                holder_pid: Some(42),
                holder_command: Some("save".to_owned()),
                holder_timestamp: Some(1_735_030_000),
            },
        ),
        (
            "KeyStoreInWorkingCopy",
            CliError::KeyStoreInWorkingCopy {
                key_dir: "repo/.keys".to_owned(),
                repo_root: "repo".to_owned(),
                guidance: "set ORD_KEY_DIR to a private directory outside the repository"
                    .to_owned(),
            },
        ),
        ("NothingToSave", CliError::NothingToSave),
        ("ProofNothingToCapture", CliError::ProofNothingToCapture),
        ("AgentNoVerify", CliError::AgentNoVerify),
        (
            "AgentRemoteActionBlocked",
            CliError::AgentRemoteActionBlocked {
                action: "ord git push".to_owned(),
                policy: "prompt".to_owned(),
                reason: "non-interactive".to_owned(),
            },
        ),
        ("AgentGcForce", CliError::AgentGcForce),
        ("AgentCleanForce", CliError::AgentCleanForce),
        ("GcBlocked", CliError::GcBlocked("blocked".to_owned())),
        ("AgentOpAbandon", CliError::AgentOpAbandon),
        (
            "OpAbandonBlocked",
            CliError::OpAbandonBlocked("blocked".to_owned()),
        ),
        (
            "HookFailed",
            CliError::HookFailed {
                stage: "pre-save".to_owned(),
                hook: "pre-save".to_owned(),
                reason: "exited 1".to_owned(),
            },
        ),
        ("Proof", CliError::Proof("missing target".to_owned())),
        (
            "WitnessTrustAnchors",
            CliError::WitnessTrustAnchors(
                "invalid witness trust anchors: witness evidence data is structurally malformed"
                    .to_owned(),
            ),
        ),
        (
            "ProofVerification",
            CliError::ProofVerification("bundle invalid".to_owned()),
        ),
        (
            "ProofProtect",
            CliError::ProofProtect("incomplete evidence (witness-evidence)".to_owned()),
        ),
        ("NothingToUndo", CliError::NothingToUndo),
        ("NothingToRedo", CliError::NothingToRedo),
        (
            "PathNotFound",
            CliError::PathNotFound(b"missing.txt".to_vec()),
        ),
        (
            "InvalidPath::OutsideRepository",
            CliError::InvalidPath {
                path: PathBuf::from("../other"),
                reason: InvalidPathReason::OutsideRepository,
            },
        ),
        ("RestoreFromWorkingCopy", CliError::RestoreFromWorkingCopy),
        (
            "PathConflicted",
            CliError::PathConflicted(b"dir/my file.txt".to_vec()),
        ),
        ("BinaryFile", CliError::BinaryFile(b"image.png".to_vec())),
        (
            "InvalidUsage",
            CliError::InvalidUsage("bad flag".to_owned()),
        ),
        (
            "AmbiguousPath",
            CliError::AmbiguousPath(b"readme.md".to_vec()),
        ),
        (
            "UnknownOperation",
            CliError::UnknownOperation("deadbeef".to_owned()),
        ),
        (
            "AmbiguousOperation",
            CliError::AmbiguousOperation {
                prefix: "ab12".to_owned(),
                candidates: vec!["ab1201".to_owned(), "ab1202".to_owned()],
            },
        ),
        ("NotAFile", CliError::NotAFile(b"subdir".to_vec())),
        (
            "UnknownRevision",
            CliError::UnknownRevision("nope".to_owned()),
        ),
        (
            "InvalidPattern",
            CliError::InvalidPattern("unclosed".to_owned()),
        ),
        (
            "InvalidRevset",
            CliError::InvalidRevset("unexpected".to_owned()),
        ),
        (
            "InvalidTemplate",
            CliError::InvalidTemplate("unknown".to_owned()),
        ),
        (
            "AmbiguousRevision",
            CliError::AmbiguousRevision {
                prefix: "ab".to_owned(),
                candidates: vec!["ab12".to_owned(), "ab34".to_owned()],
            },
        ),
        ("UnknownRun", CliError::UnknownRun("deadbeef".to_owned())),
        (
            "PathNotChangedByRun",
            CliError::PathNotChangedByRun {
                path: b"file.txt".to_vec(),
                run: "abcd1234".to_owned(),
            },
        ),
        (
            "UndoRunExistingConflict",
            CliError::UndoRunExistingConflict {
                path: "src/lib.rs".to_owned(),
            },
        ),
        (
            "PathNotChangedByRevision",
            CliError::PathNotChangedByRevision {
                path: b"file.txt".to_vec(),
                revision: "@-".to_owned(),
            },
        ),
        (
            "PathNotChangedByOperation",
            CliError::PathNotChangedByOperation {
                path: b"file.txt".to_vec(),
                op: "abcd1234".to_owned(),
            },
        ),
        (
            "UndoRevisionExistingConflict",
            CliError::UndoRevisionExistingConflict {
                path: "src/lib.rs".to_owned(),
            },
        ),
        (
            "UndoRevision",
            CliError::UndoRevision("revision has multiple parents".to_owned()),
        ),
        (
            "NotConflicted",
            CliError::NotConflicted {
                path: "src/main.rs".to_owned(),
                conflicted: vec!["src/lib.rs".to_owned()],
            },
        ),
        ("Resolve", CliError::Resolve("bad side".to_owned())),
        ("DiffTool", CliError::DiffTool("bad tool".to_owned())),
        ("Integrate", CliError::Integrate("conflict".to_owned())),
        (
            "RebaseExecFailed",
            CliError::RebaseExecFailed {
                command: "cargo test".to_owned(),
                status: Some(1),
            },
        ),
        ("Apply", CliError::Apply("bad patch".to_owned())),
        ("Editor", CliError::Editor("editor failed".to_owned())),
        ("Tag", CliError::Tag("bad tag".to_owned())),
        ("Workspace", CliError::Workspace("exists".to_owned())),
        (
            "StaleWorkspace",
            CliError::StaleWorkspace {
                workspace: "ws".to_owned(),
            },
        ),
        (
            "WorkspaceForgotten",
            CliError::WorkspaceForgotten("ws".to_owned()),
        ),
        ("Branch", CliError::Branch("exists".to_owned())),
        ("Switch", CliError::Switch("missing".to_owned())),
        ("Shelve", CliError::Shelve("empty".to_owned())),
        ("Stash", CliError::Stash("empty".to_owned())),
        ("Key", CliError::Key("unknown".to_owned())),
        (
            "UntrustedSigner::Single",
            CliError::UntrustedSigner {
                key_ids: vec!["0123abcd".to_owned()],
            },
        ),
        (
            "UntrustedSigner::Multiple",
            CliError::UntrustedSigner {
                key_ids: vec!["0123abcd".to_owned(), "4567ef01".to_owned()],
            },
        ),
        (
            "RevokedSigner",
            CliError::RevokedSigner {
                entries: vec!["0123abcd".to_owned()],
            },
        ),
        ("Rehearse", CliError::Rehearse("bad args".to_owned())),
        ("Forge::Merge", CliError::Forge("merge conflict".to_owned())),
        (
            "Forge::Usage",
            CliError::Forge("invalid argument".to_owned()),
        ),
        ("Bisect", CliError::Bisect("bad state".to_owned())),
        ("BisectInProgress", CliError::BisectInProgress),
        ("AgentEnv", CliError::AgentEnv("partial env")),
        ("DeadRunRecovery", CliError::DeadRunRecovery),
        ("AgentWindow", CliError::AgentWindow),
        (
            "AgentRunBoundary",
            CliError::AgentRunBoundary("across RUN_START".to_owned()),
        ),
        (
            "AgentTimeout",
            CliError::AgentTimeout {
                limit: "10s".to_owned(),
                reason: "timeout",
                forced_kill: false,
            },
        ),
        (
            "AgentScopeViolation::Kept",
            CliError::AgentScopeViolation {
                paths: vec!["src/file.rs".to_owned()],
                allow_patterns: vec!["docs/**".to_owned()],
                deny_patterns: vec![],
                disposition: ScopeViolationDisposition::Kept,
            },
        ),
        (
            "AgentScopeViolation::KeptEmpty",
            CliError::AgentScopeViolation {
                paths: vec![],
                allow_patterns: vec!["docs/**".to_owned()],
                deny_patterns: vec![],
                disposition: ScopeViolationDisposition::Kept,
            },
        ),
        ("BadAgentArgs", CliError::BadAgentArgs("missing command")),
        (
            "UnknownAgentProfile",
            CliError::UnknownAgentProfile("missing".to_owned()),
        ),
        ("NeedsYes", CliError::NeedsYes),
        (
            "Verify",
            CliError::Verify {
                position: 1,
                reason: "bad".to_owned(),
            },
        ),
        (
            "VerifyUnrepairable",
            CliError::VerifyUnrepairable {
                position: 1,
                reason: "bad".to_owned(),
            },
        ),
        (
            "ProofShowInvalid",
            CliError::ProofShowInvalid("truncated".to_owned()),
        ),
        (
            "RecordedThenFailed",
            CliError::RecordedThenFailed {
                op: "abcd1234".to_owned(),
                source: Box::new(CliError::NothingToSave),
            },
        ),
        (
            "Git",
            CliError::Git {
                command: "git status".to_owned(),
                status: Some(128),
                stderr: "fatal".to_owned(),
            },
        ),
        (
            "GitOwnershipRefused",
            CliError::GitOwnershipRefused("dubious ownership".to_owned()),
        ),
        ("GitData", CliError::GitData("bad ref")),
        ("GitBusy", CliError::GitBusy),
        ("GitInProgress", CliError::GitInProgress("rebase")),
        ("NotColocatable", CliError::NotColocatable("bare repo")),
        ("NotColocated", CliError::NotColocated),
        (
            "HostedEnrollment",
            CliError::HostedEnrollment("invalid preview".to_owned()),
        ),
        (
            "CorruptLocalMetadata::Generic",
            CliError::corrupt_local_metadata("/tmp/repo/.ord/head", "truncated"),
        ),
        (
            "CorruptLocalMetadata::Bisect",
            CliError::corrupt_local_metadata("/tmp/repo/.ord/bisect-state.json", "bad json"),
        ),
        (
            "CorruptLocalMetadata::WorkspaceRoot",
            CliError::corrupt_local_metadata("/tmp/repo/.ord/workspaces/ws2/root", "bad utf8"),
        ),
        (
            "Io",
            CliError::Io {
                path: PathBuf::from("file.txt"),
                source: io::Error::from(ErrorKind::NotFound),
            },
        ),
        (
            "JsonUnsupported",
            CliError::JsonUnsupported { command: "diff" },
        ),
    ]
}

fn all_representative_kernel_and_keystore_errors() -> Vec<(&'static str, CliError)> {
    vec![
        (
            "Kernel::Decode",
            CliError::Kernel(DecodeError::Truncated.into()),
        ),
        (
            "Kernel::NotFound",
            CliError::Kernel(KernelError::NotFound(dummy_object_id())),
        ),
        (
            "Kernel::ProfileMismatch",
            CliError::Kernel(KernelError::ProfileMismatch {
                expected: Profile::Default,
                found: b"strict".to_vec(),
            }),
        ),
        (
            "Kernel::DuplicateEntry",
            CliError::Kernel(KernelError::DuplicateEntry {
                entry_id: "deadbeef".to_owned(),
                existing: dummy_envelope(),
            }),
        ),
        (
            "Kernel::KeyState",
            CliError::Kernel(KernelError::KeyState {
                key: dummy_key_id(),
                state: KeyState::Revoked,
            }),
        ),
        (
            "Kernel::Sig",
            CliError::Kernel(SigError::MlDsaFailed.into()),
        ),
        (
            "Kernel::Delegation::NotCovered",
            CliError::Kernel(DelegationError::NotCovered { reason: "path" }.into()),
        ),
        (
            "Kernel::Delegation::OutsideWindow",
            CliError::Kernel(DelegationError::OutsideWindow.into()),
        ),
        (
            "Kernel::Delegation::TooLong",
            CliError::Kernel(DelegationError::TooLong.into()),
        ),
        (
            "Kernel::Delegation::BadSignature",
            CliError::Kernel(DelegationError::BadSignature.into()),
        ),
        (
            "Kernel::Delegation::Missing",
            CliError::Kernel(DelegationError::Missing.into()),
        ),
        (
            "Kernel::Proof::IndexOutOfRange",
            CliError::Kernel(ProofError::IndexOutOfRange { index: 5, size: 3 }.into()),
        ),
        (
            "Kernel::Proof::RootMismatch",
            CliError::Kernel(ProofError::RootMismatch.into()),
        ),
        (
            "Kernel::Corrupt",
            CliError::Kernel(KernelError::Corrupt { index: 1 }),
        ),
        (
            "Kernel::PackIndex",
            CliError::Kernel(KernelError::PackIndex {
                path: PathBuf::from(".ord/objects/pack/p.idx"),
                reason: "bad".to_owned(),
            }),
        ),
        (
            "Kernel::Artifact",
            CliError::Kernel(
                ArtifactError::UnsupportedInThisBuild {
                    alg: SigAlgorithm::CompositeMlDsa87EcdsaP384,
                }
                .into(),
            ),
        ),
        (
            "KeyStore::NoLocation",
            CliError::KeyStore(KeyStoreError::NoLocation),
        ),
    ]
}

#[test]
fn every_cli_diagnostic_hint_command_parses_with_clap() {
    for (label, err) in all_representative_cli_errors()
        .into_iter()
        .chain(all_representative_kernel_and_keystore_errors())
    {
        let diag = err.diagnostic();
        assert_diagnostic_hints_parse(label, &diag);
    }
}

fn assert_diagnostic_text_hints_parse(cases: &[(&str, String)]) {
    for (label, content) in cases {
        let cmds = extract_quoted_ord_commands(content);
        assert!(!cmds.is_empty(), "{label}: no ord commands in {content:?}");
        cmds.iter()
            .for_each(|cmd| assert_command_parses(label, cmd));
    }
}

#[test]
fn hosted_unenrolled_status_hints_parse_with_clap() {
    let [text, json] = pqvcs_cli_hosted::hosted::unenrolled_status_diagnostic_texts();
    assert_diagnostic_text_hints_parse(&[
        ("hosted::status::text", text),
        ("hosted::status::json", json),
    ]);
}

#[test]
fn op_abandon_blocker_and_dry_run_hints_parse_with_clap() {
    let [blocked, dry_text, dry_json] =
        pqvcs_cli_inspect::commands::op::op_abandon_blocker_diagnostic_texts();
    assert_diagnostic_text_hints_parse(&[
        ("op_abandon::format_blockers", blocked),
        ("op_abandon::dry_run::text", dry_text),
        ("op_abandon::dry_run::json", dry_json),
    ]);
}

#[test]
fn seven_previously_failing_recovery_hints_parse_cleanly() {
    let repaired_hints = [
        ("agent_close", "ord agent close <prefix>"),
        ("hosted_preview", "ord hosted preview --help"),
        ("resolve_mode_only", "ord resolve --take <side> <path>"),
        ("undo_parent", "ord undo --revision <rev> --parent <N>"),
        ("file_show", "ord file show <path>"),
        ("workspace_add", "ord workspace add <path>"),
        ("agent_run", "ord agent -- <command>"),
        // Guardrail: `ord agent rollback --to-start` stays valid without `--run`.
        ("agent_rollback", "ord agent rollback --to-start"),
    ];
    for (label, command) in repaired_hints {
        assert_command_parses(label, command);
    }
}

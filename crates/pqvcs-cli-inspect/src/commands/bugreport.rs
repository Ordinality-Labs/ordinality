//! `ord bugreport [--output <PATH>] [--json]`: lock-safe, sanitized diagnostic
//! bundle generator.
//!
//! Collects read-only environment, binary version and build commit SHA, Git
//! version, `ord doctor` checks, lock probe status, non-secret `.ord/config`,
//! recent operation metadata, `ord verify` status, and `orphan::scan_repo`
//! results while automatically redacting home directories, repository absolute
//! paths, `ORD_KEY_DIR` / `PQVCS_KEY_DIR` / resolved key-store paths,
//! environment tokens, and all key material. Opens
//! repositories via [`Repo::open_read_only_nonblocking`] so it never blocks
//! behind an active writer, never reads private key files or working-copy file
//! contents, and never mutates `.ord/`.

mod hosted;
mod redact;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::hosted_state::LocalHostedState;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_id, LocalOperationRecord};
use pqvcs_keystore::{DeviceKeyDirEnvStatus, KeyStore, DEVICE_KEY_DIR_VAR};

use self::hosted::HostedDiagnostic;
#[cfg(test)]
pub(crate) use self::redact::redact_text;
#[cfg(not(test))]
use self::redact::redact_text;
use super::bridge_config::BridgeConfigInspection;
use super::doctor::{self, DoctorCheck, OrphanCounts};
use super::log::{format_time, print as print_stdout, type_name};
use super::orphan::{OrphanItem, OrphanReport};
use super::save::id_prefix;
use super::verify::verify_repo_with_bridge_format;
use super::version::BUILD_COMMIT_SHA;
use super::RunContext;
use crate::error::CliError;
use crate::git::colocate;
use crate::json::{self, JsonArray, JsonObject, JsonSink, JsonWriter};
use crate::repo::{Config, LockProbeStatus, Repo};

/// Maximum number of recent operations included in a bug report.
const RECENT_OPS_LIMIT: usize = 10;

/// Arguments of `ord bugreport`.
#[derive(Debug)]
pub struct BugreportArgs {
    /// Write the diagnostic bundle to `<PATH>` instead of standard output.
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct RecentOpSummary {
    position: u64,
    op_id: String,
    op_type: String,
    time_ms: u64,
    is_agent: bool,
}

#[derive(Debug, Clone)]
enum VerifyDiagnostic {
    Passed {
        operations: u64,
        signers: u64,
        objects: u64,
        unrecovered_tail_bytes: u64,
    },
    Failed {
        position: Option<u64>,
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct RedactedDoctorCheck {
    name: &'static str,
    status: &'static str,
    message: String,
}

#[derive(Debug, Clone)]
struct RedactedOrphanItem {
    class: &'static str,
    class_label: &'static str,
    id: String,
    summary: String,
    reachable_elsewhere: bool,
    reachability_locations: Vec<String>,
    recovery_command: Option<String>,
    recovery_guidance: String,
    blocks_gc: bool,
}

impl RedactedOrphanItem {
    fn from_item(item: &OrphanItem, extra_paths: &[PathBuf], key_dir: Option<&Path>) -> Self {
        Self {
            class: item.class.as_str(),
            class_label: item.class.label(),
            id: redact_text(&item.id, extra_paths, key_dir),
            summary: redact_text(&item.summary, extra_paths, key_dir),
            reachable_elsewhere: item.reachable_elsewhere,
            reachability_locations: item
                .reachability_locations
                .iter()
                .map(|loc| redact_text(loc, extra_paths, key_dir))
                .collect(),
            recovery_command: item
                .recovery
                .command
                .as_deref()
                .map(|cmd| redact_text(cmd, extra_paths, key_dir)),
            recovery_guidance: redact_text(&item.recovery.guidance, extra_paths, key_dir),
            blocks_gc: item.blocks_gc,
        }
    }

    fn write_json<S: JsonSink>(&self, obj: &mut JsonObject<'_, S>) {
        obj.field_str("class", self.class);
        obj.field_str("id", &self.id);
        obj.field_str("summary", &self.summary);
        obj.field_bool("reachable_elsewhere", self.reachable_elsewhere);
        obj.field_array("reachability_locations", |arr| {
            for loc in &self.reachability_locations {
                arr.str(loc);
            }
        });
        obj.field_opt_str("recovery_command", self.recovery_command.as_deref());
        obj.field_str("recovery_guidance", &self.recovery_guidance);
        obj.field_bool("blocks_gc", self.blocks_gc);
    }
}

#[derive(Debug, Clone)]
struct OrphanDiagnostic {
    clean: bool,
    blocking_gc: bool,
    counts: OrphanCounts,
    items: Vec<RedactedOrphanItem>,
}

impl OrphanDiagnostic {
    fn from_report(report: &OrphanReport, extra_paths: &[PathBuf], key_dir: Option<&Path>) -> Self {
        Self {
            clean: report.is_clean(),
            blocking_gc: report.has_blocking_items(),
            counts: OrphanCounts::from_report(report),
            items: report
                .items
                .iter()
                .map(|item| RedactedOrphanItem::from_item(item, extra_paths, key_dir))
                .collect(),
        }
    }

    fn write_json<S: JsonSink>(&self, obj: &mut JsonObject<'_, S>) {
        obj.field_bool("clean", self.clean);
        obj.field_bool("blocking_gc", self.blocking_gc);
        obj.field_object("counts", |c| self.counts.write_json(c));
        obj.field_array("items", |arr| {
            for item in &self.items {
                arr.object(|o| item.write_json(o));
            }
        });
    }
}

#[derive(Debug, Clone)]
struct EnvDiagnostic {
    ord_key_dir_set: bool,
    pqvcs_key_dir_set: bool,
    git_version: Option<String>,
    git_unavailable: Option<&'static str>,
    doctor_checks: Vec<RedactedDoctorCheck>,
}

#[derive(Debug, Clone)]
struct RepoDiagnostic {
    config: ConfigDiagnostic,
    git_colocated: bool,
    lock_status: &'static str,
    recent_ops: Vec<RecentOpSummary>,
    oplog_corruption_index: Option<u64>,
    verify: VerifyDiagnostic,
    orphans: Option<OrphanDiagnostic>,
    hosted: Option<HostedDiagnostic>,
}

#[derive(Debug, Clone)]
struct ConfigDiagnostic {
    format: u64,
    hash: String,
    profile: &'static str,
    case_insensitive: bool,
    normalization: String,
    max_new_file_size: u64,
    git_provenance_trailers: bool,
    mergetool: Option<String>,
    pre_save_hook_configured: bool,
    allow_tracked_pre_save_hook: bool,
    git_pre_commit_hook: bool,
}

impl ConfigDiagnostic {
    fn from_config(cfg: &Config, extra_paths: &[PathBuf], key_dir: Option<&Path>) -> Self {
        let profile = match cfg.profile {
            Profile::Default => "default",
            Profile::Strict => "strict",
        };
        let mergetool = cfg
            .mergetool
            .as_deref()
            .map(|value| redact_text(value, extra_paths, key_dir));
        Self {
            format: cfg.format,
            hash: cfg.hash.name().to_owned(),
            profile,
            case_insensitive: cfg.case_insensitive,
            normalization: cfg.normalization.as_str().to_owned(),
            max_new_file_size: cfg.max_new_file_size,
            git_provenance_trailers: cfg.git_provenance_trailers,
            mergetool,
            pre_save_hook_configured: cfg.pre_save_hook.is_some(),
            allow_tracked_pre_save_hook: cfg.allow_tracked_pre_save_hook,
            git_pre_commit_hook: cfg.git_pre_commit_hook,
        }
    }
}

const fn lock_status_str(status: LockProbeStatus) -> &'static str {
    match status {
        LockProbeStatus::Available => "available",
        LockProbeStatus::WriterActive => "writer_active",
        LockProbeStatus::Missing => "missing",
    }
}

fn redact_doctor_checks(
    checks: &[DoctorCheck],
    extra_paths: &[PathBuf],
    key_dir: Option<&Path>,
) -> Vec<RedactedDoctorCheck> {
    checks
        .iter()
        .map(|c| RedactedDoctorCheck {
            name: c.name,
            status: c.status.as_str(),
            message: redact_text(&c.message, extra_paths, key_dir),
        })
        .collect()
}

/// Generates a sanitized diagnostic bundle in Markdown or JSON without
/// blocking on `.ord/lock`.
pub fn bugreport(args: &BugreportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let snapshot = doctor::collect_diagnostics(ctx, None);
    let mut extra_paths: Vec<PathBuf> = Vec::new();
    if let Some(repo) = snapshot.opened_repo.as_ref() {
        extra_paths.push(repo.root().to_path_buf());
        extra_paths.push(repo.dir().to_path_buf());
        extra_paths.push(repo.workspace_dir().to_path_buf());
    }
    let key_dir = ctx.key_store().ok().map(|store| store.dir().to_path_buf());
    let key_dir_env: DeviceKeyDirEnvStatus =
        KeyStore::device_env_status(pqvcs_cli_core::env::var_os);

    let env_diag = EnvDiagnostic {
        ord_key_dir_set: key_dir_env.ord_key_dir_set,
        pqvcs_key_dir_set: key_dir_env.pqvcs_key_dir_set,
        git_version: snapshot
            .git_version
            .as_deref()
            .map(|ver| redact_text(ver, &extra_paths, key_dir.as_deref())),
        git_unavailable: snapshot.git_unavailable,
        doctor_checks: redact_doctor_checks(&snapshot.checks, &extra_paths, key_dir.as_deref()),
    };

    if snapshot.opened_repo.is_none()
        && let Some(err_reason) = snapshot.repo_open_error.as_deref()
    {
        let reason = redact_text(err_reason, &extra_paths, key_dir.as_deref());
        return emit_open_error_report(args, ctx, &env_diag, &reason, key_dir.as_deref());
    }

    let repo_diag = snapshot.opened_repo.as_ref().map(|repo| {
        let lock_status = snapshot.lock_status.unwrap_or(LockProbeStatus::Available);
        let known_bridge_format = match snapshot.bridge_config.as_ref() {
            Some(BridgeConfigInspection::Valid(cfg)) => Some(Some(cfg.object_format)),
            Some(BridgeConfigInspection::Absent) => Some(None),
            _ => None,
        };
        collect_repo_diagnostic(
            repo,
            lock_status,
            known_bridge_format,
            snapshot.orphan_report.as_ref(),
            snapshot.hosted_state.as_ref(),
            &extra_paths,
            key_dir.as_deref(),
        )
    });

    if ctx.is_json() {
        return match args.output.as_deref() {
            Some(target) => write_json_file(ctx, target, |w| {
                write_bugreport_json(w, repo_diag.as_ref(), &env_diag);
            }),
            None => json::print_success_stream(ctx, "bugreport", |w| {
                write_bugreport_json(w, repo_diag.as_ref(), &env_diag);
            }),
        };
    }

    let output_text = render_markdown(repo_diag.as_ref(), &env_diag);
    let sanitized = redact_text(&output_text, &extra_paths, key_dir.as_deref());
    write_output(args.output.as_deref(), ctx, &sanitized)
}

fn emit_open_error_report(
    args: &BugreportArgs,
    ctx: &RunContext,
    env_diag: &EnvDiagnostic,
    error_reason: &str,
    key_dir: Option<&Path>,
) -> Result<(), CliError> {
    if ctx.is_json() {
        return match args.output.as_deref() {
            Some(target) => write_json_file(ctx, target, |w| {
                write_open_error_json(w, env_diag, error_reason);
            }),
            None => json::print_success_stream(ctx, "bugreport", |w| {
                write_open_error_json(w, env_diag, error_reason);
            }),
        };
    }
    let mut out = String::new();
    write_env_markdown(&mut out, env_diag);
    write_doctor_checks_markdown(&mut out, &env_diag.doctor_checks);
    let _ = writeln!(out, "## Repository");
    let _ = writeln!(out, "- Status: failed to open repository ({error_reason})");
    let sanitized = redact_text(&out, &[], key_dir);
    write_output(args.output.as_deref(), ctx, &sanitized)
}

fn write_open_error_json<S: JsonSink>(
    w: &mut JsonWriter<S>,
    env_diag: &EnvDiagnostic,
    error_reason: &str,
) {
    w.object(|obj| {
        obj.field_str("product", "Ordinality");
        obj.field_str("binary", "ord");
        obj.field_str("version", env!("CARGO_PKG_VERSION"));
        obj.field_str("commit", BUILD_COMMIT_SHA);
        obj.field_opt_str("git_version", env_diag.git_version.as_deref());
        obj.field_str("os", std::env::consts::OS);
        obj.field_str("arch", std::env::consts::ARCH);
        obj.field_str("family", std::env::consts::FAMILY);
        obj.field_bool("ord_key_dir_set", env_diag.ord_key_dir_set);
        obj.field_bool("pqvcs_key_dir_set", env_diag.pqvcs_key_dir_set);
        obj.field_array("doctor_checks", |arr| {
            write_doctor_checks_json(arr, &env_diag.doctor_checks);
        });
        obj.field_bool("repository_found", false);
        obj.field_str("repository_open_error", error_reason);
    });
}

fn collect_repo_diagnostic(
    repo: &Repo,
    lock_status: LockProbeStatus,
    known_bridge_format: Option<Option<pqvcs_kernel::git::ObjectFormat>>,
    orphan_report: Option<&OrphanReport>,
    hosted_state: Option<&LocalHostedState>,
    extra_paths: &[PathBuf],
    key_dir: Option<&Path>,
) -> RepoDiagnostic {
    let config = ConfigDiagnostic::from_config(repo.config(), extra_paths, key_dir);
    let git_colocated =
        orphan_report.map_or_else(|| colocate::is_colocated(repo), |report| report.colocated);
    let (recent_ops, oplog_corruption_index) = collect_recent_ops(repo);
    let verify = match verify_repo_with_bridge_format(repo, known_bridge_format) {
        Ok(summary) => VerifyDiagnostic::Passed {
            operations: summary.operations,
            signers: u64::try_from(summary.signers.len()).unwrap_or(u64::MAX),
            objects: summary.objects,
            unrecovered_tail_bytes: summary.report.unrecovered_tail_bytes,
        },
        Err(CliError::Verify { position, reason }) => VerifyDiagnostic::Failed {
            position: Some(position),
            reason: redact_text(&reason, extra_paths, key_dir),
        },
        Err(err) => VerifyDiagnostic::Failed {
            position: None,
            reason: redact_text(&err.to_string(), extra_paths, key_dir),
        },
    };
    let orphans =
        orphan_report.map(|report| OrphanDiagnostic::from_report(report, extra_paths, key_dir));
    let hosted = hosted_state
        .filter(|state| state.has_any_hosted_state())
        .map(|state| HostedDiagnostic::from_state(state, extra_paths, key_dir));
    RepoDiagnostic {
        config,
        git_colocated,
        lock_status: lock_status_str(lock_status),
        recent_ops,
        oplog_corruption_index,
        verify,
        orphans,
        hosted,
    }
}

fn collect_recent_ops(repo: &Repo) -> (Vec<RecentOpSummary>, Option<u64>) {
    if repo.verify_oplog_owner().is_err() {
        return (Vec::new(), None);
    }
    let oplog_path = repo.dir().join("oplog");
    let Ok(scan) = OpLogFile::scan_read_only_prefix(&oplog_path) else {
        return (Vec::new(), None);
    };
    let alg = repo.config().hash;
    let total = scan.records().len();
    let start = total.saturating_sub(RECENT_OPS_LIMIT);
    let mut recent = Vec::new();
    for (offset, stored) in scan.records().iter().skip(start).enumerate() {
        let position = u64::try_from(start.saturating_add(offset)).unwrap_or(u64::MAX);
        if let Ok(signed) = stored.to_signed::<LocalOperationRecord>()
            && let Ok(rec) = signed.decode_record()
        {
            let id = op_id(&signed, alg);
            recent.push(RecentOpSummary {
                position,
                op_id: id_prefix(&id),
                op_type: type_name(rec.operation_type),
                time_ms: rec.client_time,
                is_agent: rec.delegation.is_some() || rec.agent_run.is_some(),
            });
        }
    }
    recent.reverse();
    (recent, scan.corruption())
}

fn write_env_markdown(out: &mut String, env_diag: &EnvDiagnostic) {
    let _ = writeln!(out, "# Ordinality Bug Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Environment");
    let _ = writeln!(
        out,
        "- Product: Ordinality (`ord` {})",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "- Commit: {BUILD_COMMIT_SHA}");
    match (&env_diag.git_version, env_diag.git_unavailable) {
        (Some(ver), _) => {
            let _ = writeln!(out, "- Git: {ver}");
        }
        (None, Some(reason)) => {
            let _ = writeln!(out, "- Git: unavailable ({reason})");
        }
        (None, None) => {
            let _ = writeln!(out, "- Git: unavailable");
        }
    }
    let _ = writeln!(
        out,
        "- Platform: {} / {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::consts::FAMILY
    );
    let _ = writeln!(
        out,
        "- `{DEVICE_KEY_DIR_VAR}` set: {}",
        if env_diag.ord_key_dir_set {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(out);
}

fn write_doctor_checks_markdown(out: &mut String, checks: &[RedactedDoctorCheck]) {
    let _ = writeln!(out, "## Doctor Checks (Redacted)");
    if checks.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for check in checks {
            let _ = writeln!(
                out,
                "- [{}] {}: {}",
                check.status, check.name, check.message
            );
        }
    }
    let _ = writeln!(out);
}

fn render_markdown(repo: Option<&RepoDiagnostic>, env_diag: &EnvDiagnostic) -> String {
    let mut out = String::new();
    write_env_markdown(&mut out, env_diag);
    write_doctor_checks_markdown(&mut out, &env_diag.doctor_checks);

    let Some(diag) = repo else {
        let _ = writeln!(out, "## Repository");
        let _ = writeln!(
            out,
            "- Status: not inside an `ord` repository (no `.ord` directory found)"
        );
        return out;
    };

    let _ = writeln!(out, "## Repository Configuration (Redacted)");
    let _ = writeln!(out, "- format: {}", diag.config.format);
    let _ = writeln!(out, "- hash: {}", diag.config.hash);
    let _ = writeln!(out, "- profile: {}", diag.config.profile);
    let _ = writeln!(out, "- case_insensitive: {}", diag.config.case_insensitive);
    let _ = writeln!(out, "- normalization: {}", diag.config.normalization);
    let _ = writeln!(
        out,
        "- max_new_file_size: {}",
        diag.config.max_new_file_size
    );
    let _ = writeln!(
        out,
        "- git_provenance_trailers: {}",
        diag.config.git_provenance_trailers
    );
    let _ = writeln!(
        out,
        "- mergetool: {}",
        diag.config.mergetool.as_deref().unwrap_or("(default)")
    );
    let _ = writeln!(
        out,
        "- pre_save_hook: {}",
        if diag.config.pre_save_hook_configured {
            "<configured>"
        } else {
            "(none)"
        }
    );
    let _ = writeln!(
        out,
        "- allow_tracked_pre_save_hook: {}",
        diag.config.allow_tracked_pre_save_hook
    );
    let _ = writeln!(
        out,
        "- git_pre_commit_hook: {}",
        diag.config.git_pre_commit_hook
    );
    let _ = writeln!(out, "- git_colocated: {}", diag.git_colocated);
    let _ = writeln!(out, "- lock_status: {}", diag.lock_status);
    let _ = writeln!(out);

    let _ = writeln!(out, "## Verification Status (`ord verify`, read-only)");
    match &diag.verify {
        VerifyDiagnostic::Passed {
            operations,
            signers,
            objects,
            unrecovered_tail_bytes,
        } => {
            let _ = writeln!(out, "- Status: passed");
            let _ = writeln!(out, "- Operations verified: {operations}");
            let _ = writeln!(out, "- Signers: {signers}");
            let _ = writeln!(out, "- Objects verified: {objects}");
            let _ = writeln!(out, "- Unrecovered tail bytes: {unrecovered_tail_bytes}");
        }
        VerifyDiagnostic::Failed { position, reason } => {
            let _ = writeln!(out, "- Status: failed");
            if let Some(pos) = position {
                let _ = writeln!(out, "- Failing operation position: {pos}");
            }
            let _ = writeln!(out, "- Reason: {reason}");
        }
    }
    if let Some(idx) = diag.oplog_corruption_index {
        let _ = writeln!(out, "- Oplog frame corruption boundary: operation {idx}");
    }
    let _ = writeln!(out);

    if let Some(orphans) = &diag.orphans {
        let _ = writeln!(out, "## Orphan Scan (Redacted)");
        if orphans.clean {
            let _ = writeln!(out, "- Status: clean (0 orphan items)");
        } else {
            let _ = writeln!(
                out,
                "- Status: {} orphan item(s) (blocking_gc={})",
                orphans.items.len(),
                orphans.blocking_gc
            );
            for item in &orphans.items {
                let _ = writeln!(
                    out,
                    "- [{}] {}: {} (next: {})",
                    item.class_label, item.id, item.summary, item.recovery_guidance
                );
            }
        }
        let _ = writeln!(out);
    }

    if let Some(hosted) = &diag.hosted {
        hosted.write_markdown(&mut out);
    }

    let _ = writeln!(
        out,
        "## Recent Operations (up to {RECENT_OPS_LIMIT}, newest first)"
    );
    if diag.recent_ops.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for op in &diag.recent_ops {
            let role = if op.is_agent { "agent" } else { "device" };
            let _ = writeln!(
                out,
                "- #{} {} | {} | {} | {}",
                op.position,
                op.op_id,
                op.op_type,
                role,
                format_time(op.time_ms),
            );
        }
    }

    out
}

fn write_doctor_checks_json<S: JsonSink>(
    arr: &mut JsonArray<'_, S>,
    checks: &[RedactedDoctorCheck],
) {
    for c in checks {
        arr.object(|obj| {
            obj.field_str("name", c.name);
            obj.field_str("status", c.status);
            obj.field_str("message", &c.message);
        });
    }
}

fn write_bugreport_json<S: JsonSink>(
    w: &mut JsonWriter<S>,
    repo: Option<&RepoDiagnostic>,
    env_diag: &EnvDiagnostic,
) {
    w.object(|obj| {
        obj.field_str("product", "Ordinality");
        obj.field_str("binary", "ord");
        obj.field_str("version", env!("CARGO_PKG_VERSION"));
        obj.field_str("commit", BUILD_COMMIT_SHA);
        obj.field_str("package", "pqvcs-cli");
        obj.field_opt_str("git_version", env_diag.git_version.as_deref());
        obj.field_str("os", std::env::consts::OS);
        obj.field_str("arch", std::env::consts::ARCH);
        obj.field_str("family", std::env::consts::FAMILY);
        obj.field_bool("ord_key_dir_set", env_diag.ord_key_dir_set);
        obj.field_bool("pqvcs_key_dir_set", env_diag.pqvcs_key_dir_set);
        obj.field_array("doctor_checks", |arr| {
            write_doctor_checks_json(arr, &env_diag.doctor_checks);
        });
        obj.field_bool("repository_found", repo.is_some());
        match repo {
            None => obj.field_null("repository"),
            Some(diag) => obj.field_object("repository", |r| {
                r.field_object("config", |cfg| {
                    cfg.field_u64("format", diag.config.format);
                    cfg.field_str("hash", &diag.config.hash);
                    cfg.field_str("profile", diag.config.profile);
                    cfg.field_bool("case_insensitive", diag.config.case_insensitive);
                    cfg.field_str("normalization", &diag.config.normalization);
                    cfg.field_u64("max_new_file_size", diag.config.max_new_file_size);
                    cfg.field_bool(
                        "git_provenance_trailers",
                        diag.config.git_provenance_trailers,
                    );
                    cfg.field_opt_str("mergetool", diag.config.mergetool.as_deref());
                    cfg.field_bool(
                        "pre_save_hook_configured",
                        diag.config.pre_save_hook_configured,
                    );
                    cfg.field_bool(
                        "allow_tracked_pre_save_hook",
                        diag.config.allow_tracked_pre_save_hook,
                    );
                    cfg.field_bool("git_pre_commit_hook", diag.config.git_pre_commit_hook);
                });
                r.field_bool("git_colocated", diag.git_colocated);
                r.field_str("lock_status", diag.lock_status);
                r.field_opt_u64("oplog_corruption_index", diag.oplog_corruption_index);
                r.field_object("verify", |v| match &diag.verify {
                    VerifyDiagnostic::Passed {
                        operations,
                        signers,
                        objects,
                        unrecovered_tail_bytes,
                    } => {
                        v.field_str("status", "passed");
                        v.field_u64("operations", *operations);
                        v.field_u64("signers", *signers);
                        v.field_u64("objects", *objects);
                        v.field_u64("unrecovered_tail_bytes", *unrecovered_tail_bytes);
                    }
                    VerifyDiagnostic::Failed { position, reason } => {
                        v.field_str("status", "failed");
                        v.field_opt_u64("position", *position);
                        v.field_str("reason", reason);
                    }
                });
                match &diag.orphans {
                    Some(orphans) => r.field_object("orphans", |o| orphans.write_json(o)),
                    None => r.field_null("orphans"),
                }
                match &diag.hosted {
                    Some(hosted) => r.field_object("hosted", |h| hosted.write_json(h)),
                    None => r.field_null("hosted"),
                }
                r.field_array("recent_operations", |arr| {
                    for op in &diag.recent_ops {
                        arr.object(|o| {
                            o.field_u64("position", op.position);
                            o.field_str("op_id", &op.op_id);
                            o.field_str("op_type", &op.op_type);
                            o.field_u64("time_ms", op.time_ms);
                            o.field_bool("is_agent", op.is_agent);
                        });
                    }
                });
            }),
        }
    });
}

fn write_json_file(
    ctx: &RunContext,
    target: &Path,
    write_data: impl FnOnce(&mut JsonWriter<pqvcs_kernel::json::IoSink<fs::File>>),
) -> Result<(), CliError> {
    let resolved = ctx.resolve_external(target);
    let file = fs::File::create(&resolved).map_err(|source| CliError::Io {
        path: resolved.clone(),
        source,
    })?;
    pqvcs_kernel::json::write_success_envelope_stream(file, json::SCHEMA, "bugreport", write_data)
        .map_err(|source| CliError::Io {
            path: resolved,
            source,
        })
}

fn write_output(path: Option<&Path>, ctx: &RunContext, content: &str) -> Result<(), CliError> {
    match path {
        Some(target) => {
            let resolved = ctx.resolve_external(target);
            fs::write(&resolved, content.as_bytes()).map_err(|source| CliError::Io {
                path: resolved,
                source,
            })?;
            Ok(())
        }
        None => print_stdout(content, ctx),
    }
}

mod cli_args;

//! Permanently unlocked read-only CLI entrypoints for `pqvcs-appliance`
//! diagnostics (`doctor`, `bugreport`, and `license-status`).

use std::fs;
use std::path::PathBuf;

use super::diagnostics::{collect_appliance_diagnostics, CheckStatus};
use super::saml_cli::next_arg;
use crate::license::current_time_ms;

/// CLI entrypoint for `pqvcs-appliance doctor`.
///
/// Permanently unlocked for read-only inspection.
pub fn run_doctor_cli(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut now_ms: Option<u64> = None;
    let mut json_output = false;
    let mut strict = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance doctor --appliance-dir <DIR> [--now-ms <EPOCH_MS>] [--json] [--strict]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?));
            }
            "--now-ms" => {
                let raw = next_arg(args, &mut i, "--now-ms")?;
                now_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --now-ms `{raw}`"))?,
                );
            }
            "--json" => json_output = true,
            "--strict" => strict = true,
            other => return Err(format!("unknown doctor flag `{other}`")),
        }
        i = i.saturating_add(1);
    }

    let dir = appliance_dir.ok_or("--appliance-dir is required")?;
    let report = collect_appliance_diagnostics(&dir, now_ms.unwrap_or_else(current_time_ms));
    if json_output {
        let formatted = serde_json::to_string_pretty(&report.to_doctor_json())
            .map_err(|err| format!("serialize doctor JSON: {err}"))?;
        println!("{formatted}");
    } else {
        print!("{}", report.render_doctor_text());
    }
    if strict && report.overall != CheckStatus::Ok {
        return Err(format!(
            "appliance doctor reported status `{}` under --strict",
            report.overall.as_str()
        ));
    }
    Ok(())
}

/// CLI entrypoint for `pqvcs-appliance bugreport`.
///
/// Permanently unlocked for read-only inspection.
pub fn run_bugreport_cli(args: &[String]) -> Result<(), String> {
    let mut appliance_dir: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut now_ms: Option<u64> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "pqvcs-appliance bugreport --appliance-dir <DIR> [--output <PATH>] [--now-ms <EPOCH_MS>] [--json]"
                );
                return Ok(());
            }
            "--appliance-dir" => {
                appliance_dir = Some(PathBuf::from(next_arg(args, &mut i, "--appliance-dir")?));
            }
            "--output" => {
                output = Some(PathBuf::from(next_arg(args, &mut i, "--output")?));
            }
            "--now-ms" => {
                let raw = next_arg(args, &mut i, "--now-ms")?;
                now_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --now-ms `{raw}`"))?,
                );
            }
            "--json" => json_output = true,
            other => return Err(format!("unknown bugreport flag `{other}`")),
        }
        i = i.saturating_add(1);
    }

    let dir = appliance_dir.ok_or("--appliance-dir is required")?;
    let report = collect_appliance_diagnostics(&dir, now_ms.unwrap_or_else(current_time_ms));
    let rendered = if json_output {
        serde_json::to_string_pretty(&report.to_bugreport_json(&dir))
            .map_err(|err| format!("serialize bugreport JSON: {err}"))?
    } else {
        report.render_bugreport_markdown(&dir)
    };

    if let Some(out_path) = output {
        fs::write(&out_path, rendered.as_bytes())
            .map_err(|err| format!("write bugreport {}: {err}", out_path.display()))?;
        println!(
            "Wrote redacted appliance bugreport to {}",
            out_path.display()
        );
    } else {
        print!("{rendered}");
    }
    Ok(())
}

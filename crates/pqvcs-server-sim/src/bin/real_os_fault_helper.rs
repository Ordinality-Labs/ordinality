//! Child-process runner for real-OS filesystem fault evidence.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderLimits,
};
use pqvcs_server_sim::real_os_scenario::{
    capture_scenario_step, scenario_metadata, scenario_paths, REAL_OS_SCENARIO_EVENTS,
};
use pqvcs_server_sim::RealFs;

fn usage() {
    eprintln!(
        "usage: real_os_fault_helper --root PATH [--target-version N --stage STAGE]\n\
         stages: before-lock lock-acquired temp-written temp-synced renamed operation-returned directory-synced"
    );
}

fn parse_args() -> Result<(PathBuf, Option<(u64, RealOsWriteStage)>), String> {
    let mut root = None;
    let mut version = None;
    let mut stage = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--root needs a path".to_owned())?;
                root = Some(PathBuf::from(value));
            }
            "--target-version" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--target-version needs a value".to_owned())?;
                version = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "invalid target version".to_owned())?,
                );
            }
            "--stage" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--stage needs a value".to_owned())?;
                stage = Some(
                    RealOsWriteStage::parse(&value)
                        .ok_or_else(|| format!("invalid stage {value}"))?,
                );
            }
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let root = root.ok_or_else(|| "missing --root".to_owned())?;
    let fault = match (version, stage) {
        (Some(version), Some(stage)) => Some((version, stage)),
        (None, None) => None,
        _ => return Err("--target-version and --stage must be supplied together".to_owned()),
    };
    Ok((root, fault))
}

fn run() -> Result<(), String> {
    let (root, fault) = parse_args()?;
    std::fs::create_dir_all(&root).map_err(|error| format!("create root: {error}"))?;
    let mut storage = RealFs::new(root);
    if let Some((version, stage)) = fault {
        storage.arm_process_exit(version, stage);
    }
    let mut recorder = RealProcessRecorder::create(
        &mut storage,
        scenario_paths(),
        scenario_metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .map_err(|error| error.to_string())?;
    for step in 1..=REAL_OS_SCENARIO_EVENTS {
        capture_scenario_step(&mut recorder, &mut storage, step)
            .map_err(|error| error.to_string())?;
    }
    recorder
        .seal(&mut storage, RealProcessCompletion::Complete)
        .map_err(|error| error.to_string())?;
    println!("complete");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            usage();
            ExitCode::from(2)
        }
    }
}

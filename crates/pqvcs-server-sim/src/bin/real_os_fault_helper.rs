//! Child-process runner for real-OS filesystem fault evidence.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderLimits,
};
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_sim::real_os_scenario::{
    capture_scenario_step, scenario_metadata, scenario_paths, REAL_OS_SCENARIO_EVENTS,
};
use pqvcs_server_sim::RealFs;

fn usage() {
    eprintln!(
        "usage: real_os_fault_helper --root PATH [--target-version N --stage STAGE] [--resume-from-version N]\n\
         stages: before-lock lock-acquired temp-written temp-synced renamed operation-returned directory-synced"
    );
}

struct Args {
    root: PathBuf,
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let mut root = None;
    let mut version = None;
    let mut stage = None;
    let mut resume_from_version = None;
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
            "--resume-from-version" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--resume-from-version needs a value".to_owned())?;
                resume_from_version = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "invalid resume version".to_owned())?,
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
    let max_resume = u64::try_from(REAL_OS_SCENARIO_EVENTS)
        .map_err(|_| "scenario event count overflow".to_owned())?;
    let max_target = max_resume
        .checked_add(1)
        .ok_or_else(|| "scenario version count overflow".to_owned())?;
    if let Some(resume_version) = resume_from_version {
        if resume_version > max_resume {
            return Err(format!(
                "invalid --resume-from-version {resume_version}; expected <= {max_resume}"
            ));
        }
        if let Some((target_version, _)) = fault {
            if target_version <= resume_version || target_version > max_target {
                return Err(format!(
                    "--target-version {target_version} must be in {}..={max_target} when resuming from {resume_version}",
                    resume_version.saturating_add(1)
                ));
            }
        }
    }
    Ok(Args {
        root,
        fault,
        resume_from_version,
    })
}

fn execute_version_step(
    recorder: &mut RealProcessRecorder,
    storage: &mut RealFs,
    version: usize,
) -> Result<(), String> {
    if version <= REAL_OS_SCENARIO_EVENTS {
        capture_scenario_step(recorder, storage, version)
    } else if version == REAL_OS_SCENARIO_EVENTS.saturating_add(1) {
        recorder
            .seal(storage, RealProcessCompletion::Complete)
            .map_err(|error| error.to_string())?;
        Ok(())
    } else {
        Err(format!("invalid scenario version {version}"))
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    std::fs::create_dir_all(&args.root).map_err(|error| format!("create root: {error}"))?;
    let mut storage = RealFs::new(args.root);
    if let Some(resume_version) = args.resume_from_version {
        let paths = scenario_paths();
        let metadata = storage
            .stat(&paths.history)
            .map_err(|error| format!("stat seeded history: {error}"))?;
        if metadata.generation != resume_version {
            return Err(format!(
                "seeded history generation {} does not match --resume-from-version {resume_version}",
                metadata.generation
            ));
        }
        let mut recorder =
            RealProcessRecorder::open(&mut storage, paths).map_err(|error| error.to_string())?;
        let resume_usize =
            usize::try_from(resume_version).map_err(|_| "resume version overflow".to_owned())?;
        if recorder.events().len() != resume_usize {
            return Err(format!(
                "seeded history event count {} does not match --resume-from-version {resume_version}",
                recorder.events().len()
            ));
        }
        if let Some((target_version, stage)) = args.fault {
            storage.arm_process_exit(target_version, stage);
            let start_version = resume_usize
                .checked_add(1)
                .ok_or_else(|| "resume version overflow".to_owned())?;
            let end_version = usize::try_from(target_version)
                .map_err(|_| "target version overflow".to_owned())?;
            for version in start_version..=end_version {
                execute_version_step(&mut recorder, &mut storage, version)?;
            }
            return Ok(());
        }
        let start_step = resume_usize
            .checked_add(1)
            .ok_or_else(|| "resume version overflow".to_owned())?;
        for step in start_step..=REAL_OS_SCENARIO_EVENTS {
            capture_scenario_step(&mut recorder, &mut storage, step)?;
        }
        recorder
            .seal(&mut storage, RealProcessCompletion::Complete)
            .map_err(|error| error.to_string())?;
        println!("complete");
        return Ok(());
    }
    if let Some((version, stage)) = args.fault {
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

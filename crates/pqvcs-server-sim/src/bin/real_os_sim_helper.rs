//! Consolidated child-process runner for real-OS filesystem fault and
//! real-process history-matrix evidence.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderLimits, WitnessBoundDimension,
};
use pqvcs_server_admission::windows_history_matrix::WindowsHistoryMatrixCase;
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_sim::real_os_scenario::{
    capture_scenario_step, scenario_metadata, scenario_paths, REAL_OS_SCENARIO_EVENTS,
};
use pqvcs_server_sim::real_process_matrix::{
    capture_matrix_case_complete, capture_restart_fault_recovery, capture_restart_fault_writer,
    capture_restart_fault_writer_suffix, matrix_limits, matrix_metadata, matrix_paths,
};
use pqvcs_server_sim::RealFs;

fn usage() {
    eprintln!(
        "usage: real_os_sim_helper <fault|matrix> [OPTIONS]\n\
         subcommands:\n\
         \tfault   --root PATH [--target-version N --stage STAGE] [--resume-from-version N]\n\
         \tmatrix  --root PATH --case CASE [--phase complete|writer|recovery] [--fault-version N --fault-stage STAGE] [--resume-from-version N]"
    );
}

fn fault_usage() {
    eprintln!(
        "usage: real_os_sim_helper fault --root PATH [--target-version N --stage STAGE] [--resume-from-version N]\n\
         stages: before-lock lock-acquired temp-written temp-synced renamed operation-returned directory-synced"
    );
}

fn matrix_usage() {
    eprintln!(
        "usage: real_os_sim_helper matrix --root PATH --case CASE [--phase complete|writer|recovery] [--fault-version N --fault-stage STAGE] [--resume-from-version N]"
    );
}

struct FaultArgs {
    root: PathBuf,
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
}

fn parse_fault_args(mut args: impl Iterator<Item = String>) -> Result<FaultArgs, String> {
    let mut root = None;
    let mut version = None;
    let mut stage = None;
    let mut resume_from_version = None;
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
                fault_usage();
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
    Ok(FaultArgs {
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

fn run_fault(args: impl Iterator<Item = String>) -> Result<(), String> {
    let args = parse_fault_args(args)?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Complete,
    Writer,
    Recovery,
}

struct MatrixArgs {
    root: PathBuf,
    case: WindowsHistoryMatrixCase,
    phase: Phase,
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
}

fn parse_matrix_args(mut args: impl Iterator<Item = String>) -> Result<MatrixArgs, String> {
    let mut root = None;
    let mut case = None;
    let mut phase = Phase::Complete;
    let mut version = None;
    let mut stage = None;
    let mut resume_from_version = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--root needs a path".to_owned())?;
                root = Some(PathBuf::from(value));
            }
            "--case" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--case needs a value".to_owned())?;
                case = WindowsHistoryMatrixCase::parse(&value);
                if case.is_none() {
                    return Err(format!("invalid case {value}"));
                }
            }
            "--phase" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--phase needs a value".to_owned())?;
                phase = match value.as_str() {
                    "complete" => Phase::Complete,
                    "writer" => Phase::Writer,
                    "recovery" => Phase::Recovery,
                    _ => return Err(format!("invalid phase {value}")),
                };
            }
            "--fault-version" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--fault-version needs a value".to_owned())?;
                version = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "invalid fault version".to_owned())?,
                );
            }
            "--fault-stage" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--fault-stage needs a value".to_owned())?;
                stage = Some(
                    RealOsWriteStage::parse(&value)
                        .ok_or_else(|| format!("invalid fault stage {value}"))?,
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
                matrix_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let case = case.ok_or_else(|| "missing --case".to_owned())?;
    if case != WindowsHistoryMatrixCase::RestartFault && phase != Phase::Complete {
        return Err("writer/recovery phases are only valid for restart-fault".to_owned());
    }
    if case == WindowsHistoryMatrixCase::RestartFault && phase == Phase::Complete {
        return Err("restart-fault requires writer and recovery phases".to_owned());
    }
    let fault = match (version, stage) {
        (Some(version), Some(stage)) => Some((version, stage)),
        (None, None) => None,
        _ => return Err("--fault-version and --fault-stage must be supplied together".to_owned()),
    };
    if let Some(resume_version) = resume_from_version {
        if phase != Phase::Writer {
            return Err("--resume-from-version is only valid for writer phase".to_owned());
        }
        if resume_version != 2 {
            return Err(format!(
                "unsupported --resume-from-version {resume_version} for restart-fault writer; expected 2"
            ));
        }
        if let Some((fault_version, _)) = fault {
            if fault_version <= resume_version {
                return Err(format!(
                    "--fault-version {fault_version} must be greater than --resume-from-version {resume_version}"
                ));
            }
        }
    }
    Ok(MatrixArgs {
        root: root.ok_or_else(|| "missing --root".to_owned())?,
        case,
        phase,
        fault,
        resume_from_version,
    })
}

fn run_matrix(args: impl Iterator<Item = String>) -> Result<(), String> {
    let args = parse_matrix_args(args)?;
    std::fs::create_dir_all(&args.root).map_err(|error| format!("create root: {error}"))?;
    let mut storage = RealFs::new(args.root);
    match args.phase {
        Phase::Complete => {
            if let Some((version, stage)) = args.fault {
                storage.arm_process_exit(version, stage);
            }
            let mut recorder = RealProcessRecorder::create(
                &mut storage,
                matrix_paths(),
                matrix_metadata(args.case),
                matrix_limits(args.case),
            )
            .map_err(|error| error.to_string())?;
            capture_matrix_case_complete(&mut recorder, &mut storage, args.case)?;
            let completion = if args.case == WindowsHistoryMatrixCase::BoundedWitness {
                RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::Events)
            } else {
                RealProcessCompletion::Complete
            };
            recorder
                .seal(&mut storage, completion)
                .map_err(|error| error.to_string())?;
        }
        Phase::Writer => {
            if let Some(resume_version) = args.resume_from_version {
                let paths = matrix_paths();
                let metadata = storage
                    .stat(&paths.history)
                    .map_err(|error| format!("stat seeded matrix history: {error}"))?;
                if metadata.generation != resume_version {
                    return Err(format!(
                        "seeded matrix history generation {} does not match --resume-from-version {resume_version}",
                        metadata.generation
                    ));
                }
                let mut recorder = RealProcessRecorder::open(&mut storage, paths)
                    .map_err(|error| error.to_string())?;
                let resume_usize = usize::try_from(resume_version)
                    .map_err(|_| "resume version overflow".to_owned())?;
                if recorder.events().len() != resume_usize {
                    return Err(format!(
                        "seeded matrix history event count {} does not match --resume-from-version {resume_version}",
                        recorder.events().len()
                    ));
                }
                if let Some((version, stage)) = args.fault {
                    storage.arm_process_exit(version, stage);
                }
                capture_restart_fault_writer_suffix(&mut recorder, &mut storage)?;
            } else {
                if let Some((version, stage)) = args.fault {
                    storage.arm_process_exit(version, stage);
                }
                let mut recorder = RealProcessRecorder::create(
                    &mut storage,
                    matrix_paths(),
                    matrix_metadata(args.case),
                    matrix_limits(args.case),
                )
                .map_err(|error| error.to_string())?;
                capture_restart_fault_writer(&mut recorder, &mut storage)?;
            }
        }
        Phase::Recovery => {
            if let Some((version, stage)) = args.fault {
                storage.arm_process_exit(version, stage);
            }
            let mut recorder = RealProcessRecorder::open(&mut storage, matrix_paths())
                .map_err(|error| error.to_string())?;
            capture_restart_fault_recovery(&mut recorder, &mut storage)?;
            recorder
                .seal(&mut storage, RealProcessCompletion::Complete)
                .map_err(|error| error.to_string())?;
        }
    }
    println!("matrix-{:?}", args.phase);
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(subcommand) = args.next() else {
        eprintln!("missing subcommand");
        usage();
        return ExitCode::from(2);
    };
    match subcommand.as_str() {
        "fault" => match run_fault(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                fault_usage();
                ExitCode::from(2)
            }
        },
        "matrix" => match run_matrix(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                matrix_usage();
                ExitCode::from(2)
            }
        },
        "--help" | "-h" => {
            usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand {other}");
            usage();
            ExitCode::from(2)
        }
    }
}

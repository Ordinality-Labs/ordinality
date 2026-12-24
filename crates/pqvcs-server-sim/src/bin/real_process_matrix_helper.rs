//! Child-process runner for real-process history-matrix evidence.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, WitnessBoundDimension,
};
use pqvcs_server_admission::windows_history_matrix::WindowsHistoryMatrixCase;
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_sim::real_process_matrix::{
    capture_matrix_case_complete, capture_restart_fault_recovery, capture_restart_fault_writer,
    capture_restart_fault_writer_suffix, matrix_limits, matrix_metadata, matrix_paths,
};
use pqvcs_server_sim::RealFs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Complete,
    Writer,
    Recovery,
}

fn usage() {
    eprintln!(
        "usage: real_process_matrix_helper --root PATH --case CASE [--phase complete|writer|recovery] [--fault-version N --fault-stage STAGE] [--resume-from-version N]"
    );
}

struct Args {
    root: PathBuf,
    case: WindowsHistoryMatrixCase,
    phase: Phase,
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let mut root = None;
    let mut case = None;
    let mut phase = Phase::Complete;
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
                usage();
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
    Ok(Args {
        root: root.ok_or_else(|| "missing --root".to_owned())?,
        case,
        phase,
        fault,
        resume_from_version,
    })
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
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
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            usage();
            ExitCode::from(2)
        }
    }
}

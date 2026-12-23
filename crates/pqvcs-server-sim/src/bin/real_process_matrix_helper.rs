//! Child-process runner for real-process history-matrix evidence.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, WitnessBoundDimension,
};
use pqvcs_server_admission::windows_history_matrix::WindowsHistoryMatrixCase;
use pqvcs_server_sim::real_process_matrix::{
    capture_matrix_case_complete, capture_restart_fault_recovery, capture_restart_fault_writer,
    matrix_limits, matrix_metadata, matrix_paths,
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
        "usage: real_process_matrix_helper --root PATH --case CASE [--phase complete|writer|recovery] [--fault-version N --fault-stage STAGE]"
    );
}

struct Args {
    root: PathBuf,
    case: WindowsHistoryMatrixCase,
    phase: Phase,
    fault: Option<(u64, RealOsWriteStage)>,
}

fn parse_args() -> Result<Args, String> {
    let mut root = None;
    let mut case = None;
    let mut phase = Phase::Complete;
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
    Ok(Args {
        root: root.ok_or_else(|| "missing --root".to_owned())?,
        case,
        phase,
        fault,
    })
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    std::fs::create_dir_all(&args.root).map_err(|error| format!("create root: {error}"))?;
    let mut storage = RealFs::new(args.root);
    if let Some((version, stage)) = args.fault {
        storage.arm_process_exit(version, stage);
    }
    match args.phase {
        Phase::Complete => {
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
            let mut recorder = RealProcessRecorder::create(
                &mut storage,
                matrix_paths(),
                matrix_metadata(args.case),
                matrix_limits(args.case),
            )
            .map_err(|error| error.to_string())?;
            capture_restart_fault_writer(&mut recorder, &mut storage)?;
        }
        Phase::Recovery => {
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

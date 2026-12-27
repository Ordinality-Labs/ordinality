//! Shared deterministic real-process scenario used by the real-OS helper and tests.
//!
//! Re-exports the `StorageFs`-generic core from `pqvcs-server-sim-helper` and retains
//! the `SimFs`-backed [`canonical_versions`] helper for source compatibility.

use pqvcs_server_admission::real_os_fault_runner::RealOsCanonicalVersion;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderLimits,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};

pub use pqvcs_server_sim_helper::real_os_scenario::{
    capture_scenario_step, expected_metadata, scenario_first_invocation, scenario_metadata,
    scenario_paths, REAL_OS_SCENARIO_EVENTS, REAL_OS_SCENARIO_VERSIONS,
};

use crate::SimFs;

fn read_all<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, StorageFailure> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let mut chunk = [0u8; 8192];
        let count = storage.read_at(path, offset, &mut chunk)?;
        if count == 0 {
            return Ok(out);
        }
        if let Some(bytes) = chunk.get(..count) {
            out.extend_from_slice(bytes);
        }
        offset = offset
            .checked_add(u64::try_from(count).map_err(|_| StorageFailure::OutOfRange)?)
            .ok_or(StorageFailure::OutOfRange)?;
    }
}

fn canonical_push<S: StorageFs + ?Sized>(
    storage: &mut S,
    versions: &mut Vec<RealOsCanonicalVersion>,
) -> Result<(), String> {
    let path = scenario_paths().history;
    let bytes = read_all(storage, &path).map_err(|error| error.to_string())?;
    let metadata = storage.stat(&path).map_err(|error| error.to_string())?;
    versions.push(RealOsCanonicalVersion { bytes, metadata });
    Ok(())
}

/// Replays the deterministic scenario in `SimFs` and returns every canonical object version.
/// The reference real adapter uses the same initial zero generation/fence and one-version
/// increment rule, so these versions are byte- and metadata-exact for both filesystems.
pub fn canonical_versions() -> Result<Vec<RealOsCanonicalVersion>, String> {
    let mut storage = SimFs::new();
    let mut recorder = RealProcessRecorder::create(
        &mut storage,
        scenario_paths(),
        scenario_metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .map_err(|error| error.to_string())?;
    let mut versions = Vec::new();
    canonical_push(&mut storage, &mut versions)?;
    for step in 1..=REAL_OS_SCENARIO_EVENTS {
        capture_scenario_step(&mut recorder, &mut storage, step)
            .map_err(|error| error.to_string())?;
        canonical_push(&mut storage, &mut versions)?;
    }
    recorder
        .seal(&mut storage, RealProcessCompletion::Complete)
        .map_err(|error| error.to_string())?;
    canonical_push(&mut storage, &mut versions)?;
    if versions.len() != REAL_OS_SCENARIO_VERSIONS {
        return Err("canonical version count mismatch".to_owned());
    }
    Ok(versions)
}

use crate::evidence_gate::HostPlatform;
use crate::m4_experiment2::{evaluate_pass_bar, PassBarMeasurement};

use super::{
    check_storage_performance_row, required_storage_matrix_expectations, StorageMatrixRowReport,
    StorageMatrixRowStatus, StorageMedium, StoragePerformanceError, StoragePerformanceMatrixReport,
    StoragePerformanceProvenance, StoragePerformanceRow, STORAGE_PERFORMANCE_SCHEMA,
};

/// Incremental evaluator for the required DF-02 Linux SSD matrix.
///
/// Missing rows and non-Linux/non-SSD/simulated rows never fill a required
/// slot, and duplicate exact rows are marked ambiguous.
#[derive(Debug)]
pub struct StoragePerformanceMatrixEvaluator {
    rows: Vec<StorageMatrixRowReport>,
}

impl Default for StoragePerformanceMatrixEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl StoragePerformanceMatrixEvaluator {
    /// Creates a new evaluator with every required DF-02 matrix slot
    /// initialized to [`StorageMatrixRowStatus::Missing`].
    pub fn new() -> Self {
        let rows = required_storage_matrix_expectations()
            .into_iter()
            .map(|expectation| StorageMatrixRowReport {
                expectation,
                status: StorageMatrixRowStatus::Missing,
            })
            .collect();
        Self { rows }
    }

    /// Evaluates one candidate evidence row against the required DF-02 matrix.
    ///
    /// Non-Linux, non-SSD, simulated, or out-of-sweep rows are ignored. When a
    /// matching `(topology, group_frames)` slot has already been populated, the
    /// slot is marked `Fail(InvalidConfiguration("duplicateMatrixRow"))`.
    pub fn record_row(&mut self, row: &StoragePerformanceRow) {
        if row.provenance != StoragePerformanceProvenance::Df02RealLinuxStorage
            || row.os != HostPlatform::Linux
            || row.medium != StorageMedium::Ssd
        {
            return;
        }
        let Some(slot) = self.rows.iter_mut().find(|entry| {
            entry.expectation.topology == row.topology
                && entry.expectation.group_frames == row.group_frames
        }) else {
            return;
        };
        if !matches!(slot.status, StorageMatrixRowStatus::Missing) {
            slot.status = StorageMatrixRowStatus::Fail(
                StoragePerformanceError::InvalidConfiguration("duplicateMatrixRow"),
            );
            return;
        }
        slot.status = match check_storage_performance_row(row) {
            Ok(report) => StorageMatrixRowStatus::Pass(report),
            Err(error) => StorageMatrixRowStatus::Fail(error),
        };
    }

    /// Finalizes the DF-02 matrix report with the independent pass-bar outcome.
    pub fn finish(
        self,
        pass_bar_measurement: PassBarMeasurement,
    ) -> StoragePerformanceMatrixReport {
        let complete = self
            .rows
            .iter()
            .all(|row| matches!(row.status, StorageMatrixRowStatus::Pass(_)));
        StoragePerformanceMatrixReport {
            schema: STORAGE_PERFORMANCE_SCHEMA,
            rows: self.rows,
            complete,
            pass_bar: evaluate_pass_bar(pass_bar_measurement),
        }
    }
}

/// Evaluates the DF-02 matrix. Missing rows and non-Linux/non-SSD/simulated
/// rows never fill a required row, and duplicate exact rows are ambiguous.
pub fn evaluate_storage_performance_matrix(
    evidence: &[StoragePerformanceRow],
    pass_bar_measurement: PassBarMeasurement,
) -> StoragePerformanceMatrixReport {
    let mut evaluator = StoragePerformanceMatrixEvaluator::new();
    for row in evidence {
        evaluator.record_row(row);
    }
    evaluator.finish(pass_bar_measurement)
}

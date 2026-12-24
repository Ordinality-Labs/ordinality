//! Incremental per-dimension quota usage transitions for [`QuotaLedger`].

use pqvcs_server_foundation::storage::StorageFs;

use super::{
    checked_add_u64, BudgetDimension, QuotaError, QuotaLedger, QuotaScope, QuotaUsage,
    ReservationTotals,
};

fn checked_sub_u64(left: u64, right: u64) -> Result<u64, QuotaError> {
    left.checked_sub(right).ok_or(QuotaError::Internal)
}

impl QuotaUsage {
    pub(super) fn apply_reserve(&mut self, totals: &ReservationTotals) -> Result<(), QuotaError> {
        self.encoded_work_bytes =
            checked_add_u64(self.encoded_work_bytes, totals.encoded_work_bytes)?;
        self.operation_count = checked_add_u64(self.operation_count, totals.operation_count)?;
        self.proof_decoded_bytes =
            checked_add_u64(self.proof_decoded_bytes, totals.proof_io.decoded_bytes)?;
        self.proof_expansion_count =
            checked_add_u64(self.proof_expansion_count, totals.proof_io.expansion_count)?;
        self.proof_expanded_bytes =
            checked_add_u64(self.proof_expanded_bytes, totals.proof_io.expanded_bytes)?;
        self.proof_signature_checks = checked_add_u64(
            self.proof_signature_checks,
            totals.proof_io.signature_checks,
        )?;
        self.proof_path_checks =
            checked_add_u64(self.proof_path_checks, totals.proof_io.path_checks)?;
        self.proof_outbound_bytes =
            checked_add_u64(self.proof_outbound_bytes, totals.proof_io.outbound_bytes)?;
        self.ledger_metadata_bytes =
            checked_add_u64(self.ledger_metadata_bytes, totals.ledger_metadata_bytes)?;
        self.active_reservations = checked_add_u64(self.active_reservations, 1)?;
        self.staged_bytes = checked_add_u64(self.staged_bytes, totals.staged_peak_bytes)?;
        self.retained_bytes = checked_add_u64(self.retained_bytes, totals.retained_bytes)?;
        self.backup_bytes = checked_add_u64(self.backup_bytes, totals.backup_bytes)?;
        self.physical_bytes = checked_add_u64(self.physical_bytes, totals.physical_bytes)?;
        Ok(())
    }

    pub(super) fn apply_commit(&mut self, totals: &ReservationTotals) -> Result<(), QuotaError> {
        self.active_reservations = checked_sub_u64(self.active_reservations, 1)?;
        self.staged_bytes = checked_sub_u64(self.staged_bytes, totals.staged_peak_bytes)?;
        self.physical_bytes = checked_sub_u64(self.physical_bytes, totals.staged_peak_bytes)?;
        Ok(())
    }

    pub(super) fn apply_abort(&mut self, totals: &ReservationTotals) -> Result<(), QuotaError> {
        let releasable_physical = checked_add_u64(totals.staged_peak_bytes, totals.retained_bytes)?;
        self.active_reservations = checked_sub_u64(self.active_reservations, 1)?;
        self.staged_bytes = checked_sub_u64(self.staged_bytes, totals.staged_peak_bytes)?;
        self.retained_bytes = checked_sub_u64(self.retained_bytes, totals.retained_bytes)?;
        self.backup_bytes = checked_sub_u64(self.backup_bytes, totals.backup_bytes)?;
        self.physical_bytes = checked_sub_u64(self.physical_bytes, releasable_physical)?;
        Ok(())
    }
}

impl<S: StorageFs> QuotaLedger<S> {
    pub(super) fn dimension_usage(
        &self,
        dimension: BudgetDimension,
        scope: &QuotaScope,
    ) -> Result<QuotaUsage, QuotaError> {
        match dimension {
            BudgetDimension::Domain => Ok(self
                .domain_usage
                .get(&scope.domain())
                .copied()
                .unwrap_or_default()),
            BudgetDimension::Org => Ok(self
                .org_usage
                .get(&scope.org())
                .copied()
                .unwrap_or_default()),
            BudgetDimension::Account => Ok(self
                .account_usage
                .get(&scope.account())
                .copied()
                .unwrap_or_default()),
            BudgetDimension::Region => Ok(self
                .region_usage
                .get(scope.region())
                .copied()
                .unwrap_or_default()),
            BudgetDimension::Request => Err(QuotaError::Internal),
        }
    }

    pub(super) fn apply_usage_transition(
        &mut self,
        scope: &QuotaScope,
        next_active: u64,
        require_existing: bool,
        update: impl Fn(&mut QuotaUsage) -> Result<(), QuotaError>,
    ) -> Result<(), QuotaError> {
        let lookup = |found: Option<&QuotaUsage>| -> Result<QuotaUsage, QuotaError> {
            match found.copied() {
                Some(usage) => Ok(usage),
                None if require_existing => Err(QuotaError::Internal),
                None => Ok(QuotaUsage::default()),
            }
        };
        let mut domain = lookup(self.domain_usage.get(&scope.domain()))?;
        update(&mut domain)?;
        let mut org = lookup(self.org_usage.get(&scope.org()))?;
        update(&mut org)?;
        let mut account = lookup(self.account_usage.get(&scope.account()))?;
        update(&mut account)?;
        let mut region = lookup(self.region_usage.get(scope.region()))?;
        update(&mut region)?;

        self.active_reservations = next_active;
        self.domain_usage.insert(scope.domain(), domain);
        self.org_usage.insert(scope.org(), org);
        self.account_usage.insert(scope.account(), account);
        if let Some(entry) = self.region_usage.get_mut(scope.region()) {
            *entry = region;
        } else {
            self.region_usage.insert(scope.region().to_vec(), region);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn record_reserve_usage(
        &mut self,
        scope: &QuotaScope,
        totals: &ReservationTotals,
    ) -> Result<(), QuotaError> {
        let next_active = checked_add_u64(self.active_reservations, 1)?;
        self.apply_usage_transition(scope, next_active, false, |usage| {
            usage.apply_reserve(totals)
        })
    }

    #[doc(hidden)]
    pub fn record_commit_usage(
        &mut self,
        scope: &QuotaScope,
        totals: &ReservationTotals,
    ) -> Result<(), QuotaError> {
        let next_active = checked_sub_u64(self.active_reservations, 1)?;
        self.apply_usage_transition(scope, next_active, true, |usage| usage.apply_commit(totals))
    }

    #[doc(hidden)]
    pub fn record_abort_usage(
        &mut self,
        scope: &QuotaScope,
        totals: &ReservationTotals,
    ) -> Result<(), QuotaError> {
        let next_active = checked_sub_u64(self.active_reservations, 1)?;
        self.apply_usage_transition(scope, next_active, true, |usage| usage.apply_abort(totals))
    }
}

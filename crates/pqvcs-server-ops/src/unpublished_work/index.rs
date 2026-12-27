//! Encapsulated incremental secondary index over [`super::UnpublishedWorkLedger`] records.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    checked_add_u64, checked_sub_u64, ObligationId, ObligationKind, ObligationRecord,
    ObligationStatus, ResolutionOutcome, StoredObligation, UnpublishedWorkError,
};

/// Encapsulated incremental secondary index over [`super::UnpublishedWorkLedger`] records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct UnpublishedWorkIndex {
    active_by_sequence: BTreeMap<u64, ObligationId>,
    latched_domains: BTreeSet<[u8; 16]>,
    active_monitor_by_domain: BTreeMap<[u8; 16], u64>,
    active_monitor_by_account: BTreeMap<([u8; 16], [u8; 16]), u64>,
    active_idle_domains: BTreeSet<[u8; 16]>,
    active_non_latch_by_domain: BTreeMap<[u8; 16], u64>,
}

impl UnpublishedWorkIndex {
    pub(super) fn active_count(&self) -> Result<u64, UnpublishedWorkError> {
        u64::try_from(self.active_by_sequence.len())
            .map_err(|_| UnpublishedWorkError::AccountingOverflow)
    }

    pub(super) fn earliest_unpaid(&self) -> Option<ObligationId> {
        self.active_by_sequence.first_key_value().map(|(_, &id)| id)
    }

    pub(super) fn active_by_sequence(&self) -> Vec<ObligationId> {
        self.active_by_sequence.values().copied().collect()
    }

    pub(super) fn latch_present(&self) -> bool {
        !self.latched_domains.is_empty()
    }

    pub(super) fn domain_latch_present(&self, domain: [u8; 16]) -> bool {
        self.latched_domains.contains(&domain)
    }

    pub(super) fn active_monitor_domain_count(&self, domain: [u8; 16]) -> u64 {
        self.active_monitor_by_domain
            .get(&domain)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn active_monitor_account_count(&self, domain: [u8; 16], account: [u8; 16]) -> u64 {
        self.active_monitor_by_account
            .get(&(domain, account))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn active_idle_slots(&self) -> Result<u64, UnpublishedWorkError> {
        u64::try_from(self.active_idle_domains.len())
            .map_err(|_| UnpublishedWorkError::AccountingOverflow)
    }

    pub(super) fn has_active_idle_domain(&self, domain: [u8; 16]) -> bool {
        self.active_idle_domains.contains(&domain)
    }

    pub(super) fn has_active_non_latch_work(&self, domain: [u8; 16]) -> bool {
        self.active_non_latch_by_domain.contains_key(&domain)
    }

    pub(super) fn record_reserve(
        &mut self,
        sequence: u64,
        stored: &StoredObligation,
    ) -> Result<(), UnpublishedWorkError> {
        if self.active_by_sequence.contains_key(&sequence) {
            return Err(UnpublishedWorkError::Internal);
        }
        let next_non_latch = if stored.kind == ObligationKind::ClosedLatch {
            if self.latched_domains.contains(&stored.domain) {
                return Err(UnpublishedWorkError::Internal);
            }
            None
        } else {
            let current = self
                .active_non_latch_by_domain
                .get(&stored.domain)
                .copied()
                .unwrap_or(0);
            Some(checked_add_u64(current, 1)?)
        };
        let next_monitor = if stored.kind == ObligationKind::MonitorTicket {
            let next_domain = checked_add_u64(self.active_monitor_domain_count(stored.domain), 1)?;
            let next_account = checked_add_u64(
                self.active_monitor_account_count(stored.domain, stored.account),
                1,
            )?;
            Some((next_domain, next_account))
        } else {
            None
        };
        if stored.kind == ObligationKind::IdlePublicationPair
            && self.active_idle_domains.contains(&stored.domain)
        {
            return Err(UnpublishedWorkError::Internal);
        }

        self.active_by_sequence.insert(sequence, stored.id);
        if let Some(count) = next_non_latch {
            self.active_non_latch_by_domain.insert(stored.domain, count);
        } else {
            self.latched_domains.insert(stored.domain);
        }
        if let Some((next_domain, next_account)) = next_monitor {
            self.active_monitor_by_domain
                .insert(stored.domain, next_domain);
            self.active_monitor_by_account
                .insert((stored.domain, stored.account), next_account);
        }
        if stored.kind == ObligationKind::IdlePublicationPair {
            self.active_idle_domains.insert(stored.domain);
        }
        Ok(())
    }

    pub(super) fn record_resolve(
        &mut self,
        sequence: u64,
        stored: &StoredObligation,
        outcome: ResolutionOutcome,
    ) -> Result<(), UnpublishedWorkError> {
        if self.active_by_sequence.get(&sequence) != Some(&stored.id) {
            return Err(UnpublishedWorkError::Internal);
        }
        let next_non_latch = if stored.kind == ObligationKind::ClosedLatch {
            if outcome == ResolutionOutcome::Aborted
                && !self.latched_domains.contains(&stored.domain)
            {
                return Err(UnpublishedWorkError::Internal);
            }
            None
        } else {
            let current = self
                .active_non_latch_by_domain
                .get(&stored.domain)
                .copied()
                .ok_or(UnpublishedWorkError::Internal)?;
            Some(checked_sub_u64(current, 1)?)
        };
        let next_monitor = if stored.kind == ObligationKind::MonitorTicket {
            let current_domain = self
                .active_monitor_by_domain
                .get(&stored.domain)
                .copied()
                .ok_or(UnpublishedWorkError::Internal)?;
            let current_account = self
                .active_monitor_by_account
                .get(&(stored.domain, stored.account))
                .copied()
                .ok_or(UnpublishedWorkError::Internal)?;
            Some((
                checked_sub_u64(current_domain, 1)?,
                checked_sub_u64(current_account, 1)?,
            ))
        } else {
            None
        };
        if stored.kind == ObligationKind::IdlePublicationPair
            && !self.active_idle_domains.contains(&stored.domain)
        {
            return Err(UnpublishedWorkError::Internal);
        }

        self.active_by_sequence.remove(&sequence);
        if let Some(count) = next_non_latch {
            if count == 0 {
                self.active_non_latch_by_domain.remove(&stored.domain);
            } else {
                self.active_non_latch_by_domain.insert(stored.domain, count);
            }
        } else if outcome == ResolutionOutcome::Aborted {
            self.latched_domains.remove(&stored.domain);
        }
        if let Some((next_domain, next_account)) = next_monitor {
            if next_domain == 0 {
                self.active_monitor_by_domain.remove(&stored.domain);
            } else {
                self.active_monitor_by_domain
                    .insert(stored.domain, next_domain);
            }
            if next_account == 0 {
                self.active_monitor_by_account
                    .remove(&(stored.domain, stored.account));
            } else {
                self.active_monitor_by_account
                    .insert((stored.domain, stored.account), next_account);
            }
        }
        if stored.kind == ObligationKind::IdlePublicationPair {
            self.active_idle_domains.remove(&stored.domain);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn from_records(
        records: &BTreeMap<ObligationId, ObligationRecord>,
    ) -> Result<Self, UnpublishedWorkError> {
        let mut index = Self::default();
        for record in records.values() {
            if record.stored.kind == ObligationKind::ClosedLatch
                && record.status != ObligationStatus::Aborted
            {
                index.latched_domains.insert(record.stored.domain);
            }
            if matches!(record.status, ObligationStatus::Active) {
                if index
                    .active_by_sequence
                    .insert(record.reservation.sequence, record.reservation.id)
                    .is_some()
                {
                    return Err(UnpublishedWorkError::Internal);
                }
                if record.stored.kind != ObligationKind::ClosedLatch {
                    let count = index
                        .active_non_latch_by_domain
                        .get(&record.stored.domain)
                        .copied()
                        .unwrap_or(0);
                    index
                        .active_non_latch_by_domain
                        .insert(record.stored.domain, checked_add_u64(count, 1)?);
                }
                if record.stored.kind == ObligationKind::MonitorTicket {
                    let domain_count = index
                        .active_monitor_by_domain
                        .get(&record.stored.domain)
                        .copied()
                        .unwrap_or(0);
                    index
                        .active_monitor_by_domain
                        .insert(record.stored.domain, checked_add_u64(domain_count, 1)?);
                    let account_key = (record.stored.domain, record.stored.account);
                    let account_count = index
                        .active_monitor_by_account
                        .get(&account_key)
                        .copied()
                        .unwrap_or(0);
                    index
                        .active_monitor_by_account
                        .insert(account_key, checked_add_u64(account_count, 1)?);
                }
                if record.stored.kind == ObligationKind::IdlePublicationPair {
                    index.active_idle_domains.insert(record.stored.domain);
                }
            }
        }
        Ok(index)
    }
}

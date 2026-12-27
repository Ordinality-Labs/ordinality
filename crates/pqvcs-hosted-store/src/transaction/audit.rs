use pqvcs_server_error::StorageFailure;

use super::{FencedTransactionStore, TransactionCoordinator, TransactionCoverage};

impl<S: FencedTransactionStore, C: TransactionCoverage> TransactionCoordinator<S, C> {
    /// Reads durable audit payloads for one subject in insertion order.
    pub fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure>
    where
        S: crate::HostedAuditReplay,
    {
        self.store.read_audit_payloads(subject)
    }

    /// Reads durable `(audit_id, payload)` pairs for one subject strictly after
    /// `after_audit_id` in ascending `audit_id` order.
    pub fn read_audit_payloads_after(
        &mut self,
        subject: &[u8],
        after_audit_id: i64,
    ) -> Result<Vec<(i64, Vec<u8>)>, StorageFailure>
    where
        S: crate::HostedAuditReplay,
    {
        self.store
            .read_audit_payloads_after(subject, after_audit_id)
    }
}

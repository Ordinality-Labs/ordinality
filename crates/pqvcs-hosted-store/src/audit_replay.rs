#[cfg(feature = "postgres")]
use crate::{check_record, PgHostedStore};
use pqvcs_server_error::StorageFailure;

/// Audit payload replay boundary used when a service opens its transaction
/// coordinator after restart. Rows are returned in durable insertion order for
/// one audit subject. Interpreting their payload contract remains the service
/// boundary's responsibility.
pub trait HostedAuditReplay {
    /// Reads the audit payloads recorded for one audit subject in insertion order.
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure>;

    /// Reads durable `(audit_id, payload)` pairs recorded for one audit subject
    /// strictly after `after_audit_id`, ordered by `audit_id ASC`.
    ///
    /// The default implementation delegates to [`Self::read_audit_payloads`]
    /// and synthesizes 1-based monotonic `audit_id` cursors so existing test
    /// doubles remain compatible.
    fn read_audit_payloads_after(
        &mut self,
        subject: &[u8],
        after_audit_id: i64,
    ) -> Result<Vec<(i64, Vec<u8>)>, StorageFailure> {
        if after_audit_id < 0 {
            return Err(StorageFailure::BoundsExceeded);
        }
        let payloads = self.read_audit_payloads(subject)?;
        let mut rows = Vec::new();
        for (idx, payload) in payloads.into_iter().enumerate() {
            let audit_id = i64::try_from(idx + 1).map_err(|_| StorageFailure::BoundsExceeded)?;
            if audit_id > after_audit_id {
                rows.push((audit_id, payload));
            }
        }
        Ok(rows)
    }
}

#[cfg(feature = "postgres")]
impl HostedAuditReplay for PgHostedStore {
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        check_record(subject)?;
        let mut fresh = self.checkout()?;
        let rows = fresh.query(
            "SELECT payload FROM pqvcs_hosted_store.audit WHERE scope_key=$1 AND subject=$2 ORDER BY audit_id ASC",
            &[&&self.scope_key[..], &subject],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| row.get::<_, Vec<u8>>(0))
            .collect())
    }

    fn read_audit_payloads_after(
        &mut self,
        subject: &[u8],
        after_audit_id: i64,
    ) -> Result<Vec<(i64, Vec<u8>)>, StorageFailure> {
        check_record(subject)?;
        if after_audit_id < 0 {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut fresh = self.checkout()?;
        let rows = fresh.query(
            "SELECT audit_id,payload FROM pqvcs_hosted_store.audit WHERE scope_key=$1 AND subject=$2 AND audit_id>$3 ORDER BY audit_id ASC",
            &[&&self.scope_key[..], &subject, &after_audit_id],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| (row.get::<_, i64>(0), row.get::<_, Vec<u8>>(1)))
            .collect())
    }
}

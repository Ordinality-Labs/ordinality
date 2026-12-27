//! Derived in-memory secondary indexes for [`HostedArchiveService`].
//!
//! These indexes are never serialized into snapshots or lifecycle deltas; they
//! are maintained on every live mutation and rebuilt on snapshot decode,
//! snapshot restore, and delta replay so [`HostedArchiveService::run_deletion_job`]
//! inspects only expired entries and exports referencing purged proofs.

use std::collections::BTreeSet;

use pqvcs_wire::hosted_enrollment::HostedScope;

use super::HostedArchiveService;

impl HostedArchiveService {
    pub(super) fn index_entry(
        &mut self,
        scope: &HostedScope,
        proof_id: [u8; 48],
        expires_at_ms: u64,
    ) {
        self.expiry_index
            .entry(scope.clone())
            .or_default()
            .insert((expires_at_ms, proof_id));
    }

    pub(super) fn unindex_entry(
        &mut self,
        scope: &HostedScope,
        proof_id: [u8; 48],
        expires_at_ms: u64,
    ) {
        let remove_scope = if let Some(scope_expiries) = self.expiry_index.get_mut(scope) {
            scope_expiries.remove(&(expires_at_ms, proof_id));
            scope_expiries.is_empty()
        } else {
            false
        };
        if remove_scope {
            self.expiry_index.remove(scope);
        }
    }

    pub(super) fn index_export(
        &mut self,
        scope: &HostedScope,
        request_id: &[u8],
        proof_ids: &[[u8; 48]],
    ) {
        for &proof_id in proof_ids {
            self.exports_by_proof
                .entry((scope.clone(), proof_id))
                .or_default()
                .insert(request_id.to_vec());
        }
    }

    pub(super) fn unindex_export(
        &mut self,
        scope: &HostedScope,
        request_id: &[u8],
        proof_ids: &[[u8; 48]],
    ) {
        for &proof_id in proof_ids {
            let key = (scope.clone(), proof_id);
            let remove_key = if let Some(req_ids) = self.exports_by_proof.get_mut(&key) {
                req_ids.remove(request_id);
                req_ids.is_empty()
            } else {
                false
            };
            if remove_key {
                self.exports_by_proof.remove(&key);
            }
        }
    }

    /// Returns `(proof_id, expires_at_ms)` pairs strictly expired at `now_ms`
    /// (`expires_at_ms < now_ms`), sorted by `proof_id` ascending to preserve
    /// deterministic deletion, report, and delta ordering.
    pub(super) fn expired_entries_for_scope(
        &self,
        scope: &HostedScope,
        now_ms: u64,
    ) -> Vec<([u8; 48], u64)> {
        let mut expired = self
            .expiry_index
            .get(scope)
            .map(|scope_expiries| {
                scope_expiries
                    .range(..(now_ms, [0_u8; 48]))
                    .map(|&(expires_at_ms, proof_id)| (proof_id, expires_at_ms))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        expired.sort_unstable_by_key(|(proof_id, _)| *proof_id);
        expired
    }

    /// Returns `(request_id, export_digest)` pairs for exports in `scope` that
    /// reference at least one proof in `purged_proof_ids`, ordered by
    /// `request_id` ascending to match `BTreeMap<Vec<u8>, ExportRecord>` order.
    pub(super) fn invalidated_exports_for_proofs(
        &self,
        scope: &HostedScope,
        purged_proof_ids: &[[u8; 48]],
    ) -> Vec<(Vec<u8>, [u8; 48])> {
        let Some(scope_exports) = self.exports.get(scope) else {
            return Vec::new();
        };
        let mut affected_request_ids = BTreeSet::new();
        for &proof_id in purged_proof_ids {
            if let Some(req_ids) = self.exports_by_proof.get(&(scope.clone(), proof_id)) {
                for req_id in req_ids {
                    affected_request_ids.insert(req_id.clone());
                }
            }
        }
        affected_request_ids
            .into_iter()
            .filter_map(|req_id| {
                scope_exports
                    .get(&req_id)
                    .map(|record| (req_id, record.receipt.export_digest))
            })
            .collect()
    }

    /// Rebuilds both derived secondary indexes from authoritative `entries`
    /// and `exports` maps (used during snapshot restore).
    pub(super) fn rebuild_secondary_indexes(&mut self) {
        self.expiry_index.clear();
        self.exports_by_proof.clear();
        for (scope, scope_entries) in &self.entries {
            if scope_entries.is_empty() {
                continue;
            }
            let scope_expiries = self.expiry_index.entry(scope.clone()).or_default();
            for (&proof_id, entry) in scope_entries {
                scope_expiries.insert((entry.expires_at_ms, proof_id));
            }
        }
        for (scope, scope_exports) in &self.exports {
            for (request_id, record) in scope_exports {
                for &proof_id in &record.receipt.proof_ids {
                    self.exports_by_proof
                        .entry((scope.clone(), proof_id))
                        .or_default()
                        .insert(request_id.clone());
                }
            }
        }
    }
}

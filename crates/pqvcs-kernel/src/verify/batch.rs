//! Multi-signer batch verification APIs for [`Verifier`].

use std::collections::HashMap;
use std::sync::Arc;

use crate::crypto::sign::{verify_signatures_parallel, ParsedVerifyKey, SigTask};
use crate::crypto::{KeyId, PublicKey, Signature};
use crate::error::{DelegationError, KernelError, SigError};
use crate::identity::MAX_DELEGATION_MS;
use crate::record::{DelegationRecord, LocalOperationRecord, SignedRecord};

use super::{check_header_binding, previous_operation_hash, Verifier, VERIFY_BATCH_SIZE};

impl Verifier {
    /// Checks a batch of signed delegations (Requirements 11.6, 11.8) in
    /// parallel, reusing parsed delegator verification keys across entries and
    /// preserving exact [`verify_delegation`](crate::identity::verify_delegation)
    /// semantics and input order.
    ///
    /// For each `(signed, delegator)` pair: decodes the delegation payload,
    /// verifies that the record names `delegator`, checks the verifier's
    /// profile and signed-header binding, verifies all queued signatures in a
    /// single parallel batch, and enforces [`MAX_DELEGATION_MS`].
    pub fn verify_delegations_batch(
        &self,
        items: &[(&SignedRecord<DelegationRecord>, &PublicKey)],
    ) -> Vec<Result<DelegationRecord, KernelError>> {
        if items.is_empty() {
            return Vec::new();
        }
        struct PendingDelegation<'a> {
            index: usize,
            record: DelegationRecord,
            key: Arc<ParsedVerifyKey>,
            payload: &'a [u8],
            signature: &'a Signature,
        }

        let mut results: Vec<Option<Result<DelegationRecord, KernelError>>> =
            Vec::with_capacity(items.len());
        results.resize_with(items.len(), || None);
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingDelegation<'_>> = Vec::with_capacity(items.len());

        for (index, &(signed, delegator)) in items.iter().enumerate() {
            let decoded = match signed.decode_payload() {
                Ok(p) => p,
                Err(e) => {
                    if let Some(slot) = results.get_mut(index) {
                        *slot = Some(Err(e.into()));
                    }
                    continue;
                }
            };
            let parsed_key = key_cache
                .entry(delegator.key_id())
                .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(delegator)));
            if decoded.record.delegator != parsed_key.key_id() {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(DelegationError::BadSignature.into()));
                }
                continue;
            }
            if decoded.header.profile != self.profile {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(KernelError::ProfileMismatch {
                        expected: self.profile,
                        found: decoded.header.profile.id().to_vec(),
                    }));
                }
                continue;
            }
            if let Err(err) = check_header_binding(&decoded.header, parsed_key, &signed.signature) {
                let mapped = match err {
                    KernelError::Signature(_) => DelegationError::BadSignature.into(),
                    other => other,
                };
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(mapped));
                }
                continue;
            }
            pending.push(PendingDelegation {
                index,
                record: decoded.record,
                key: Arc::clone(parsed_key),
                payload: &signed.payload,
                signature: &signed.signature,
            });
        }

        let sig_tasks: Vec<SigTask<'_>> = pending
            .iter()
            .map(|item| SigTask {
                key: &item.key,
                payload: item.payload,
                signature: item.signature,
            })
            .collect();
        let sig_results = verify_signatures_parallel(&sig_tasks);

        for (item, sig_res) in pending.into_iter().zip(sig_results) {
            let outcome = match sig_res {
                Err(_) => Err(DelegationError::BadSignature.into()),
                Ok(()) => {
                    if item.record.expiry.saturating_sub(item.record.not_before) > MAX_DELEGATION_MS
                    {
                        Err(DelegationError::TooLong.into())
                    } else {
                        Ok(item.record)
                    }
                }
            };
            if let Some(slot) = results.get_mut(item.index) {
                *slot = Some(outcome);
            }
        }

        results
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(DelegationError::BadSignature.into())))
            .collect()
    }

    /// Checks multiple signers' local operation chains in parallel, pooling
    /// signature verifications across signers in bounded chunks of
    /// [`VERIFY_BATCH_SIZE`] and caching each distinct signer's parsed
    /// verification key.
    ///
    /// Returns one result per input batch in input order. A failing batch
    /// reports `(position, error)` for its earliest failing record, preserving
    /// exact [`verify_local_ops`](Self::verify_local_ops) error precedence.
    pub fn verify_local_ops_batches(
        &self,
        batches: &[(&[SignedRecord<LocalOperationRecord>], &PublicKey)],
    ) -> Vec<Result<(), (u64, KernelError)>> {
        if batches.is_empty() {
            return Vec::new();
        }
        struct PendingLocalOp<'a> {
            batch_idx: usize,
            position: u64,
            key: Arc<ParsedVerifyKey>,
            payload: &'a [u8],
            signature: &'a Signature,
        }

        fn flush_pending(
            pending: &mut Vec<PendingLocalOp<'_>>,
            results: &mut [Result<(), (u64, KernelError)>],
        ) {
            if pending.is_empty() {
                return;
            }
            let sig_tasks: Vec<SigTask<'_>> = pending
                .iter()
                .map(|item| SigTask {
                    key: &item.key,
                    payload: item.payload,
                    signature: item.signature,
                })
                .collect();
            let sig_results = verify_signatures_parallel(&sig_tasks);
            for (item, sig_res) in pending.drain(..).zip(sig_results) {
                if let Err(sig_err) = sig_res {
                    if let Some(slot) = results.get_mut(item.batch_idx) {
                        if slot.is_ok() {
                            *slot = Err((item.position, sig_err.into()));
                        }
                    }
                }
            }
        }

        let mut results: Vec<Result<(), (u64, KernelError)>> = Vec::with_capacity(batches.len());
        results.resize_with(batches.len(), || Ok(()));
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingLocalOp<'_>> = Vec::with_capacity(VERIFY_BATCH_SIZE);
        let mut phase1_errs: Vec<(usize, u64, KernelError)> = Vec::new();

        for (batch_idx, &(ops, signer_key)) in batches.iter().enumerate() {
            if ops.is_empty() {
                continue;
            }
            let parsed_key = Arc::clone(
                key_cache
                    .entry(signer_key.key_id())
                    .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(signer_key))),
            );
            let key_id = parsed_key.key_id();
            let mut previous: Option<&SignedRecord<LocalOperationRecord>> = None;
            let mut position: u64 = 0;

            for op in ops {
                let decoded = match op.decode_payload() {
                    Ok(p) => p,
                    Err(e) => {
                        phase1_errs.push((batch_idx, position, e.into()));
                        break;
                    }
                };
                if decoded.record.previous != previous_operation_hash(previous, self.alg) {
                    phase1_errs.push((batch_idx, position, KernelError::BrokenChain { position }));
                    break;
                }
                if decoded.record.signer != key_id {
                    phase1_errs.push((batch_idx, position, SigError::KeyIdMismatch.into()));
                    break;
                }
                if decoded.header.profile != self.profile {
                    phase1_errs.push((
                        batch_idx,
                        position,
                        KernelError::ProfileMismatch {
                            expected: self.profile,
                            found: decoded.header.profile.id().to_vec(),
                        },
                    ));
                    break;
                }
                if let Err(e) = check_header_binding(&decoded.header, &parsed_key, &op.signature) {
                    phase1_errs.push((batch_idx, position, e));
                    break;
                }
                pending.push(PendingLocalOp {
                    batch_idx,
                    position,
                    key: Arc::clone(&parsed_key),
                    payload: &op.payload,
                    signature: &op.signature,
                });
                previous = Some(op);
                position = position.saturating_add(1);

                if pending.len() >= VERIFY_BATCH_SIZE {
                    flush_pending(&mut pending, &mut results);
                    if results.get(batch_idx).is_some_and(Result::is_err) {
                        break;
                    }
                }
            }
        }

        flush_pending(&mut pending, &mut results);

        for (batch_idx, position, err) in phase1_errs {
            if let Some(slot) = results.get_mut(batch_idx) {
                if slot.is_ok() {
                    *slot = Err((position, err));
                }
            }
        }

        results
    }
}

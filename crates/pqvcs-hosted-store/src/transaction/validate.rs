use std::collections::BTreeSet;

use super::{
    CommitInput, OperationIntent, OperationRequest, TransactionFailure, MAX_QUOTA_CHARGES,
    MAX_TRANSACTION_OBJECTS,
};
use crate::{MAX_ID_BYTES, MAX_RECORD_BYTES};

pub(super) fn validate_request(request: &OperationRequest) -> Result<(), TransactionFailure> {
    validate_intent(&request.intent).map_err(TransactionFailure::InvalidInput)?;
    validate_commit(&request.commit).map_err(TransactionFailure::InvalidInput)?;
    if request.objects.len() > MAX_TRANSACTION_OBJECTS {
        return Err(TransactionFailure::InvalidInput(
            "too many immutable objects",
        ));
    }
    let mut paths = BTreeSet::new();
    for object in &request.objects {
        if object.path.is_root() || object.bytes.len() > MAX_RECORD_BYTES {
            return Err(TransactionFailure::InvalidInput(
                "immutable object boundary",
            ));
        }
        if !paths.insert(object.path.as_bytes()) {
            return Err(TransactionFailure::InvalidInput(
                "duplicate immutable object path",
            ));
        }
    }
    Ok(())
}

fn validate_intent(intent: &OperationIntent) -> Result<(), &'static str> {
    if intent.operation.is_empty() || intent.operation.len() > MAX_ID_BYTES {
        return Err("operation identifier boundary");
    }
    if intent.request_id.is_empty() || intent.request_id.len() > MAX_ID_BYTES {
        return Err("request identifier boundary");
    }
    if intent.actor.is_empty() || intent.actor.len() > MAX_ID_BYTES {
        return Err("actor boundary");
    }
    if intent.subject.is_empty() || intent.subject.len() > MAX_RECORD_BYTES {
        return Err("subject boundary");
    }
    Ok(())
}

fn validate_commit(commit: &CommitInput) -> Result<(), &'static str> {
    if commit.state.is_empty() || commit.state.len() > MAX_RECORD_BYTES {
        return Err("state boundary");
    }
    if commit.result.is_empty() || commit.result.len() > MAX_RECORD_BYTES {
        return Err("result boundary");
    }
    if commit.audit.is_empty() || commit.audit.len() > MAX_RECORD_BYTES {
        return Err("mandatory audit boundary");
    }
    if commit.outbox.len() > crate::MAX_OUTBOX_ITEMS {
        return Err("outbox count boundary");
    }
    let mut total = 0usize;
    for row in &commit.outbox {
        if row.is_empty() || row.len() > MAX_RECORD_BYTES {
            return Err("outbox row boundary");
        }
        total = total
            .checked_add(row.len())
            .ok_or("outbox aggregate boundary")?;
        if total > MAX_RECORD_BYTES {
            return Err("outbox aggregate boundary");
        }
    }
    if commit.quota.len() > MAX_QUOTA_CHARGES {
        return Err("quota charge count boundary");
    }
    let mut resources = BTreeSet::new();
    for charge in &commit.quota {
        if charge.resource.is_empty()
            || charge.resource.len() > MAX_ID_BYTES
            || charge.amount == 0
            || charge.limit < charge.amount
        {
            return Err("quota charge boundary");
        }
        if !resources.insert(charge.resource.as_slice()) {
            return Err("duplicate quota resource");
        }
    }
    if let Some(entry) = &commit.journal_entry
        && (entry.is_empty() || entry.len() > MAX_RECORD_BYTES)
    {
        return Err("journal entry boundary");
    }
    if !commit.journal_backfill.is_empty() {
        if commit.journal_entry.is_none() {
            return Err("journal backfill requires journal entry");
        }
        if (commit.journal_backfill.len() as u64) > commit.expected_revision {
            return Err("journal backfill revision boundary");
        }
        for entry in &commit.journal_backfill {
            if entry.is_empty() || entry.len() > MAX_RECORD_BYTES {
                return Err("journal backfill entry boundary");
            }
        }
    }
    Ok(())
}

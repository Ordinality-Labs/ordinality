use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use super::fast_hash::FastBuildHasher;
use super::{
    StorageAttemptKey, StorageAttemptOutcome, StorageAttemptRecord, StorageDurableFact,
    StoragePerformanceError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetryBindingKey {
    writer: u32,
    token: [u8; 16],
    domain: [u8; 16],
    repository: [u8; 16],
}

impl Hash for RetryBindingKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u32(self.writer);
        state.write(&self.token);
        state.write(&self.domain);
        state.write(&self.repository);
    }
}

impl From<StorageAttemptKey> for RetryBindingKey {
    fn from(key: StorageAttemptKey) -> Self {
        Self {
            writer: key.writer,
            token: key.token,
            domain: key.domain,
            repository: key.repository,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BindingFacts<'a> {
    payload: &'a [u8; 48],
    durable_fact: Option<&'a StorageDurableFact>,
    success_fact: Option<&'a StorageDurableFact>,
    definitive_seen: bool,
}

#[derive(Debug)]
pub(super) struct RetryBindings<'a> {
    index_by_key: HashMap<RetryBindingKey, usize, FastBuildHasher>,
    facts: Vec<BindingFacts<'a>>,
}

impl RetryBindings<'_> {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            index_by_key: HashMap::with_capacity_and_hasher(capacity, FastBuildHasher),
            facts: Vec::with_capacity(capacity),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct RetryCounters {
    pub(super) exact_retries: u64,
    pub(super) converged_exact_retries: u64,
    pub(super) conflicting_refusals: u64,
}

pub(super) fn record_retry_binding<'a>(
    bindings: &mut RetryBindings<'a>,
    attempt: &'a StorageAttemptRecord,
    counters: &mut RetryCounters,
) -> Result<(), StoragePerformanceError> {
    let key = RetryBindingKey::from(attempt.key);
    let binding_index = match bindings.index_by_key.entry(key) {
        Entry::Vacant(vacant) => {
            let index = bindings.facts.len();
            bindings.facts.push(BindingFacts {
                payload: &attempt.payload_digest,
                durable_fact: attempt.durable.as_ref(),
                success_fact: if attempt.outcome == StorageAttemptOutcome::Success {
                    attempt.finality.as_ref()
                } else {
                    None
                },
                definitive_seen: attempt.outcome.definitive(),
            });
            vacant.insert(index);
            return Ok(());
        }
        Entry::Occupied(occupied) => *occupied.get(),
    };
    let Some(binding) = bindings.facts.get_mut(binding_index) else {
        return Err(StoragePerformanceError::InvalidConfiguration("attempt.key"));
    };

    if binding.payload != &attempt.payload_digest {
        if attempt.durable.is_some() || attempt.finality.is_some() {
            return Err(StoragePerformanceError::ConflictingTokenAccepted);
        }
        if attempt.outcome != StorageAttemptOutcome::TokenConflict {
            return Err(StoragePerformanceError::ConflictingTokenNotRejected);
        }
        counters.conflicting_refusals = counters.conflicting_refusals.saturating_add(1);
        return Ok(());
    }

    counters.exact_retries = counters.exact_retries.saturating_add(1);
    if let (Some(existing), Some(observed)) = (binding.durable_fact, attempt.durable.as_ref())
        && existing != observed
    {
        return Err(StoragePerformanceError::RetryDivergence);
    }
    if binding.durable_fact.is_none() && attempt.durable.is_some() {
        binding.durable_fact = attempt.durable.as_ref();
    }
    match attempt.outcome {
        StorageAttemptOutcome::Success => {
            let fact = attempt
                .finality
                .as_ref()
                .ok_or(StoragePerformanceError::SuccessFactMismatch)?;
            if let Some(existing) = binding.success_fact {
                if existing != fact {
                    return Err(StoragePerformanceError::RetryDivergence);
                }
                counters.converged_exact_retries =
                    counters.converged_exact_retries.saturating_add(1);
            } else if binding
                .durable_fact
                .is_some_and(|existing| existing != fact)
                || binding.definitive_seen
            {
                return Err(StoragePerformanceError::RetryDivergence);
            } else {
                binding.success_fact = Some(fact);
                binding.definitive_seen = true;
                counters.converged_exact_retries =
                    counters.converged_exact_retries.saturating_add(1);
            }
        }
        StorageAttemptOutcome::TokenConflict | StorageAttemptOutcome::Refused => {
            if binding.success_fact.is_some() {
                return Err(StoragePerformanceError::RetryDivergence);
            }
            binding.definitive_seen = true;
        }
        StorageAttemptOutcome::Timeout
        | StorageAttemptOutcome::TransportFailure
        | StorageAttemptOutcome::WitnessCensored
        | StorageAttemptOutcome::Pending => {}
    }
    Ok(())
}

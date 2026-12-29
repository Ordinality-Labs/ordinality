//! Bounded scoped-thread fan-out helpers for independent operator collection.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, OperatorTransport,
    TransportError,
};

use crate::operators::{
    OperatorEndpoint, OperatorExchangeError, OperatorNoteComponent, OperatorWitnessChallenge,
    MAX_EXCHANGE_OPERATORS,
};

/// Maximum concurrent worker threads spawned by [`collect_operator_components`].
const MAX_OPERATOR_COLLECTION_CONCURRENCY: usize = 16;

#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange_encoded_operator_component<T: OperatorTransport + ?Sized>(
    transport: &T,
    expected_operator: [u8; 16],
    scope: WireScope,
    request_id: Vec<u8>,
    roster_epoch: u64,
    roster_digest: [u8; 48],
    payload: Vec<u8>,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<OperatorNoteComponent, OperatorExchangeError> {
    let request = HostedRequest {
        scope,
        operation: "witness-submit".to_owned(),
        request_id,
        expected_revision: 0,
        payload,
    };
    let response = transport
        .exchange_operator(request, deadline, cancel)
        .map_err(OperatorExchangeError::Transport)?;
    if response.outcome != "host-accepted" {
        return Err(OperatorExchangeError::Transport(TransportError::Rejected(
            response.outcome,
        )));
    }
    let component = OperatorNoteComponent::decode_vec(&response.result)?;
    if component.operator != expected_operator {
        return Err(OperatorExchangeError::ComponentConflict("operatorIdentity"));
    }
    if component.roster_epoch != roster_epoch || component.roster_digest != roster_digest {
        return Err(OperatorExchangeError::MixedEpoch);
    }
    Ok(component)
}

pub(crate) fn collect_operator_components(
    endpoints: &[OperatorEndpoint<'_>],
    scope: WireScope,
    challenge: &OperatorWitnessChallenge,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<OperatorNoteComponent>, OperatorExchangeError> {
    if endpoints.is_empty() || endpoints.len() > MAX_EXCHANGE_OPERATORS {
        return Err(OperatorExchangeError::Malformed("endpoints"));
    }
    let mut expected = BTreeSet::new();
    for endpoint in endpoints {
        if !expected.insert(endpoint.operator) {
            return Err(OperatorExchangeError::DuplicateOperator(endpoint.operator));
        }
    }
    let encoded_challenge = challenge.encode_vec()?;
    if cancel.is_cancelled() {
        return Err(OperatorExchangeError::Transport(TransportError::Cancelled));
    }
    if let [endpoint] = endpoints {
        let component = exchange_encoded_operator_component(
            endpoint.transport,
            endpoint.operator,
            scope,
            endpoint.request_id.clone(),
            challenge.roster_epoch,
            challenge.roster_digest,
            encoded_challenge,
            deadline,
            cancel,
        )?;
        return Ok(vec![component]);
    }
    let worker_cancel = cancel.child();
    let next_index = AtomicUsize::new(0);
    let first_error: Mutex<Option<OperatorExchangeError>> = Mutex::new(None);
    let results: Mutex<Vec<OperatorNoteComponent>> =
        Mutex::new(Vec::with_capacity(endpoints.len()));
    let worker_count = endpoints.len().min(MAX_OPERATOR_COLLECTION_CONCURRENCY);
    std::thread::scope(|thread_scope| {
        for _ in 0..worker_count {
            thread_scope.spawn(|| {
                while !worker_cancel.is_cancelled() {
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    let Some(endpoint) = endpoints.get(idx) else {
                        break;
                    };
                    if worker_cancel.is_cancelled() {
                        break;
                    }
                    match exchange_encoded_operator_component(
                        endpoint.transport,
                        endpoint.operator,
                        scope.clone(),
                        endpoint.request_id.clone(),
                        challenge.roster_epoch,
                        challenge.roster_digest,
                        encoded_challenge.clone(),
                        deadline,
                        &worker_cancel,
                    ) {
                        Ok(component) => results
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push(component),
                        Err(error) => {
                            let mut slot = first_error
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if slot.is_none() {
                                *slot = Some(error);
                            }
                            drop(slot);
                            worker_cancel.cancel();
                            break;
                        }
                    }
                }
            });
        }
    });
    if let Some(error) = first_error
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return Err(error);
    }
    let mut components = results
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if components.len() != endpoints.len() {
        return Err(OperatorExchangeError::Transport(TransportError::Cancelled));
    }
    components.sort_by_key(|component| component.operator);
    Ok(components)
}

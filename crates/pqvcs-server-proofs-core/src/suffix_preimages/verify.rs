use std::collections::BTreeMap;

use crate::proof_preimage::{
    verify_dictionary, DependencyCensus, NativeHasher, PreimageErrorKind, PreimageForm,
    ProofPreimageDictionary,
};
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::authority_event::{Body, EventType, PolicyBody};
use pqvcs_wire::capsule::Capsule;

use super::codec::{
    decode_dictionary, decode_rows, hash, items_at, policy_state, require_authorization,
};
use super::projection::validate_projection;
use super::receipt::{
    install_bound_repo_policy, unsigned_sidecar, validate_domain_policy, validate_receipt,
    validate_sidecar,
};
use super::types::{
    err, HistoryError, HistoryErrorKind, HistoryInput, PolicySnapshot, ReplayStart, ReplayState,
    SuffixRow, VerifiedHistory, WarmStart,
};

#[doc(hidden)]
pub fn initialize_state(
    first: &SuffixRow,
    input: &HistoryInput<'_>,
) -> Result<ReplayState, HistoryError> {
    match input.start {
        ReplayStart::Cold => {
            if first.seq != 0 || first.event.event_type != EventType::AuthorityGenesis {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "replay-start.cold",
                    Some(first.seq),
                ));
            }
            let Body::Genesis(genesis) = &first.event.body else {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "genesis.body",
                    Some(first.seq),
                ));
            };
            let native = match genesis.native_hash.as_slice() {
                b"sha384" => HashAlg::Sha384,
                b"sha512" => HashAlg::Sha512,
                _ => {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.nativeHash",
                        Some(first.seq),
                    ))
                }
            };
            let policy = policy_state(
                genesis.initial_repo_policy.clone(),
                input.profiles,
                input.hasher,
                native,
                Some(first.seq),
            )?;
            if policy.decoded.domain != first.event.domain
                || policy.decoded.repo.is_some()
                || policy.decoded.epoch != 0
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "genesis.policy-scope",
                    Some(first.seq),
                ));
            }
            let mut policies = BTreeMap::new();
            policies.insert(None, policy.clone());
            Ok(ReplayState {
                native,
                domain: first.event.domain,
                journal: genesis.journal_log,
                genesis_policy: policy,
                genesis_region: genesis.region_tag.clone(),
                bindings: BTreeMap::new(),
                identity_size: 0,
                identity_root: hash(input.hasher, native, b"", "identity.empty-root", Some(0))?,
                policies,
            })
        }
        ReplayStart::Warm(warm) => {
            if first.seq == 0
                || warm.first_seq != first.seq
                || warm.prior_header_digest != first.event.prev_header_hash
                || warm.prior_header_digest.len() != warm.native_hash.width()
                || warm.identity_root.len() != warm.native_hash.width()
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "replay-start.warm",
                    Some(first.seq),
                ));
            }
            let genesis_policy = policy_state(
                warm.genesis_policy_payload.clone(),
                input.profiles,
                input.hasher,
                warm.native_hash,
                Some(first.seq),
            )?;
            if genesis_policy.decoded.domain != warm.domain
                || genesis_policy.decoded.repo.is_some()
                || genesis_policy.decoded.epoch != 0
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "replay-start.genesis-policy",
                    Some(first.seq),
                ));
            }
            let mut logs = std::collections::BTreeSet::new();
            if warm
                .bindings
                .iter()
                .any(|(repo, log)| *repo == [0; 16] || !logs.insert(*log))
            {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "replay-start.bindings",
                    Some(first.seq),
                ));
            }
            let mut policies = BTreeMap::new();
            for snapshot in &warm.policies {
                let state = policy_state(
                    snapshot.payload.clone(),
                    input.profiles,
                    input.hasher,
                    warm.native_hash,
                    Some(first.seq),
                )?;
                let inherited = snapshot
                    .repo
                    .is_some_and(|repo| warm.bindings.contains_key(&repo))
                    && snapshot.payload == warm.genesis_policy_payload;
                if state.decoded.domain != warm.domain
                    || (state.decoded.repo != snapshot.repo && !inherited)
                {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "replay-start.policy-scope",
                        Some(first.seq),
                    ));
                }
                if policies.insert(snapshot.repo, state).is_some() {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "replay-start.policy-scope",
                        Some(first.seq),
                    ));
                }
            }
            if !policies.contains_key(&None)
                || warm
                    .bindings
                    .keys()
                    .any(|repo| !policies.contains_key(&Some(*repo)))
            {
                return Err(err(
                    HistoryErrorKind::Incomplete,
                    "replay-start.policy",
                    Some(first.seq),
                ));
            }
            Ok(ReplayState {
                native: warm.native_hash,
                domain: warm.domain,
                journal: warm.journal,
                genesis_policy,
                genesis_region: warm.genesis_region.clone(),
                bindings: warm.bindings.clone(),
                identity_size: warm.identity_size,
                identity_root: warm.identity_root.clone(),
                policies,
            })
        }
    }
}

#[doc(hidden)]
pub fn header_digest(
    hasher: &dyn NativeHasher,
    native: HashAlg,
    row: &SuffixRow,
) -> Result<Vec<u8>, HistoryError> {
    let end = 65usize.saturating_add(native.width());
    let prefix = row.header.get(..end).ok_or_else(|| {
        err(
            HistoryErrorKind::Malformed,
            "authority-event.header",
            Some(row.seq),
        )
    })?;
    hash(
        hasher,
        native,
        prefix,
        "authority-event.header",
        Some(row.seq),
    )
}

#[doc(hidden)]
pub fn validate_stop(
    row: &SuffixRow,
    stop_payload: &(Vec<u8>, Vec<u8>),
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let wanted_alg = match stop_payload.0.as_slice() {
        b"sha384" => HashAlg::Sha384,
        b"sha512" => HashAlg::Sha512,
        _ => {
            return Err(err(
                HistoryErrorKind::InvalidValue,
                "stop-disposition.policy",
                Some(row.seq),
            ))
        }
    };
    let evidence = items_at(dictionary, row.seq, PreimageForm::Evidence);
    if evidence.len() != 1 {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        ));
    }
    let item = evidence.first().ok_or_else(|| {
        err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        )
    })?;
    require_authorization(
        input.authorization.verify_stop_disposition(
            &row.event,
            stop_payload,
            evidence,
            &state.domain,
            &state.journal,
        ),
        "stop-disposition.authorization",
        row.seq,
    )?;
    if item.subject.alg != wanted_alg || item.subject.digest != stop_payload.1 {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        ));
    }
    census.evidence.insert(item.key());
    Ok(())
}

/// Verifies capsule sections 5 and 6 as one bounded history proof.
pub fn verify_history(
    capsule: &Capsule<'_>,
    input: &HistoryInput<'_>,
) -> Result<VerifiedHistory, HistoryError> {
    let rows = decode_rows(capsule, input.profiles)?;
    let dictionary = decode_dictionary(capsule)?;
    let first = rows
        .first()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5.rows", None))?;
    let mut state = initialize_state(first, input)?;
    if capsule.manifest.domain != state.domain {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "manifest.domain",
            None,
        ));
    }
    let mut census = DependencyCensus::default();
    let mut first_seq = 0;
    let mut last_seq: u64 = 0;

    for (position, row) in rows.iter().enumerate() {
        if row.event.domain != state.domain {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "authority-event.domain",
                Some(row.seq),
            ));
        }
        if position == 0 {
            first_seq = row.seq;
        } else {
            let expected = last_seq.checked_add(1).ok_or_else(|| {
                err(
                    HistoryErrorKind::MonotonicityViolation,
                    "section5.seq",
                    Some(row.seq),
                )
            })?;
            if row.seq != expected {
                return Err(err(
                    HistoryErrorKind::Incomplete,
                    "section5.seq",
                    Some(expected),
                ));
            }
            let prior = rows.get(position.saturating_sub(1)).ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "section5.previous",
                    Some(row.seq),
                )
            })?;
            let digest = header_digest(input.hasher, state.native, prior)?;
            if row.event.prev_header_hash != digest {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "authority-event.prevHeaderHash",
                    Some(row.seq),
                ));
            }
        }
        last_seq = row.seq;
        if position == 0 {
            match input.start {
                ReplayStart::Cold if !row.event.prev_header_hash.is_empty() => {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.prevHeaderHash",
                        Some(row.seq),
                    ));
                }
                _ => {}
            }
        }

        match &row.event.body {
            Body::Genesis(_) => {
                if position != 0 || row.seq != 0 {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.position",
                        Some(row.seq),
                    ));
                }
            }
            Body::Projection(pb) | Body::Policy(PolicyBody::Repo(pb)) => {
                validate_projection(row, pb, &dictionary, &mut state, input, &mut census)?;
            }
            Body::Policy(PolicyBody::Domain {
                journal,
                policy_payload,
                auth_digest,
            }) => {
                validate_domain_policy(
                    row,
                    *journal,
                    policy_payload,
                    *auth_digest,
                    &dictionary,
                    &mut state,
                    input,
                    &mut census,
                )?;
            }
            Body::LogKeyLifecycle(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "log-key.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    unsigned_sidecar(&row.header),
                    body.auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
            Body::RepoBound {
                journal,
                binding_payload,
                auth_digest,
            } => {
                if *journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "repo-binding.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    binding_payload,
                    *auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
                install_bound_repo_policy(binding_payload, row, &mut state, input)?;
            }
            Body::IssuanceSealed {
                land_seq,
                receipt_envelope,
            } => {
                validate_receipt(
                    row,
                    *land_seq,
                    receipt_envelope,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                    capsule.manifest.seq,
                )?;
            }
            Body::RootActivated(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "root-activation.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    unsigned_sidecar(&row.header),
                    body.auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
            Body::StopDisposition(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "stop-disposition.journal",
                        Some(row.seq),
                    ));
                }
                validate_stop(
                    row,
                    &body.stop_payload,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
        }
    }

    if first_seq > input.required_cover_seq || last_seq < input.required_cover_seq {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "section5.required-cover",
            Some(input.required_cover_seq),
        ));
    }
    if capsule.manifest.seq < first_seq || capsule.manifest.seq > last_seq {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "manifest.seq",
            Some(capsule.manifest.seq),
        ));
    }

    verify_dictionary(&dictionary, &capsule.manifest, &census, input.hasher).map_err(|e| {
        let kind = match e.kind {
            PreimageErrorKind::Incomplete | PreimageErrorKind::RegistryIncomplete => {
                HistoryErrorKind::Incomplete
            }
            PreimageErrorKind::NotEnabled => HistoryErrorKind::NotEnabled,
            PreimageErrorKind::Truncated => HistoryErrorKind::Truncated,
            PreimageErrorKind::TrailingBytes => HistoryErrorKind::TrailingBytes,
            PreimageErrorKind::Malformed => HistoryErrorKind::Malformed,
            PreimageErrorKind::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
            _ => HistoryErrorKind::InvalidValue,
        };
        HistoryError::new(kind, "proof-preimage.census", e.offset, None)
    })?;

    let last_row = rows
        .last()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5.rows", None))?;
    let end_header_digest = header_digest(input.hasher, state.native, last_row)?;
    let end_first_seq = last_seq.checked_add(1).ok_or_else(|| {
        err(
            HistoryErrorKind::MonotonicityViolation,
            "section5.seq",
            Some(last_seq),
        )
    })?;
    let end_start = WarmStart {
        domain: state.domain,
        journal: state.journal,
        genesis_policy_payload: state.genesis_policy.payload.clone(),
        genesis_region: state.genesis_region.clone(),
        bindings: state.bindings.clone(),
        first_seq: end_first_seq,
        native_hash: state.native,
        prior_header_digest: end_header_digest,
        identity_size: state.identity_size,
        identity_root: state.identity_root.clone(),
        policies: state
            .policies
            .iter()
            .map(|(scope, policy)| PolicySnapshot {
                repo: *scope,
                payload: policy.payload.clone(),
            })
            .collect(),
    };
    let warm_start = match input.start {
        ReplayStart::Cold => None,
        ReplayStart::Warm(warm) => Some(warm.clone()),
    };
    let final_policies = state
        .policies
        .into_iter()
        .map(|(scope, policy)| (scope, policy.payload))
        .collect();
    Ok(VerifiedHistory {
        first_seq,
        last_seq,
        event_count: rows.len(),
        dictionary,
        census,
        final_policies,
        warm_start,
        end_start,
    })
}

use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, verify_audit_checkpoint, AuditAction, AuditAtomicCommitter, AuditChain,
    AuditCommitReceipt, AuditEvent, AuditEventFact, AuditOutcome, HostedOperationsError,
    ScopedMutationFact, MAX_AUDIT_EVENTS_PER_SCOPE,
};

fn d48(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn d16(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn fact_for_scope(
    scope_seed: u8,
    action: AuditAction,
    revision: u64,
    time_ms: u64,
) -> AuditEventFact {
    AuditEventFact {
        scope_digest: d48(scope_seed),
        actor_alias: d16(2),
        request_digest: d48(3),
        action,
        subject_digest: d48(4),
        revision,
        outcome: AuditOutcome::Accepted,
        time_ms,
    }
}

fn mutation(revision: u64) -> ScopedMutationFact {
    ScopedMutationFact {
        subject_digest: d48(4),
        revision,
        effect_digest: d48(5),
    }
}

struct RecordingCommitter {
    next_seq: u64,
    recorded: Vec<AuditEvent>,
}

impl RecordingCommitter {
    fn new() -> Self {
        Self {
            next_seq: 1,
            recorded: Vec::new(),
        }
    }
}

impl AuditAtomicCommitter for RecordingCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.recorded.push(audit_event.clone());
        Ok(AuditCommitReceipt {
            commit_sequence: seq,
        })
    }
}

#[test]
fn commit_scoped_mutation_chains_events_and_replays_identically() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let mut committer = RecordingCommitter::new();

    let first = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(1, AuditAction::Enroll, 1, 1_000),
        mutation(1),
    )
    .unwrap();
    let second = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(1, AuditAction::EvidenceWrite, 2, 1_000),
        mutation(2),
    )
    .unwrap();
    let third = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(1, AuditAction::Archive, 3, 2_500),
        mutation(3),
    )
    .unwrap();

    assert_eq!(first.audit_event.prior_event_digest(), &[0u8; 48]);
    assert_eq!(
        second.audit_event.prior_event_digest(),
        first.audit_event.digest()
    );
    assert_eq!(
        third.audit_event.prior_event_digest(),
        second.audit_event.digest()
    );
    assert_eq!(chain.event_count(), 3);
    assert_eq!(chain.last_time_ms(), 2_500);
    assert_eq!(chain.head_digest(), third.audit_event.digest());
    assert_eq!(committer.recorded.len(), 3);

    // Decoded payloads replay to the exact same chain head and verify checkpoints.
    let decoded: Vec<AuditEvent> = committer
        .recorded
        .iter()
        .map(|ev| AuditEvent::decode(ev.payload()).unwrap())
        .collect();
    let replayed = AuditChain::replay(&decoded).unwrap();
    assert_eq!(replayed.event_count(), chain.event_count());
    assert_eq!(replayed.last_time_ms(), chain.last_time_ms());
    assert_eq!(replayed.head_digest(), chain.head_digest());

    let checkpoint = chain.checkpoint(3_000).unwrap();
    verify_audit_checkpoint(&replayed, &checkpoint).unwrap();
}

#[test]
fn commit_scoped_mutation_rejects_scope_time_and_capacity_violations() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let mut committer = RecordingCommitter::new();

    // Scope mismatch is rejected before commit.
    let err = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(9, AuditAction::Enroll, 1, 1_000),
        mutation(1),
    )
    .unwrap_err();
    assert_eq!(
        err,
        HostedOperationsError::InvalidInput("audit scope mismatch")
    );
    assert!(committer.recorded.is_empty());

    // Commit one valid event at t=2000.
    commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(1, AuditAction::Enroll, 1, 2_000),
        mutation(1),
    )
    .unwrap();

    // Timestamp regression is rejected before commit.
    let err = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact_for_scope(1, AuditAction::Amend, 2, 1_999),
        mutation(2),
    )
    .unwrap_err();
    assert_eq!(
        err,
        HostedOperationsError::InvalidInput("audit time regression")
    );
    assert_eq!(committer.recorded.len(), 1);
    assert_eq!(chain.event_count(), 1);

    // Retention capacity exhaustion is rejected on commit.
    let mut full_chain =
        AuditChain::from_verified_head(d48(1), d48(7), 2_000, MAX_AUDIT_EVENTS_PER_SCOPE).unwrap();
    let err = commit_scoped_mutation(
        &mut full_chain,
        &mut committer,
        fact_for_scope(1, AuditAction::Amend, 2, 3_000),
        mutation(2),
    )
    .unwrap_err();
    assert_eq!(
        err,
        HostedOperationsError::CapacityExceeded("audit retention")
    );
    assert_eq!(full_chain.event_count(), MAX_AUDIT_EVENTS_PER_SCOPE);
}

#[test]
fn replay_rejects_empty_truncated_out_of_order_and_tampered_streams() {
    // Empty replay stream.
    assert_eq!(
        AuditChain::replay(&[]).unwrap_err(),
        HostedOperationsError::InvalidInput("empty audit replay")
    );

    // Build a valid 3-event chain.
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let first = chain
        .prepare_event(fact_for_scope(1, AuditAction::Enroll, 1, 1_000))
        .unwrap();
    chain.accept_committed(first.clone()).unwrap();
    let second = chain
        .prepare_event(fact_for_scope(1, AuditAction::Amend, 2, 2_000))
        .unwrap();
    chain.accept_committed(second.clone()).unwrap();
    let third = chain
        .prepare_event(fact_for_scope(1, AuditAction::Archive, 3, 3_000))
        .unwrap();
    chain.accept_committed(third.clone()).unwrap();

    // Truncated stream (missing genesis event) fails with prior-digest mismatch.
    assert_eq!(
        AuditChain::replay(&[second.clone(), third.clone()]).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Out-of-order / swapped events fail.
    assert_eq!(
        AuditChain::replay(&[first.clone(), third.clone(), second.clone()]).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Skipped middle event fails.
    assert_eq!(
        AuditChain::replay(&[first.clone(), third.clone()]).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Mismatched previous hash on second event fails.
    let bad_prior =
        AuditEvent::new(fact_for_scope(1, AuditAction::Amend, 2, 2_000), d48(99)).unwrap();
    assert_eq!(
        AuditChain::replay(&[first.clone(), bad_prior]).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Scope mismatch mid-chain fails.
    let wrong_scope = AuditEvent::new(
        fact_for_scope(2, AuditAction::Amend, 2, 2_000),
        *first.digest(),
    )
    .unwrap();
    assert_eq!(
        AuditChain::replay(&[first.clone(), wrong_scope]).unwrap_err(),
        HostedOperationsError::InvalidInput("audit scope mismatch")
    );

    // Timestamp regression mid-chain fails.
    let regressed_time = AuditEvent::new(
        fact_for_scope(1, AuditAction::Amend, 2, 999),
        *first.digest(),
    )
    .unwrap();
    assert_eq!(
        AuditChain::replay(&[first.clone(), regressed_time]).unwrap_err(),
        HostedOperationsError::InvalidInput("audit time regression")
    );

    // Tampered encoded payload bytes fail decode or break chain linkage on replay.
    let mut tampered_bytes = second.payload().to_vec();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0xFF;
    let decoded_tampered = AuditEvent::decode(&tampered_bytes).unwrap();
    assert_eq!(
        AuditChain::replay(&[first, decoded_tampered]).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );
}

#[test]
fn accept_committed_retains_full_validation_for_external_callers() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let first = chain
        .prepare_event(fact_for_scope(1, AuditAction::Enroll, 1, 1_000))
        .unwrap();
    chain.accept_committed(first.clone()).unwrap();

    // Re-accepting genesis event with stale prior digest fails.
    assert_eq!(
        chain.accept_committed(first.clone()).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Event with wrong prior digest fails.
    let wrong_prior =
        AuditEvent::new(fact_for_scope(1, AuditAction::Amend, 2, 2_000), d48(77)).unwrap();
    assert_eq!(
        chain.accept_committed(wrong_prior).unwrap_err(),
        HostedOperationsError::AuditChainMismatchAfterCommit
    );

    // Event with wrong scope fails.
    let wrong_scope = AuditEvent::new(
        fact_for_scope(8, AuditAction::Amend, 2, 2_000),
        *first.digest(),
    )
    .unwrap();
    assert_eq!(
        chain.accept_committed(wrong_scope).unwrap_err(),
        HostedOperationsError::InvalidInput("audit scope mismatch")
    );

    // Event with regressed timestamp fails.
    let regressed = AuditEvent::new(
        fact_for_scope(1, AuditAction::Amend, 2, 500),
        *first.digest(),
    )
    .unwrap();
    assert_eq!(
        chain.accept_committed(regressed).unwrap_err(),
        HostedOperationsError::InvalidInput("audit time regression")
    );

    // Chain state remains untouched after rejected events.
    assert_eq!(chain.event_count(), 1);
    assert_eq!(chain.head_digest(), first.digest());
}

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn stop_identity_tx(
    signer: &[u8; 48],
    lineage: &[u8; 16],
    kind: u64,
    phase: u64,
    generation: u64,
    target_key: &[u8; 48],
    new_key: Option<&[u8; 48]>,
    request_id: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let has_key = new_key.is_some();
    let typed_key = new_key.map_or_else(Vec::new, |key| typed(key));
    [
        identity_v2::TAG.to_vec(),
        sh_key(signer),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(lineage),
        e::u(epoch),
        e::u(kind),
        e::u(phase),
        e::u(generation),
        e::b(target_key),
        if has_key { typed_key } else { e::b(b"") },
        e::u(if has_key { 1 } else { 0 }),
        e::u(if has_key {
            PURPOSE_LAND | PURPOSE_IDENTITY
        } else {
            0
        }),
        e::u(if has_key { 9_000 } else { 0 }),
        e::b(request_id),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat()
}

pub(super) fn stop_tx(
    issuer: &[u8; 48],
    target_lineage: &[u8; 16],
    target_key: &[u8; 48],
    generation: u64,
    epoch: u64,
) -> Vec<u8> {
    stop_identity_tx(
        issuer,
        target_lineage,
        4,
        2,
        generation,
        target_key,
        None,
        b"",
        epoch,
    )
}

pub(super) fn restore_b(propose: bool, generation: u64, request: &[u8]) -> Vec<u8> {
    stop_identity_tx(
        &KEY_A,
        &LINEAGE_B,
        5,
        if propose { 1 } else { 2 },
        generation,
        &KEY_B,
        None,
        request,
        0,
    )
}

pub(super) fn add_device_tx(
    signer: &[u8; 48],
    lineage: &[u8; 16],
    key: &[u8; 48],
    phase: u64,
    request: &[u8],
) -> Vec<u8> {
    stop_identity_tx(signer, lineage, 2, phase, 0, key, Some(key), request, 0)
}

pub(super) fn recovery_row(
    lineage: &[u8; 16],
    current_key: &[u8; 48],
    expected_stop_gen: u64,
    disposition: u64,
) -> Vec<u8> {
    [
        e::b(lineage),
        e::b(current_key),
        e::u(expected_stop_gen),
        e::u(disposition),
    ]
    .concat()
}

pub(super) fn replacement_block(fresh_lineage: &[u8; 16], public_key: &[u8; 48]) -> Vec<u8> {
    [
        e::b(fresh_lineage),
        e::b(&typed_inner(public_key)),
        e::u(1),
        e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
        e::u(0),
        e::u(10_000),
    ]
    .concat()
}

pub(super) fn recovery_suffix(
    counter: u64,
    rows: &[Vec<u8>],
    replacement: &[u8],
    clears: &[Vec<u8>],
) -> Vec<u8> {
    [
        e::u(counter),
        e::b(&RECOVERY_POLICY),
        e::b(&ACCOUNT_STOP),
        e::list(rows),
        e::b(replacement),
        e::list(clears),
        e::b(b""),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recovery_tx(
    signer: &[u8; 48],
    proposer_lineage: &[u8; 16],
    proposer_key: &[u8; 48],
    generation: u64,
    counter: u64,
    rows: &[Vec<u8>],
    replacement: &[u8],
    clears: &[Vec<u8>],
) -> Vec<u8> {
    [
        identity_v2::TAG.to_vec(),
        sh_key(signer),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(proposer_lineage),
        e::u(0),
        e::u(8),
        e::u(2),
        e::u(generation),
        e::b(proposer_key),
        e::b(b""),
        e::u(0),
        e::u(0),
        e::u(0),
        e::b(b""),
        e::b(&typed_inner(&[0x70; 48])),
        recovery_suffix(counter, rows, replacement, clears),
        vec![0],
    ]
    .concat()
}

pub(super) fn counter_recovery_tx(counter: u64) -> Vec<u8> {
    recovery_tx(&KEY_C, &LINEAGE_C, &KEY_C, 1, counter, &[], b"", &[])
}

pub(super) fn vector_recovery_rows() -> Vec<Vec<u8>> {
    vec![
        recovery_row(&LINEAGE_A, &KEY_A, 2, 1),
        recovery_row(&LINEAGE_B, &KEY_B, 2, 2),
    ]
}

pub(super) fn vector_recovery_clears() -> Vec<Vec<u8>> {
    vec![
        recovery_clear(&LINEAGE_A, &LINEAGE_B, 2),
        recovery_clear(&LINEAGE_B, &LINEAGE_A, 2),
    ]
}

pub(super) fn vector_recovery_tx(clears: &[Vec<u8>], replacement_key: &[u8; 48]) -> Vec<u8> {
    let replacement = replacement_block(&LINEAGE_D, replacement_key);
    recovery_tx(
        &KEY_C,
        &LINEAGE_C,
        &KEY_C,
        1,
        4,
        &vector_recovery_rows(),
        &replacement,
        clears,
    )
}

pub(super) fn approval_tx(approver: &[u8; 48], proposal: &[u8], generation: u64) -> Vec<u8> {
    [
        approval_v2::TAG.to_vec(),
        sh_key(approver),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&ACCOUNT_STOP),
        e::b(approver),
        e::u(0),
        e::b(SHA384),
        e::b(proposal),
        e::u(generation),
        e::u(2),
        e::u(1),
    ]
    .concat()
}

#[derive(Clone, Debug)]
pub(super) struct ApprovalMeta {
    pub(super) proposal: Vec<u8>,
    pub(super) generation: u64,
}

#[derive(Clone, Debug)]
pub(super) struct StopIdentityItem {
    pub(super) subject: Vec<u8>,
    pub(super) leaf: Vec<u8>,
    pub(super) approval: Option<ApprovalMeta>,
    pub(super) recovery_authorization:
        Option<pqvcs_server_identity::recovery_authorization::RecoveryAuthorization>,
}

#[derive(Clone, Debug)]
pub(super) struct StopJournal {
    pub(super) events: Vec<Vec<u8>>,
    pub(super) items: Vec<Option<StopIdentityItem>>,
    pub(super) identity_leaves: Vec<Vec<u8>>,
    pub(super) next_seq: u64,
    pub(super) prev_header: Vec<u8>,
    pub(super) event_headers: Vec<Vec<u8>>,
    pub(super) rootdigest: Vec<u8>,
}

impl StopJournal {
    pub(super) fn new() -> Self {
        let genesis = genesis_event();
        let rootdigest = rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis)
            .expect("genesis rootdigest");
        let prev_header = header_digest(&genesis);
        Self {
            events: vec![genesis],
            items: vec![None],
            identity_leaves: Vec::new(),
            next_seq: 1,
            prev_header: prev_header.clone(),
            event_headers: vec![prev_header],
            rootdigest,
        }
    }

    pub(super) fn root(&self) -> Vec<u8> {
        merkle(
            &self
                .identity_leaves
                .iter()
                .map(Vec::as_slice)
                .collect::<Vec<_>>(),
        )
    }

    pub(super) fn add_identity(
        &mut self,
        subject: Vec<u8>,
        actor: &[u8; 48],
        approval: Option<ApprovalMeta>,
    ) {
        let seq = self.next_seq;
        let recovery_authorization = if subject.starts_with(identity_v2::TAG) {
            let tx = decode_recovery_subject(&subject);
            if tx.kind == pqvcs_server_identity::identity_v2::IdentityKind::Recover {
                let prior = self.replay().expect("exact prefix before recovery");
                let owner = tx
                    .recovery
                    .as_ref()
                    .expect("recovery suffix")
                    .credential_owner;
                let state = prior.recovery_state(&owner, 100 + seq);
                Some(
                    pqvcs_server_identity::recovery_authorization::RecoveryAuthorization::test_replay_witness(
                        &subject,
                        owner,
                        pqvcs_server_identity::recovery_authorization::RecoveryScope {
                            domain: DOMAIN,
                            journal: JLOG,
                            identity_log: ILOG,
                            policy_epoch: tx.epoch,
                            parent: self.prev_header.clone(),
                            prior_policy: RECOVERY_POLICY.to_vec(),
                        },
                        state,
                    ),
                )
            } else {
                None
            }
        } else {
            None
        };
        let leaf = format!("exact-stop-leaf-{seq}").into_bytes();
        let identity_size = self.identity_leaves.len() as u64;
        let identity_root = self.root();
        let event = [
            projection_prefix(1, seq, &self.prev_header),
            e::d(0x10),
            e::d(0x01),
            e::b(actor),
            e::b(&h(&subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&h(&leaf)),
            e::u(identity_size),
            e::b(&identity_root),
            e::b(&h(b"policy")),
            e::b(&h(b"decision")),
            e::b(&h(b"evidence")),
            e::b(&h(b"objects")),
            e::k(0x77),
            e::u(100 + seq),
        ]
        .concat();
        self.prev_header = header_digest(&event);
        self.event_headers.push(self.prev_header.clone());
        self.next_seq += 1;
        self.events.push(event);
        self.identity_leaves.push(leaf.clone());
        self.items.push(Some(StopIdentityItem {
            subject,
            leaf,
            approval,
            recovery_authorization,
        }));
    }

    pub(super) fn add_stop_disposition(
        &mut self,
        stop_subject: &[u8],
        cause_seq: u64,
        target: &[u8; 16],
        expected: u64,
    ) {
        let seq = self.next_seq;
        let stop_id = h(stop_subject);
        let cause_header = self.event_headers[cause_seq as usize].clone();
        let id = |digest: &[u8]| [e::b(SHA384), e::b(digest)].concat();
        let event = [
            projection_prefix(12, seq, &self.prev_header),
            e::d(0x10),
            e::b(&ACCOUNT_STOP),
            e::b(target),
            id(&stop_id),
            id(&cause_header),
            e::u(cause_seq),
            e::u(expected),
            e::u(1),
            e::u(cause_seq),
            id(&cause_header),
            id(&h(b"stop-policy")),
        ]
        .concat();
        self.prev_header = header_digest(&event);
        self.event_headers.push(self.prev_header.clone());
        self.next_seq += 1;
        self.events.push(event);
        self.items.push(None);
    }

    pub(super) fn install_stop(
        &mut self,
        subject: Vec<u8>,
        signer: &[u8; 48],
        target: &[u8; 16],
        expected: u64,
    ) {
        let cause_seq = self.next_seq;
        self.add_identity(subject.clone(), signer, None);
        self.add_stop_disposition(&subject, cause_seq, target, expected);
    }

    pub(super) fn inputs(&self) -> Vec<JournalEventInput<'_>> {
        self.events
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let identity_delta = if index == 0 {
                    None
                } else {
                    self.items[index].as_ref().map(|item| IdentityDelta {
                        leaf: Some(&item.leaf),
                        subject: Some(&item.subject),
                        approval_pin: item.approval.as_ref().map(|approval| ApprovalPin {
                            domain: DOMAIN,
                            identity_log: ILOG,
                            account: ACCOUNT_STOP,
                            proposal: (SHA384, &approval.proposal),
                            generation: approval.generation,
                            authorizers: &STOP_AUTHORIZERS,
                        }),
                        recovery_authorization: item.recovery_authorization.as_ref(),
                    })
                };
                JournalEventInput {
                    payload,
                    identity_delta,
                    action: None,
                }
            })
            .collect()
    }

    pub(super) fn replay(&self) -> Result<Prestate, ReplayFailure> {
        let enabled = profiles();
        let config = ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled: &enabled,
            genesis_rootdigest: Some(&self.rootdigest),
        };
        let inputs = self.inputs();
        replay_prefix(&config, &inputs, self.events.len() as u64, &digest, &key_id)
    }
}

pub(super) fn two_device_journal() -> StopJournal {
    let mut journal = StopJournal::new();
    journal.add_identity(enroll_a(), &KEY_A, None);
    let propose = add_b_propose();
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(add_b_apply(&proposal_id), &KEY_A, None);
    journal
}

pub(super) fn install_added_device(journal: &mut StopJournal, lineage: &[u8; 16], key: &[u8; 48]) {
    let propose = add_device_tx(&KEY_A, lineage, key, 1, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(
        add_device_tx(&KEY_A, lineage, key, 2, &proposal_id),
        &KEY_A,
        None,
    );
}

pub(super) fn three_device_journal() -> StopJournal {
    let mut journal = two_device_journal();
    install_added_device(&mut journal, &LINEAGE_C, &KEY_C);
    journal
}

pub(super) fn recovery_vector_journal() -> StopJournal {
    let mut journal = three_device_journal();
    for counter in 0..4 {
        journal.add_identity(counter_recovery_tx(counter), &KEY_C, None);
    }
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    journal
}

pub(super) fn stopped_b_journal() -> StopJournal {
    let mut journal = two_device_journal();
    let before = journal.replay().expect("two active devices");
    let delegation = ActionEvidence {
        delegator: Some(KEY_B),
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    before
        .authorize_action(&KEY_A, &delegation)
        .expect("B has delegate power before the stop");
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal
}

pub(super) fn restore_stopped_b(journal: &mut StopJournal) {
    let propose = restore_b(true, 2, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let approval = approval_tx(&KEY_A, &proposal_id, 2);
    journal.add_identity(
        approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 2,
        }),
    );
    journal.add_identity(restore_b(false, 2, &proposal_id), &KEY_A, None);
}

// Feature: m4-server-core, Property AT-15: recovery application.
//
// These cases drive the public journal replay API. The one atomicity assertion
// additionally compares the private reducer state before and after a direct
// refused application, because a failed public replay intentionally returns no
// post-error pre-state.

pub(super) fn decode_recovery_subject(
    subject: &[u8],
) -> pqvcs_server_identity::identity_v2::IdentityV2 {
    let enabled = profiles();
    let pin = pqvcs_server_identity::identity_v2::IdentityPin {
        domain: DOMAIN,
        identity_log: ILOG,
        expected_generation: None,
    };
    pqvcs_server_identity::identity_v2::decode(subject, &enabled, &pin)
        .expect("recovery fixture decodes")
}

pub(super) fn last_position(journal: &StopJournal) -> u64 {
    journal.next_seq.saturating_sub(1)
}

pub(super) fn aws_lc_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        b"sha384" => Some(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes)
                .as_ref()
                .to_vec(),
        ),
        b"sha512" => Some(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, bytes)
                .as_ref()
                .to_vec(),
        ),
        _ => None,
    }
}

pub(super) struct ScaleJournal {
    pub(super) rootdigest: Vec<u8>,
    pub(super) events: Vec<Vec<u8>>,
    pub(super) subjects: Vec<Vec<u8>>,
    pub(super) leaves: Vec<Vec<u8>>,
    pub(super) final_identity_root: Vec<u8>,
}

pub(super) fn enroll_subject_for(index: u64) -> ([u8; 48], Vec<u8>) {
    let mut account = [0u8; 16];
    account[..8].copy_from_slice(&index.to_be_bytes());
    account[8..].copy_from_slice(&0xac_u64.to_be_bytes());
    let mut lineage = [0u8; 16];
    lineage[..8].copy_from_slice(&index.to_be_bytes());
    lineage[8..].copy_from_slice(&0x11_u64.to_be_bytes());
    let mut key = [0u8; 48];
    key[..8].copy_from_slice(&index.to_be_bytes());
    key[8] = 0x0a;
    let subject = [
        identity_v2::TAG.to_vec(),
        e::sh_strict(0x0a),
        e::d(0xd0),
        e::d(0x1d),
        e::b(&account),
        e::b(&lineage),
        e::u(0),
        e::u(1),
        e::u(2),
        e::u(0),
        e::b(&key),
        typed(&key),
        e::u(1),
        e::u(PURPOSE_LAND | PURPOSE_IDENTITY),
        e::u(900_000),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat();
    (key, subject)
}

pub(super) fn build_scale_journal<D: NativeDigest + ?Sized>(
    count: usize,
    digester: &D,
) -> ScaleJournal {
    let hash_bytes = |bytes: &[u8]| digester.digest(SHA384, bytes).expect("sha384 digest");
    let genesis = genesis_event();
    let rootdigest =
        rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis).expect("genesis rootdigest");
    let mut prev_header = hash_bytes(&genesis[..113]);
    let mut events = Vec::with_capacity(count + 1);
    let mut subjects = Vec::with_capacity(count);
    let mut leaves = Vec::with_capacity(count);
    events.push(genesis);

    let mut frontier = IdentityMerkleFrontier::default();
    let mut identity_root = hash_bytes(b"");

    for index in 0..count {
        let seq = (index + 1) as u64;
        let identity_size = index as u64;
        let (key, subject) = enroll_subject_for(seq);
        let leaf = format!("scale-identity-leaf-{seq}").into_bytes();
        let event = [
            projection_prefix(1, seq, &prev_header),
            e::d(0x10),
            e::d(0x01),
            e::b(&key),
            e::b(&hash_bytes(&subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&hash_bytes(&leaf)),
            e::u(identity_size),
            e::b(&identity_root),
            e::b(&hash_bytes(b"policy")),
            e::b(&hash_bytes(b"decision")),
            e::b(&hash_bytes(b"evidence")),
            e::b(&hash_bytes(b"objects")),
            e::k(0x77),
            e::u(100 + seq),
        ]
        .concat();
        prev_header = hash_bytes(&event[..113]);
        events.push(event);
        subjects.push(subject);

        frontier
            .push(digester, SHA384, &leaf, seq)
            .expect("frontier push");
        identity_root = frontier.root(digester, SHA384, seq).expect("frontier root");
        leaves.push(leaf);
    }

    ScaleJournal {
        rootdigest,
        events,
        subjects,
        leaves,
        final_identity_root: identity_root,
    }
}

impl ScaleJournal {
    pub(super) fn inputs(&self) -> Vec<JournalEventInput<'_>> {
        let mut out = Vec::with_capacity(self.events.len());
        out.push(JournalEventInput {
            payload: &self.events[0],
            identity_delta: None,
            action: None,
        });
        for i in 0..self.subjects.len() {
            out.push(JournalEventInput {
                payload: &self.events[i + 1],
                identity_delta: Some(IdentityDelta {
                    leaf: Some(&self.leaves[i]),
                    subject: Some(&self.subjects[i]),
                    approval_pin: None,
                    recovery_authorization: None,
                }),
                action: None,
            });
        }
        out
    }

    pub(super) fn config<'a>(&'a self, enabled: &'a ProfileSet) -> ReplayConfig<'a> {
        ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled,
            genesis_rootdigest: Some(&self.rootdigest),
        }
    }
}

pub(super) struct CountingDigest<D> {
    pub(super) inner: D,
    pub(super) calls: std::sync::atomic::AtomicUsize,
}

impl<D> CountingDigest<D> {
    pub(super) fn new(inner: D) -> Self {
        Self {
            inner,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn reset(&self) {
        self.calls.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

impl<D: NativeDigest> NativeDigest for CountingDigest<D> {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.digest(algorithm, bytes)
    }
}

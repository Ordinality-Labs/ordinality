// Feature: m4-server-core, AT-02/AT-18: publication suffix roles and named notes
use super::*;
use crate::native_role_paths::NativeHeadRole;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::wire::{ALG_STRICT, PROFILE_STRICT_ID};
use pqvcs_server_identity::certificate_lifecycle::LifecycleError;
use pqvcs_wire::capsule;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn unbound_capsule_binding() -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0; 48],
    }
}
#[derive(Debug)]
struct Native;
impl NativeHasher for Native {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        match alg {
            HashAlg::Sha384 => Some(sha384(bytes)),
            HashAlg::Sha512 => None,
        }
    }
}

#[derive(Debug)]
struct Usage;
impl CheckpointUsageVerifier for Usage {
    fn verify_usage_at(
        &self,
        _checkpoint: &CheckpointV2,
        _repo: Option<[u8; 16]>,
        _position: u64,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }
}

#[derive(Debug)]
struct Signatures;
impl NativeHeadSignatureVerifier for Signatures {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        (algorithm == ALG_STRICT).then_some(signature == b"valid-signature")
    }
}

fn b(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn n(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

fn u64be(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn id384(out: &mut Vec<u8>, digest_bytes: &[u8]) {
    b(out, b"sha384");
    b(out, digest_bytes);
}

fn strict_header(out: &mut Vec<u8>) {
    b(out, PROFILE_STRICT_ID);
    b(out, ALG_STRICT);
    n(out, 1);
    b(out, &[7u8; 48]);
}

fn signed_checkpoint(payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    b(&mut out, payload);
    b(&mut out, ALG_STRICT);
    b(&mut out, signature);
    out
}

fn leaf_hash32(payload: &[u8]) -> [u8; 32] {
    let mut input = vec![0u8];
    input.extend_from_slice(payload);
    sha256(&input)
}

fn node_hash32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = vec![1u8];
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    sha256(&input)
}

fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn mth32(leaves: &[[u8; 32]], start: usize, len: usize) -> [u8; 32] {
    assert!(len > 0);
    if len == 1 {
        return leaves[start];
    }
    let k = split_point(len);
    node_hash32(&mth32(leaves, start, k), &mth32(leaves, start + k, len - k))
}

fn inclusion_rec(
    leaves: &[[u8; 32]],
    index: usize,
    start: usize,
    len: usize,
    out: &mut Vec<[u8; 32]>,
) {
    if len <= 1 {
        return;
    }
    let k = split_point(len);
    if index < k {
        inclusion_rec(leaves, index, start, k, out);
        out.push(mth32(leaves, start + k, len - k));
    } else {
        inclusion_rec(leaves, index - k, start + k, len - k, out);
        out.push(mth32(leaves, start, k));
    }
}

fn inclusion32(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    inclusion_rec(leaves, index, 0, leaves.len(), &mut out);
    out
}

fn consistency_subproof(
    leaves: &[[u8; 32]],
    m: usize,
    start: usize,
    len: usize,
    complete: bool,
    out: &mut Vec<[u8; 32]>,
) {
    if m == len {
        if !complete {
            out.push(mth32(leaves, start, len));
        }
        return;
    }
    let k = split_point(len);
    if m <= k {
        consistency_subproof(leaves, m, start, k, complete, out);
        out.push(mth32(leaves, start + k, len - k));
    } else {
        consistency_subproof(leaves, m - k, start + k, len - k, false, out);
        out.push(mth32(leaves, start, k));
    }
}

fn consistency32(leaves: &[[u8; 32]], old_size: usize, new_size: usize) -> Vec<[u8; 32]> {
    if old_size == new_size {
        return Vec::new();
    }
    let mut out = Vec::new();
    consistency_subproof(leaves, old_size, 0, new_size, true, &mut out);
    out
}

fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}

fn note(origin: &[u8], size: u64, root: [u8; 32]) -> ParsedPublicationNote {
    let mut text = Vec::new();
    text.extend_from_slice(origin);
    text.push(b'\n');
    text.extend_from_slice(size.to_string().as_bytes());
    text.push(b'\n');
    text.extend_from_slice(&base64_encode(&root));
    text.push(b'\n');
    ParsedPublicationNote {
        digest32: sha256(&text),
        note_text: text,
        origin: origin.to_vec(),
        tree_size: size,
        root,
        extensions: Vec::new(),
        signature_count: 1,
    }
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_payload(
    domain: [u8; 16],
    log: [u8; 16],
    kind: CheckpointKind,
    position: u64,
    serial: u64,
    root_fill: u8,
    anchor: Option<(&[u8], u64)>,
    origin: &[u8],
) -> Vec<u8> {
    let mut out = checkpoint_v2::TAG.to_vec();
    strict_header(&mut out);
    b(&mut out, &domain);
    b(&mut out, &log);
    let kind_code = match kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    };
    u64be(&mut out, kind_code);
    b(&mut out, PROFILE_STRICT_ID);
    b(&mut out, b"sha384");
    b(&mut out, &[9u8; 48]);
    u64be(&mut out, 0);
    u64be(&mut out, 1);
    let native_root = if kind == CheckpointKind::Identity {
        [0x44u8; 48]
    } else {
        [root_fill; 48]
    };
    id384(&mut out, &native_root);
    u64be(&mut out, 1);
    id384(&mut out, &[0x33u8; 48]);
    u64be(&mut out, 1);
    id384(&mut out, &[0x44u8; 48]);
    u64be(&mut out, serial);
    u64be(&mut out, position);
    b(&mut out, origin);
    match anchor {
        Some((anchor_payload, anchor_index)) => {
            u64be(&mut out, anchor_index);
            b(&mut out, &sha384(anchor_payload));
        }
        None => {
            u64be(&mut out, 0);
            b(&mut out, &[]);
        }
    }
    u64be(&mut out, 1_000 + serial);
    u64be(&mut out, 999 + serial);
    out
}

fn leaf_item(position: u64, payload: &[u8]) -> Vec<u8> {
    PublicationLeafItem {
        position,
        signed_checkpoint: signed_checkpoint(payload, b"valid-signature"),
        checkpoint_payload: payload.to_vec(),
        signature_algorithm: ALG_STRICT.to_vec(),
        signature: b"valid-signature".to_vec(),
    }
    .encode()
    .unwrap()
}

fn proof_leaf_in_tree(
    origin: &[u8],
    pub_log: [u8; 16],
    leaves: &[[u8; 32]],
    index: usize,
    size: usize,
    note_digest: [u8; 32],
) -> Vec<u8> {
    assert!(index < size);
    assert!(size <= leaves.len());
    PublicationProofItem {
        role: PublicationProofRole::Leaf,
        origin: origin.to_vec(),
        publication_log: pub_log,
        old_note_digest: Vec::new(),
        new_note_digest: note_digest,
        proof: PublicationProofBody::Inclusion(PublicationPath {
            log: pub_log,
            index: index as u64,
            size: size as u64,
            siblings: inclusion32(&leaves[..size], index),
        }),
    }
    .encode()
    .unwrap()
}

fn proof_leaf(
    origin: &[u8],
    pub_log: [u8; 16],
    leaves: &[[u8; 32]],
    index: usize,
    note_digest: [u8; 32],
) -> Vec<u8> {
    proof_leaf_in_tree(origin, pub_log, leaves, index, leaves.len(), note_digest)
}

fn proof_extension(
    origin: &[u8],
    pub_log: [u8; 16],
    leaves: &[[u8; 32]],
    old_size: usize,
    old_digest: [u8; 32],
    new_digest: [u8; 32],
) -> Vec<u8> {
    PublicationProofItem {
        role: PublicationProofRole::Extension,
        origin: origin.to_vec(),
        publication_log: pub_log,
        old_note_digest: old_digest.to_vec(),
        new_note_digest: new_digest,
        proof: PublicationProofBody::Extension(PublicationConsistency {
            log: pub_log,
            old_size: old_size as u64,
            new_size: leaves.len() as u64,
            nodes: consistency32(leaves, old_size, leaves.len()),
        }),
    }
    .encode()
    .unwrap()
}

fn section_bytes(kind: u64, items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    n(&mut body, items.len());
    for item in items {
        b(&mut body, item);
    }
    let mut out = Vec::new();
    u64be(&mut out, kind);
    b(&mut out, &body);
    out
}

fn capsule_bytes(domain: [u8; 16], repo: [u8; 16], s9: &[Vec<u8>], s10: &[Vec<u8>]) -> Vec<u8> {
    let mut manifest = Vec::new();
    u64be(&mut manifest, 2);
    b(&mut manifest, &domain);
    b(&mut manifest, &repo);
    id384(&mut manifest, &[0x61u8; 48]);
    id384(&mut manifest, &[0x62u8; 48]);
    u64be(&mut manifest, 1);
    u64be(&mut manifest, 1);
    n(&mut manifest, 0);
    n(&mut manifest, 0);

    let mut out = capsule::TAG.to_vec();
    u64be(&mut out, capsule::KIND_PROVENANCE_RECEIPT);
    b(&mut out, &manifest);
    b(&mut out, &sha384(&manifest));
    n(&mut out, 12);
    for kind in 1..=12u64 {
        let items = match kind {
            9 => s9,
            10 => s10,
            _ => &[],
        };
        out.extend_from_slice(&section_bytes(kind, items));
    }
    out
}

struct Fixture {
    domain: [u8; 16],
    repo: [u8; 16],
    identity_log: [u8; 16],
    journal_log: [u8; 16],
    artifact_log: [u8; 16],
    other_artifact_log: [u8; 16],
    pub_log: [u8; 16],
    origin: Vec<u8>,
    payloads: Vec<Vec<u8>>,
    leaves32: Vec<[u8; 32]>,
    covering: ParsedPublicationNote,
    prior: Option<ParsedPublicationNote>,
}

fn build_sequence_fixture(
    specs: &[([u8; 16], CheckpointKind, u64, u8)],
    prior_size: Option<usize>,
) -> Fixture {
    let domain = [1u8; 16];
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let other_artifact_log = [7u8; 16];
    let pub_log = [5u8; 16];
    let origin = b"test-publication-origin".to_vec();
    let repo = [6u8; 16];

    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for (position, (log, kind, serial, root_fill)) in specs.iter().copied().enumerate() {
        let anchor_payload = if kind == CheckpointKind::Identity {
            None
        } else {
            assert!(position > 0);
            assert_eq!(specs[position - 1].1, CheckpointKind::Identity);
            Some(payloads[position - 1].clone())
        };
        let anchor = anchor_payload
            .as_deref()
            .map(|payload| (payload, position.saturating_sub(1) as u64));
        payloads.push(checkpoint_payload(
            domain,
            log,
            kind,
            position as u64,
            serial,
            root_fill,
            anchor,
            &origin,
        ));
    }
    let leaves32: Vec<[u8; 32]> = payloads
        .iter()
        .map(|payload| leaf_hash32(payload))
        .collect();
    let root = mth32(&leaves32, 0, leaves32.len());
    let covering = note(&origin, leaves32.len() as u64, root);
    let prior = prior_size.map(|size| {
        assert!(size > 0);
        assert!(size < leaves32.len());
        note(&origin, size as u64, mth32(&leaves32, 0, size))
    });
    Fixture {
        domain,
        repo,
        identity_log,
        journal_log,
        artifact_log,
        other_artifact_log,
        pub_log,
        origin,
        payloads,
        leaves32,
        covering,
        prior,
    }
}

fn build_fixture(warm: bool) -> Fixture {
    let domain = [1u8; 16];
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let other_artifact_log = [7u8; 16];
    let pub_log = [5u8; 16];
    let origin = b"test-publication-origin".to_vec();
    let repo = [6u8; 16];

    let mut positions = Vec::new();
    if warm {
        let w0 = checkpoint_payload(
            domain,
            identity_log,
            CheckpointKind::Identity,
            0,
            1,
            0x44,
            None,
            &origin,
        );
        let j0 = checkpoint_payload(
            domain,
            journal_log,
            CheckpointKind::AuthorityJournal,
            1,
            2,
            0x51,
            Some((&w0, 0)),
            &origin,
        );
        positions.push((0, w0));
        positions.push((1, j0));
    }
    let first = if warm { 2 } else { 0 };
    let w1_pos = first;
    let j_pos = first + 1;
    let w2_pos = first + 2;
    let a_pos = first + 3;
    let w1 = checkpoint_payload(
        domain,
        identity_log,
        CheckpointKind::Identity,
        w1_pos,
        3,
        0x44,
        None,
        &origin,
    );
    let j = checkpoint_payload(
        domain,
        journal_log,
        CheckpointKind::AuthorityJournal,
        j_pos,
        4,
        0x51,
        Some((&w1, w1_pos)),
        &origin,
    );
    let w2 = checkpoint_payload(
        domain,
        identity_log,
        CheckpointKind::Identity,
        w2_pos,
        5,
        0x44,
        None,
        &origin,
    );
    let a = checkpoint_payload(
        domain,
        artifact_log,
        CheckpointKind::Artifact,
        a_pos,
        6,
        0x53,
        Some((&w2, w2_pos)),
        &origin,
    );
    positions.push((w1_pos, w1));
    positions.push((j_pos, j));
    positions.push((w2_pos, w2));
    positions.push((a_pos, a));
    positions.sort_by_key(|(position, _)| *position);
    let payloads: Vec<Vec<u8>> = positions.into_iter().map(|(_, payload)| payload).collect();
    let leaves32: Vec<[u8; 32]> = payloads
        .iter()
        .map(|payload| leaf_hash32(payload))
        .collect();
    let root = mth32(&leaves32, 0, leaves32.len());
    let covering = note(&origin, leaves32.len() as u64, root);
    let prior = warm.then(|| {
        let old_root = mth32(&leaves32, 0, 2);
        note(&origin, 2, old_root)
    });
    Fixture {
        domain,
        repo,
        identity_log,
        journal_log,
        artifact_log,
        other_artifact_log,
        pub_log,
        origin,
        payloads,
        leaves32,
        covering,
        prior,
    }
}

fn pin(fixture: &Fixture) -> PinFile {
    PinFile {
        domain: fixture.domain,
        genesis: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x11; 48],
        },
        root_profile: PROFILE_STRICT_ID.to_vec(),
        root_alg: ALG_STRICT.to_vec(),
        root_public: vec![0x12; 32],
        root_id: [0x13; 48],
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [0x14; 16],
        owner_typed_pk: vec![0x15; 32],
        recovery: [0x16; 48],
        policy: [0x17; 48],
        origin: fixture.origin.clone(),
        roster: [0x18; 48],
        publisher_note_key: b"publisher".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

fn roster(fixture: &Fixture) -> pqvcs_wire::signer_roster::Roster {
    pqvcs_wire::signer_roster::Roster {
        log: fixture.pub_log,
        origin: fixture.origin.clone(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![pqvcs_wire::signer_roster::Operator {
            id: [0x20; 16],
            note_keys: vec![b"operator".to_vec()],
            strict_pk: None,
            monitor_pk: vec![0x21; 32],
        }],
    }
}

fn verified_note(
    role: crate::note_time::PublicationNoteRole,
    note: ParsedPublicationNote,
) -> VerifiedPublicationNote {
    VerifiedPublicationNote {
        role,
        note,
        operators: [[0x20; 16]].into_iter().collect(),
        quorum: pqvcs_server_identity::verify::WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
    }
}

fn checkpoint_pin(fixture: &Fixture, log: [u8; 16], kind: CheckpointKind) -> CheckpointPin {
    CheckpointPin {
        domain: fixture.domain,
        log,
        kind,
    }
}

fn native_head(
    fixture: &Fixture,
    profiles: &ProfileSet,
    kind: CheckpointKind,
    role: NativeHeadRole,
    position: usize,
) -> crate::native_role_paths::VerifiedNativeHead {
    let payload = &fixture.payloads[position];
    let log = match kind {
        CheckpointKind::Identity => fixture.identity_log,
        CheckpointKind::AuthorityJournal => fixture.journal_log,
        CheckpointKind::Artifact => fixture.artifact_log,
        CheckpointKind::Repo => unreachable!(),
    };
    let pin = checkpoint_pin(fixture, log, kind);
    let checkpoint = checkpoint_v2::decode(payload, profiles, &pin).unwrap();
    crate::native_role_paths::VerifiedNativeHead {
        role,
        payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(payload),
        },
        checkpoint,
        signed_head: signed_checkpoint(payload, b"valid-signature"),
    }
}

fn verified_native(
    fixture: &Fixture,
    profiles: &ProfileSet,
    warm: bool,
) -> VerifiedNativeRolePaths {
    let base = if warm { 2 } else { 0 };
    VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: native_head(
            fixture,
            profiles,
            CheckpointKind::Identity,
            NativeHeadRole::JournalAnchor,
            base,
        ),
        journal_cover: native_head(
            fixture,
            profiles,
            CheckpointKind::AuthorityJournal,
            NativeHeadRole::JournalCover,
            base + 1,
        ),
        target_anchor: native_head(
            fixture,
            profiles,
            CheckpointKind::Identity,
            NativeHeadRole::TargetAnchor,
            base + 2,
        ),
        target_cover: native_head(
            fixture,
            profiles,
            CheckpointKind::Artifact,
            NativeHeadRole::TargetCover,
            base + 3,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    }
}

fn verified_notes(fixture: &Fixture) -> VerifiedNoteTime {
    VerifiedNoteTime {
        capsule_binding: unbound_capsule_binding(),
        roster: roster(fixture),
        covering_note: verified_note(
            crate::note_time::PublicationNoteRole::Covering,
            fixture.covering.clone(),
        ),
        prior_note: fixture
            .prior
            .clone()
            .map(|note| verified_note(crate::note_time::PublicationNoteRole::Prior, note)),
        transition_notes: Vec::new(),
        time_materials: Vec::new(),
        missing_time_refs: Vec::new(),
        witness_quorum: pqvcs_server_identity::verify::WitnessQuorumStatus::Met {
            required: 1,
            seen: 1,
        },
        freshness: pqvcs_server_identity::verify::FreshnessStatus::NotEvaluated,
        time_tier: pqvcs_server_identity::verify::TimeTier::Unknown,
    }
}

fn input_parts(fixture: &Fixture) -> (PinFile, Vec<AuthorizedPublicationLog>, VerifiedNoteTime) {
    let logs = vec![
        AuthorizedPublicationLog {
            pin: checkpoint_pin(fixture, fixture.identity_log, CheckpointKind::Identity),
            repo: None,
        },
        AuthorizedPublicationLog {
            pin: checkpoint_pin(
                fixture,
                fixture.journal_log,
                CheckpointKind::AuthorityJournal,
            ),
            repo: None,
        },
        AuthorizedPublicationLog {
            pin: checkpoint_pin(fixture, fixture.artifact_log, CheckpointKind::Artifact),
            repo: Some(fixture.repo),
        },
        AuthorizedPublicationLog {
            pin: checkpoint_pin(
                fixture,
                fixture.other_artifact_log,
                CheckpointKind::Artifact,
            ),
            repo: Some(fixture.repo),
        },
    ];
    (pin(fixture), logs, verified_notes(fixture))
}

fn prefix_native(fixture: &Fixture, profiles: &ProfileSet) -> VerifiedNativeRolePaths {
    let anchor = native_head(
        fixture,
        profiles,
        CheckpointKind::Identity,
        NativeHeadRole::JournalAnchor,
        0,
    );
    let cover = native_head(
        fixture,
        profiles,
        CheckpointKind::AuthorityJournal,
        NativeHeadRole::JournalCover,
        1,
    );
    VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: anchor.clone(),
        journal_cover: cover.clone(),
        target_anchor: anchor,
        target_cover: cover,
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    }
}

fn verify_prior_prefix(fixture: &Fixture) -> VerifiedPublicationRoles {
    let prior = fixture.prior.clone().unwrap();
    let prior_size = usize::try_from(prior.tree_size).unwrap();
    let s9: Vec<Vec<u8>> = (0..prior_size)
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let s10: Vec<Vec<u8>> = (0..prior_size)
        .map(|position| {
            proof_leaf_in_tree(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                prior_size,
                prior.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, _) = input_parts(fixture);
    let mut notes = verified_notes(fixture);
    notes.covering_note = verified_note(
        crate::note_time::PublicationNoteRole::Covering,
        prior.clone(),
    );
    notes.prior_note = None;
    let native = prefix_native(fixture, &profiles);
    let verified = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap();
    assert_eq!(verified.covering_note_digest, prior.digest32);
    verified
}

fn build_case(
    warm: bool,
) -> (
    Fixture,
    Vec<u8>,
    PinFile,
    Vec<AuthorizedPublicationLog>,
    VerifiedNoteTime,
    VerifiedNativeRolePaths,
) {
    let fixture = build_fixture(warm);
    let start = if warm { 2 } else { 0 };
    let s9: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let mut s10: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    if warm {
        let prior = fixture.prior.as_ref().unwrap();
        s10.push(proof_extension(
            &fixture.origin,
            fixture.pub_log,
            &fixture.leaves32,
            2,
            prior.digest32,
            fixture.covering.digest32,
        ));
    }
    let capsule_bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, notes) = input_parts(&fixture);
    let native = verified_native(&fixture, &profiles, warm);
    (fixture, capsule_bytes, pin, logs, notes, native)
}

fn verify_case_with_prior(
    capsule_bytes: &[u8],
    pin: &PinFile,
    logs: &[AuthorizedPublicationLog],
    notes: &VerifiedNoteTime,
    native: &VerifiedNativeRolePaths,
    prior_publication: Option<&VerifiedPublicationRoles>,
) -> Result<VerifiedPublicationRoles, PublicationRoleError> {
    let capsule = capsule::decode(capsule_bytes).unwrap();
    let profiles = ProfileSet::singleton(Profile::Strict);
    let input = PublicationRoleInput {
        capsule: &capsule,
        pin,
        profiles: &profiles,
        logs,
        hasher: &Native,
        usage: &Usage,
        signatures: &Signatures,
        native_heads: native,
        prior_publication,
        notes,
        additional_leaf_needs: &[],
        additional_extension_needs: &[],
    };
    verify_publication_roles(&input)
}

fn verify_case(
    capsule_bytes: &[u8],
    pin: &PinFile,
    logs: &[AuthorizedPublicationLog],
    notes: &VerifiedNoteTime,
    native: &VerifiedNativeRolePaths,
) -> Result<VerifiedPublicationRoles, PublicationRoleError> {
    verify_case_with_prior(capsule_bytes, pin, logs, notes, native, None)
}

#[test]
fn at02_at18_contiguous_origin_specific_publication_suffix_and_named_notes_verify() {
    let (fixture, bytes, pin, logs, notes, native) = build_case(false);
    let verified = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap();
    assert_eq!(verified.first_position, 0);
    assert_eq!(verified.covering_size, fixture.payloads.len() as u64);
    assert_eq!(verified.leaves.len(), fixture.payloads.len());
    assert_eq!(verified.dependent_pairs, 2);
    assert!(verified.prior_note_digest.is_none());
    assert_eq!(verified.leaf_proofs.len(), fixture.payloads.len());
    let expected_native_heads: BTreeSet<_> = [
        native.journal_anchor.payload_id.clone(),
        native.journal_cover.payload_id.clone(),
        native.target_anchor.payload_id.clone(),
        native.target_cover.payload_id.clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(verified.native_head_payloads, expected_native_heads);
}

#[test]
fn at18_warm_publication_pin_requires_exact_named_note_extension() {
    let (fixture, bytes, pin, logs, notes, native) = build_case(true);
    let prior_roles = verify_prior_prefix(&fixture);
    let verified =
        verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles)).unwrap();
    assert_eq!(verified.first_position, 2);
    assert_eq!(verified.leaves.len(), 4);
    assert_eq!(
        verified.prior_note_digest,
        fixture.prior.as_ref().map(|note| note.digest32)
    );
    assert_eq!(verified.extension_proofs.len(), 1);
}

#[test]
fn at18_warm_extension_without_prior_publication_census_is_incomplete() {
    let (_fixture, bytes, pin, logs, notes, native) = build_case(true);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::Incomplete, "priorPublication")
    );
}

#[test]
fn at18_warm_boundary_dependent_pairs_with_exact_prior_identity_anchor() {
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let specs = [
        (identity_log, CheckpointKind::Identity, 1, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 2, 0x51),
        (identity_log, CheckpointKind::Identity, 3, 0x44),
        (artifact_log, CheckpointKind::Artifact, 4, 0x53),
        (identity_log, CheckpointKind::Identity, 5, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 6, 0x51),
    ];
    let fixture = build_sequence_fixture(&specs, Some(3));
    let start = 3usize;
    let s9: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_leaf_in_tree(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        2,
        3,
        prior.digest32,
    ));
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        3,
        prior.digest32,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, notes) = input_parts(&fixture);
    let native = VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::JournalAnchor,
            4,
        ),
        journal_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::AuthorityJournal,
            NativeHeadRole::JournalCover,
            5,
        ),
        target_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::TargetAnchor,
            2,
        ),
        target_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Artifact,
            NativeHeadRole::TargetCover,
            3,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    };
    let prior_roles = verify_prior_prefix(&fixture);
    let verified =
        verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles)).unwrap();
    assert_eq!(verified.first_position, 3);
    assert_eq!(verified.dependent_pairs, 2);
    assert!(verified.leaf_proofs.contains(&(2, prior.digest32)));
}

#[test]
fn at18_warm_extension_rejects_regressed_previously_published_log() {
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let other_artifact_log = [7u8; 16];
    let specs = [
        (identity_log, CheckpointKind::Identity, 1, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 2, 0x51),
        (identity_log, CheckpointKind::Identity, 3, 0x44),
        (other_artifact_log, CheckpointKind::Artifact, 10, 0x53),
        (identity_log, CheckpointKind::Identity, 5, 0x44),
        (other_artifact_log, CheckpointKind::Artifact, 5, 0x53),
        (identity_log, CheckpointKind::Identity, 7, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 8, 0x51),
        (identity_log, CheckpointKind::Identity, 9, 0x44),
        (artifact_log, CheckpointKind::Artifact, 10, 0x54),
    ];
    let fixture = build_sequence_fixture(&specs, Some(4));
    let start = 4usize;
    let s9: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        4,
        prior.digest32,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, notes) = input_parts(&fixture);
    let native = VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::JournalAnchor,
            6,
        ),
        journal_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::AuthorityJournal,
            NativeHeadRole::JournalCover,
            7,
        ),
        target_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::TargetAnchor,
            8,
        ),
        target_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Artifact,
            NativeHeadRole::TargetCover,
            9,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    };
    let prior_roles = verify_prior_prefix(&fixture);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (
            PublicationRoleErrorKind::MonotonicityViolation,
            "heartbeatSerial"
        )
    );
}

#[test]
fn at18_same_leaf_at_wrong_position_fails() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let mut s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    s9[2] = PublicationLeafItem {
        position: 2,
        signed_checkpoint: signed_checkpoint(&fixture.payloads[3], b"valid-signature"),
        checkpoint_payload: fixture.payloads[3].clone(),
        signature_algorithm: ALG_STRICT.to_vec(),
        signature: b"valid-signature".to_vec(),
    }
    .encode()
    .unwrap();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(err.kind, PublicationRoleErrorKind::ScopeMismatch);
    assert_eq!(err.field, "publicationPosition");
}

#[test]
fn at02_gap_in_contiguous_publication_suffix_is_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = [0, 1, 3]
        .into_iter()
        .map(|position| leaf_item(position, &fixture.payloads[position as usize]))
        .collect();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(err.kind, PublicationRoleErrorKind::Incomplete);
}

#[test]
fn at18_cross_origin_named_proof_is_rejected() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10[0] = proof_leaf(
        b"other-origin",
        fixture.pub_log,
        &fixture.leaves32,
        0,
        fixture.covering.digest32,
    );
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "origin")
    );
}

#[test]
fn at18_valid_path_under_an_unnamed_note_is_rejected() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10[1] = proof_leaf(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        1,
        [0xee; 32],
    );
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "newNoteBodyDigest")
    );
}

#[test]
fn at02_unused_publication_proof_is_invalid_not_consumed() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(s10[0].clone());
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "unusedProof")
    );
}

#[test]
fn at18_unrequested_proof_for_unsourced_position_is_invalid_not_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(true);
    let prior_roles = verify_prior_prefix(&fixture);
    let s9: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        2,
        prior.digest32,
        fixture.covering.digest32,
    ));
    s10.push(proof_leaf(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        0,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "unusedProof")
    );
}

#[test]
fn at18_inclusion_path_rejects_sibling_after_root() {
    let leaf = leaf_hash32(b"single-leaf");
    let extra = [0x77u8; 32];
    let overlong_root = node_hash32(&extra, &leaf);
    let err = verify_inclusion_math(leaf, 0, 1, &[extra], &overlong_root).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "path.sibling")
    );
}

#[test]
fn at18_valid_unbalanced_inclusion_path_still_verifies() {
    let payloads: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
    let leaves: Vec<[u8; 32]> = payloads
        .iter()
        .map(|payload| leaf_hash32(payload))
        .collect();
    let root = mth32(&leaves, 0, leaves.len());
    let proof = inclusion32(&leaves, 2);
    verify_inclusion_math(leaves[2], 2, leaves.len() as u64, &proof, &root).unwrap();
}

#[test]
fn at18_wrong_checkpoint_signature_never_advances_publication_suffix() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let mut s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    s9[0] = PublicationLeafItem {
        position: 0,
        signed_checkpoint: signed_checkpoint(&fixture.payloads[0], b"wrong-signature"),
        checkpoint_payload: fixture.payloads[0].clone(),
        signature_algorithm: ALG_STRICT.to_vec(),
        signature: b"wrong-signature".to_vec(),
    }
    .encode()
    .unwrap();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "signedHead.sig")
    );
}

#[test]
fn at18_missing_prior_to_covering_extension_is_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(true);
    let s9: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let s10: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let prior_roles = verify_prior_prefix(&fixture);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::Incomplete, "extensionProof")
    );
}

#[test]
fn at02_cross_domain_authorized_log_pin_is_rejected() {
    let (_fixture, bytes, pin, mut logs, notes, native) = build_case(false);
    logs[0].pin.domain = [0xee; 16];
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "domain")
    );
}

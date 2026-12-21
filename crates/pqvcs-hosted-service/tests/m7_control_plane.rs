//! M7-2.1 control-plane persistence and transport integration tests.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedResponse,
    HostedScope as WireScope, HostedTransport, OperatorClient, OperatorTransport, PeerCredential,
    PeerRole, ServiceConfig, ServiceHandler, ServiceListener, TransportError,
};
use pqvcs_hosted_service::{payload, ControlPlaneService};
use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_core::change_proof::{
    canonical_policy_digest, decode as proof_decode, encode as proof_encode, evaluate, sha384,
    PccValue, ProofVerdict, RecordKind,
};
use pqvcs_server_core::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{HostedCaller, HostedOperation};
use pqvcs_server_core::rec_codec::Reader;
use pqvcs_server_core::storage::FenceToken;

#[path = "support/real_proof.rs"]
mod real_proof;

const PROOF: &[u8] = include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type PendingFile = ([u8; 48], u8, Vec<u8>);

struct FileStore {
    path: PathBuf,
}
impl FileStore {
    fn new(path: PathBuf) -> Self {
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn state(&self) -> PathBuf {
        self.path.join("state")
    }
    fn journal_dir(&self) -> PathBuf {
        self.path.join("journal")
    }
    fn load_journal_files(&self) -> Result<Vec<JournalEntry>, StorageFailure> {
        let dir = self.journal_dir();
        let Ok(read_dir) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(|_| unavailable())?;
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            if text.ends_with(".tmp") {
                continue;
            }
            let sequence = text.parse::<u64>().map_err(|_| StorageFailure::Corrupted)?;
            let payload = fs::read(entry.path()).map_err(|_| unavailable())?;
            entries.push(JournalEntry { sequence, payload });
        }
        entries.sort_by_key(|entry| entry.sequence);
        Ok(entries)
    }
    fn load_file(&self) -> Option<(u64, u64, Vec<u8>)> {
        let bytes = fs::read(self.state()).ok()?;
        let mut r = Reader::new(&bytes);
        let revision = r.u64().unwrap();
        let fence = r.u64().unwrap();
        let state = r.b().unwrap().bytes.to_vec();
        Some((revision, fence, state))
    }
    fn pending_path(&self, operation: &[u8], request_id: &[u8]) -> PathBuf {
        let mut preimage = operation.len().to_be_bytes().to_vec();
        preimage.extend_from_slice(operation);
        preimage.extend_from_slice(&request_id.len().to_be_bytes());
        preimage.extend_from_slice(request_id);
        let digest = sha384(&preimage);
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        self.path.join(format!("pending-{hex}"))
    }
    fn write_pending(
        &self,
        path: &Path,
        digest: &[u8; 48],
        status: u8,
        result: &[u8],
    ) -> Result<(), StorageFailure> {
        let mut bytes = digest.to_vec();
        bytes.push(status);
        bytes.extend_from_slice(&(result.len() as u64).to_be_bytes());
        bytes.extend_from_slice(result);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, bytes).map_err(|_| unavailable())?;
        fs::rename(&tmp, path).map_err(|_| unavailable())
    }
    fn read_pending(&self, path: &Path) -> Result<Option<PendingFile>, StorageFailure> {
        let Ok(bytes) = fs::read(path) else {
            return Ok(None);
        };
        if bytes.len() < 57 {
            return Err(StorageFailure::Corrupted);
        }
        let digest: [u8; 48] = bytes[..48]
            .try_into()
            .map_err(|_| StorageFailure::Corrupted)?;
        let status = bytes[48];
        let len = u64::from_be_bytes(
            bytes[49..57]
                .try_into()
                .map_err(|_| StorageFailure::Corrupted)?,
        ) as usize;
        if bytes.len() != 57 + len {
            return Err(StorageFailure::Corrupted);
        }
        Ok(Some((digest, status, bytes[57..].to_vec())))
    }
}
impl HostedStateStore for FileStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self
            .load_file()
            .map(|(revision, fence, bytes)| StateSnapshot {
                bytes,
                revision,
                fence: FenceToken::new(fence),
            }))
    }
    fn commit(
        &mut self,
        _subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let current = self.load_file();
        let actual_revision = current.as_ref().map_or(0, |x| x.0);
        let actual_fence = current.as_ref().map_or(0, |x| x.1);
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut bytes = revision.to_be_bytes().to_vec();
        bytes.extend_from_slice(&next_fence.get().to_be_bytes());
        bytes.extend_from_slice(&(state.len() as u32).to_be_bytes());
        bytes.extend_from_slice(state);
        let tmp = self.path.join("state.tmp");
        fs::write(&tmp, &bytes).map_err(|_| unavailable())?;
        fs::rename(&tmp, self.state()).map_err(|_| unavailable())?;
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }
    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let head = self.load(subject)?;
        let entries = self.load_journal_files()?;
        let Some(head) = head else {
            return if entries.is_empty() {
                Ok(None)
            } else {
                Err(StorageFailure::Corrupted)
            };
        };
        Ok(Some(JournalSnapshot { head, entries }))
    }
    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let commit = self.commit(
            subject,
            expected_revision,
            expected_fence,
            next_fence,
            head,
            audit,
            outbox,
        )?;
        let dir = self.journal_dir();
        fs::create_dir_all(&dir).map_err(|_| unavailable())?;
        let target = dir.join(format!("{:020}", commit.revision));
        let tmp = dir.join(format!("{:020}.tmp", commit.revision));
        fs::write(&tmp, event).map_err(|_| unavailable())?;
        fs::rename(&tmp, &target).map_err(|_| unavailable())?;
        Ok(commit)
    }
    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _subject: &[u8],
        digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let path = self.pending_path(operation, request_id);
        if let Some((existing, _, _)) = self.read_pending(&path)? {
            return if existing == digest {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        self.write_pending(&path, &digest, 0, &[])
    }
    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let path = self.pending_path(operation, request_id);
        let Some((existing, _, _)) = self.read_pending(&path)? else {
            return Err(StorageFailure::NotFound);
        };
        if existing != digest {
            return Err(StorageFailure::Corrupted);
        }
        self.write_pending(&path, &digest, 1, result)
    }
    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let Some((request_digest, status, result)) =
            self.read_pending(&self.pending_path(operation, request_id))?
        else {
            return Ok(PendingResolution::Absent);
        };
        Ok(if status == 1 {
            PendingResolution::Completed {
                request_digest,
                result,
            }
        } else {
            PendingResolution::Pending { request_digest }
        })
    }
}

fn scope() -> HostedScope {
    scope_for_proof(PROOF)
}

fn scope_for_proof(proof_bytes: &[u8]) -> HostedScope {
    let envelope = proof_decode(proof_bytes).unwrap();
    let header = envelope.record(RecordKind::Header).unwrap();
    let repository = envelope.record(RecordKind::Repository).unwrap();
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            repository.bytes(2).unwrap().try_into().unwrap(),
            header.uint(4).unwrap(),
            header.bytes(5).unwrap().to_vec(),
            header.bytes(6).unwrap().to_vec(),
        )
        .unwrap(),
        repository.bytes(3).unwrap().try_into().unwrap(),
        repository.bytes(4).unwrap().try_into().unwrap(),
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}
fn wire(scope: &HostedScope) -> WireScope {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap()
}
fn preview(key: &KeyPair, scope: &HostedScope) -> EnrollmentPreview {
    let transfers = TransferChoices::none()
        .with(TransferKind::PolicyDistribution)
        .with(TransferKind::ReviewSharing);
    EnrollmentPreview::new(
        scope.clone(),
        *key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        transfers,
        BTreeSet::from([
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        [5; 48],
    )
    .unwrap()
}

struct SharedControlPlane(Arc<ControlPlaneService<FileStore>>);

impl ServiceHandler for SharedControlPlane {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.0.handle(role, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.0.handle_authenticated(role, identity, request)
    }
}

struct Server {
    addr: std::net::SocketAddr,
    service: Arc<ControlPlaneService<FileStore>>,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<Result<(), pqvcs_hosted_net::TransportError>>>,
}
impl Server {
    fn stop(mut self) {
        self.cancel.cancel();
        let _ = self.thread.take().unwrap().join();
    }
}
fn tempdir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("m7-control-{name}-{}-{nanos}", std::process::id()))
}
fn start(dir: &Path) -> Server {
    let peers = vec![
        PeerCredential::client("alice", vec![b'a'; 32]),
        PeerCredential::client("bob", vec![b'b'; 32]),
    ];
    let config = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".to_owned(),
        peers,
    };
    let service = Arc::new(ControlPlaneService::open(FileStore::new(dir.to_path_buf())).unwrap());
    let listener = ServiceListener::bind(config, SharedControlPlane(Arc::clone(&service))).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let thread = std::thread::spawn(move || listener.serve_until(&thread_cancel));
    Server {
        addr,
        service,
        cancel,
        thread: Some(thread),
    }
}
fn client(server: &Server, identity: &str) -> AuthenticatedClient {
    let secret = if identity == "alice" {
        vec![b'a'; 32]
    } else {
        vec![b'b'; 32]
    };
    AuthenticatedClient::new(server.addr, PeerCredential::client(identity, secret))
}
fn exchange(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
) -> pqvcs_hosted_net::HostedResponse {
    client
        .exchange(
            HostedRequest {
                scope,
                operation: operation.to_owned(),
                request_id: id.as_bytes().to_vec(),
                expected_revision: 0,
                payload,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap()
}
fn enroll(server: &Server, scope: &HostedScope, key: &KeyPair) {
    let preview = preview(key, scope).encode_vec().unwrap();
    let response = server
        .service
        .enroll_bootstrap("alice", b"enroll-1".to_vec(), &preview, &["alice", "bob"])
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
}
fn release(
    key: &KeyPair,
    scope: &HostedScope,
    epoch: u64,
    fill: u8,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let policy_bytes = format!("m7-test-policy-{fill}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: vec![8; 48],
        epoch,
        version: epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |x| x.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
    let bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, bytes, digest)
}
fn ingest_subject(bytes: &[u8]) -> ([u8; 16], u64, Vec<[u8; 16]>) {
    let (_, subject, duplicates, superseded) = payload::ingest_result(bytes).unwrap();
    (subject, duplicates, superseded)
}
type AuditRow = (u64, Vec<u8>, Option<Vec<u8>>, String, String);

struct Item {
    kind: String,
    basis: String,
    state: String,
    assignee: Option<Vec<u8>>,
    revision: u64,
    duplicates: u64,
    superseded_by: Option<Vec<u8>>,
    audit: Vec<AuditRow>,
}
fn rbtest(r: &mut Reader<'_>) -> Vec<u8> {
    r.b().unwrap().bytes.to_vec()
}
fn opttest(r: &mut Reader<'_>) -> Option<Vec<u8>> {
    match r.u64().unwrap() {
        0 => None,
        1 => Some(rbtest(r)),
        _ => panic!("bad option"),
    }
}
fn parse_item(bytes: &[u8]) -> Item {
    let mut r = Reader::new(bytes);
    let _subject = rbtest(&mut r);
    let kind = String::from_utf8(rbtest(&mut r)).unwrap();
    let _outcome = rbtest(&mut r);
    let basis = String::from_utf8(rbtest(&mut r)).unwrap();
    let state = String::from_utf8(rbtest(&mut r)).unwrap();
    let _run = rbtest(&mut r);
    let _target = rbtest(&mut r);
    let _policy = rbtest(&mut r);
    let assignee = opttest(&mut r);
    let revision = r.u64().unwrap();
    let duplicates = r.u64().unwrap();
    let _first = r.u64().unwrap();
    let superseded_by = opttest(&mut r);
    let count = r.n().unwrap();
    let mut audit = Vec::new();
    for _ in 0..count {
        let rev = r.u64().unwrap();
        let actor = rbtest(&mut r);
        let assignee = opttest(&mut r);
        let op = String::from_utf8(rbtest(&mut r)).unwrap();
        let result = String::from_utf8(rbtest(&mut r)).unwrap();
        let _time = r.u64().unwrap();
        audit.push((rev, actor, assignee, op, result));
    }
    Item {
        kind,
        basis,
        state,
        assignee,
        revision,
        duplicates,
        superseded_by,
        audit,
    }
}

fn stale_acw_proof() -> Vec<u8> {
    let mut envelope = proof_decode(PROOF).unwrap();
    let policy = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Policy)
        .unwrap();
    let epoch = policy
        .fields
        .iter_mut()
        .find(|field| field.id == 2)
        .unwrap();
    let PccValue::Uint(original) = epoch.value else {
        panic!("policy epoch must be an integer");
    };
    epoch.value = PccValue::Uint(original + 1);
    let bytes = proof_encode(&envelope).unwrap();
    assert!(matches!(evaluate(&bytes), ProofVerdict::Refused(_)));
    bytes
}

#[test]
fn m7_policy_two_clients_converge_and_wrong_signer_fork_rollback_stale_acw_lose() {
    let dir = tempdir("policy");
    let server = start(&dir);
    let scope = scope();
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let wrong = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");

    let (key_file, p0, d0) = release(&key, &scope, 0, 0, None);
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p0",
        payload::policy(&wire, &key_file, &p0),
    );
    assert_eq!(r.outcome, "host-accepted");
    let (_, p1, d1) = release(&key, &scope, 1, 1, Some(d0));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-accepted");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-inert-retry");
    let sync = exchange(&bob, wire.clone(), "policy-sync", "sync-1", Vec::new());
    assert_eq!(sync.outcome, "host-accepted");
    assert_eq!(sync.result, p1);

    let (wrong_file, wrong_release, _) = release(&wrong, &scope, 2, 2, Some(d1));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-wrong",
        payload::policy(&wire, &wrong_file, &wrong_release),
    );
    assert_eq!(r.outcome, "host-deny-scope");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-rollback",
        payload::policy(&wire, &key_file, &p0),
    );
    assert_eq!(r.outcome, "host-conflict");
    let (_, fork, _) = release(&key, &scope, 2, 3, Some(d0));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-fork",
        payload::policy(&wire, &key_file, &fork),
    );
    assert_eq!(r.outcome, "host-conflict");
    let (_, gap, _) = release(&key, &scope, 3, 4, Some(d1));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-gap",
        payload::policy(&wire, &key_file, &gap),
    );
    assert_eq!(r.outcome, "host-conflict");

    let stale = exchange(
        &alice,
        wire.clone(),
        "review",
        "stale-acw",
        payload::proof(&wire, b"stale-acw", &stale_acw_proof(), 90),
    );
    assert_eq!(stale.outcome, "host-conflict");

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-inert-retry");
    let sync = exchange(&bob, wire, "policy-fetch", "sync-2", Vec::new());
    assert_eq!(sync.outcome, "host-accepted");
    assert_eq!(sync.result, p1);
    server.stop();
}

#[test]
fn m7_review_restart_preserves_dedup_report_filter_actor_history_and_lifecycle() {
    let dir = tempdir("review");
    let server = start(&dir);
    let produced = real_proof::produce_real_proof();
    let scope = scope_for_proof(&produced.proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let _bob = client(&server, "bob");
    let trust_refs: Vec<(&[u8], &[u8])> = produced
        .trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "anchors-1",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");

    let ingested = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-1",
        payload::proof(&wire, b"proof-attempt", &produced.proof_bytes, 100),
    );
    assert_eq!(ingested.outcome, "host-accepted");
    let (subject, _, _) = ingest_subject(&ingested.result);
    let duplicate = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-2",
        payload::proof(&wire, b"proof-attempt-2", &produced.proof_bytes, 101),
    );
    assert_eq!(ingest_subject(&duplicate.result).1, 1);
    let report = exchange(
        &alice,
        wire.clone(),
        "review",
        "report-1",
        payload::report(
            &wire,
            b"report-attempt",
            b"ERR_ACW_SCOPE demo/out-of-scope.txt",
            b"run-report",
            b"refs/heads/review-report",
            ([0x76; 48], 8, 1, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            110,
        ),
    );
    assert_eq!(report.outcome, "host-accepted");
    let (report_subject, _, _) = ingest_subject(&report.result);

    let claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "claim-1",
        payload::claim(&wire, subject, 0, 130),
    );
    assert_eq!(claim.outcome, "host-accepted");
    let handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "handoff-1",
        payload::handoff(&wire, subject, 1, 140, b"bob", b"please review"),
    );
    assert_eq!(handoff.outcome, "host-accepted");

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let exact_retry = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-2",
        payload::proof(&wire, b"proof-attempt-2", &produced.proof_bytes, 101),
    );
    assert_eq!(exact_retry.outcome, "host-inert-retry");
    assert_eq!(ingest_subject(&exact_retry.result).1, 1);
    let duplicate = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-3",
        payload::proof(&wire, b"proof-attempt-3", &produced.proof_bytes, 120),
    );
    assert_eq!(ingest_subject(&duplicate.result).1, 2);

    let stale = exchange(
        &bob,
        wire.clone(),
        "review",
        "stale-1",
        payload::reviewed(&wire, subject, 1, 150, b"stale"),
    );
    assert_eq!(stale.outcome, "host-conflict");
    let reviewed = exchange(
        &bob,
        wire.clone(),
        "review",
        "reviewed-1",
        payload::reviewed(&wire, subject, 2, 160, b"reviewed"),
    );
    assert_eq!(reviewed.outcome, "host-accepted");

    let detail = exchange(
        &bob,
        wire.clone(),
        "review",
        "get-1",
        payload::get(&wire, subject),
    );
    assert_eq!(detail.outcome, "host-accepted");
    let item = parse_item(&detail.result);
    assert_eq!(item.state, "reviewed");
    assert_eq!(item.revision, 3);
    assert_eq!(item.duplicates, 2);
    assert_eq!(item.assignee.as_deref(), Some(b"bob".as_slice()));
    let history = item
        .audit
        .iter()
        .map(|(_, actor, assignee, op, result)| {
            (
                String::from_utf8(actor.clone()).unwrap(),
                assignee.clone().map(|x| String::from_utf8(x).unwrap()),
                op.clone(),
                result.clone(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        history,
        vec![
            (
                "alice".to_owned(),
                Some("alice".to_owned()),
                "claim".to_owned(),
                "applied".to_owned()
            ),
            (
                "alice".to_owned(),
                Some("bob".to_owned()),
                "hand-off".to_owned(),
                "applied".to_owned()
            ),
            (
                "bob".to_owned(),
                None,
                "mark-reviewed".to_owned(),
                "host-conflict".to_owned()
            ),
            (
                "bob".to_owned(),
                None,
                "mark-reviewed".to_owned(),
                "applied".to_owned()
            ),
        ]
    );

    let replacement = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-replacement",
        payload::proof(
            &wire,
            b"replacement-attempt",
            &produced.replacement_proof_bytes,
            170,
        ),
    );
    assert_eq!(replacement.outcome, "host-accepted");
    let (new_subject, _, superseded) = ingest_subject(&replacement.result);
    assert_eq!(superseded, vec![subject]);
    let old = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "get-old",
            payload::get(&wire, subject),
        )
        .result,
    );
    assert_eq!(old.state, "superseded");
    assert_eq!(old.superseded_by, Some(new_subject.to_vec()));
    let new = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "get-new",
            payload::get(&wire, new_subject),
        )
        .result,
    );
    assert_eq!(new.state, "new");
    assert_eq!(new.revision, 0);
    assert!(new.audit.is_empty());

    let list = exchange(
        &bob,
        wire.clone(),
        "review",
        "list-reports",
        payload::list_filtered(
            &wire,
            Some(b"run-report"),
            None,
            None,
            None,
            None,
            2,
            2,
            false,
            0,
            50,
        ),
    );
    assert_eq!(list.outcome, "host-accepted");
    let mut lr = Reader::new(&list.result);
    assert_eq!(lr.n().unwrap(), 1);
    let encoded_report = lr.b().unwrap().bytes.to_vec();
    let report_item = parse_item(&encoded_report);
    assert_eq!(report_item.kind, "refusal-report");
    assert_eq!(report_item.basis, "reported-failure");
    let proof_list = exchange(
        &bob,
        wire.clone(),
        "review",
        "list-proofs",
        payload::list_filtered(
            &wire,
            None,
            Some(b"refs/heads/main"),
            None,
            None,
            None,
            1,
            1,
            false,
            0,
            50,
        ),
    );
    let mut proof_reader = Reader::new(&proof_list.result);
    assert_eq!(proof_reader.n().unwrap(), 1);
    let report_detail_response = exchange(
        &bob,
        wire.clone(),
        "review",
        "get-report",
        payload::get(&wire, report_subject),
    );
    let report_detail = parse_item(&report_detail_response.result);
    assert_eq!(report_detail.basis, "reported-failure");
    server.stop();
}

fn principal_for_test(identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-principal/v1\0".to_vec();
    preimage.extend_from_slice(identity.as_bytes());
    let digest = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[test]
fn bootstrap_enrollment_is_durable_inert_and_visible_to_admission_state() {
    let dir = tempdir("bootstrap");
    let scope = scope();
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let preview = preview(&key, &scope).encode_vec().unwrap();
    let service = ControlPlaneService::open(FileStore::new(dir.clone())).unwrap();
    let first = service
        .enroll_bootstrap(
            "local-operator",
            b"bootstrap-enroll-1".to_vec(),
            &preview,
            &["alice"],
        )
        .unwrap();
    assert_eq!(first.outcome, "host-accepted");
    let retry = service
        .enroll_bootstrap(
            "local-operator",
            b"bootstrap-enroll-1".to_vec(),
            &preview,
            &["alice"],
        )
        .unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    let (scope_service, enrolled) = service.admission_state().unwrap();
    assert!(enrolled.contains_key(&wire));
    assert!(scope_service.authorized(
        HostedCaller::enrolled(scope.team_id, principal_for_test("alice")),
        &scope,
        HostedOperation::ReadPolicy,
    ));
    drop(service);

    let reopened = ControlPlaneService::open(FileStore::new(dir)).unwrap();
    let (replayed_service, replayed_scopes) = reopened.admission_state().unwrap();
    assert!(replayed_scopes.contains_key(&wire));
    assert!(replayed_service.authorized(
        HostedCaller::enrolled(scope.team_id, principal_for_test("alice")),
        &scope,
        HostedOperation::ReadPolicy,
    ));
    let replayed_retry = reopened
        .enroll_bootstrap(
            "local-operator",
            b"bootstrap-enroll-1".to_vec(),
            &preview,
            &["alice"],
        )
        .unwrap();
    assert_eq!(replayed_retry.outcome, "host-inert-retry");
}

fn start_with_clock(
    dir: &Path,
    clock: impl Fn() -> Result<u64, pqvcs_hosted_net::TransportError> + Send + Sync + 'static,
) -> Server {
    let peers = vec![
        PeerCredential::client("alice", vec![b'a'; 32]),
        PeerCredential::client("bob", vec![b'b'; 32]),
    ];
    let config = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".to_owned(),
        peers,
    };
    let service = Arc::new(
        ControlPlaneService::open_with_clock(FileStore::new(dir.to_path_buf()), clock).unwrap(),
    );
    let listener = ServiceListener::bind(config, SharedControlPlane(Arc::clone(&service))).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let thread = std::thread::spawn(move || listener.serve_until(&thread_cancel));
    Server {
        addr,
        service,
        cancel,
        thread: Some(thread),
    }
}

fn set_field(record: &mut pqvcs_server_core::change_proof::ProofRecord, id: u64, value: PccValue) {
    if let Some(field) = record.fields.iter_mut().find(|field| field.id == id) {
        field.value = value;
    } else {
        record
            .fields
            .push(pqvcs_server_core::change_proof::PccField { id, value });
        record.fields.sort_by_key(|field| field.id);
    }
}

type RawTrustKey = (Vec<u8>, Vec<u8>);

fn signed_agent_proof_with_window(
    not_before: u64,
    expiry: u64,
    warrant_seed: u8,
) -> (Vec<u8>, Vec<RawTrustKey>) {
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::record::action::{ActionRecord, ActionScope, ActionType};
    use pqvcs_kernel::record::agent_change_warrant::{
        compute_use_key, sign_warrant, AgentChangeWarrant,
    };
    use pqvcs_kernel::record::delegation::{DelegationRecord, DelegationScope};
    use pqvcs_server_core::change_proof::{
        authorization_digest, durability_digest, proposal_digest, warrant_digest, A_AGENT_RUN_ID,
        A_DELEGATION_BYTES, A_DELEGATION_ID, A_DIGEST, D_DIGEST, POLICY_DIGEST, POLICY_EPOCH,
        P_AGENT_RUN_ID, P_DELEGATION_ID, P_DIGEST, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS,
        R_PREVIOUS_REVISION, R_PREVIOUS_TREE, R_REPOSITORY_ID, W_DELEGATION_ID, W_DIGEST, W_EXPIRY,
        W_ID, W_NOT_BEFORE, W_PROPOSAL_DIGEST, W_USE_KEY,
    };

    let device_kp = KeyPair::generate(Profile::Strict).unwrap();
    let agent_kp = KeyPair::generate(Profile::Strict).unwrap();
    let device_pk = device_kp.public();
    let agent_pk = agent_kp.public();

    let mut env = proof_decode(PROOF).unwrap();
    let repository = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_REPOSITORY_ID)
        .unwrap()
        .to_vec();
    let previous_revision = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_PREVIOUS_REVISION)
        .unwrap()
        .to_vec();
    let previous_tree = env
        .record(RecordKind::Repository)
        .unwrap()
        .bytes(R_PREVIOUS_TREE)
        .unwrap()
        .to_vec();
    let run_id = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes(P_AGENT_RUN_ID)
        .unwrap()
        .to_vec();
    let paths = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_PATHS)
        .unwrap()
        .to_vec();
    let input_objects = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_INPUT_OBJECTS)
        .unwrap()
        .to_vec();
    let output_objects = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes_list(P_OUTPUT_OBJECTS)
        .unwrap()
        .to_vec();
    let policy_digest = env
        .record(RecordKind::Policy)
        .unwrap()
        .bytes(POLICY_DIGEST)
        .unwrap()
        .to_vec();
    let policy_epoch = env
        .record(RecordKind::Policy)
        .unwrap()
        .uint(POLICY_EPOCH)
        .unwrap();

    let delegation_record = DelegationRecord {
        delegator: device_kp.key_id(),
        agent_public_key: agent_pk.clone(),
        workload: b"m7-agent-workload".to_vec(),
        agent_run: run_id.clone(),
        scopes: vec![DelegationScope {
            repository: repository.clone(),
            patterns: paths.clone(),
            actions: vec![ActionType::Land],
        }],
        not_before,
        expiry,
    };
    let signed_delegation =
        SignedRecord::sign(&delegation_record, &device_kp, Profile::Strict).unwrap();
    let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
    let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
        .encode()
        .unwrap();

    {
        let proposal = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Proposal)
            .unwrap();
        set_field(
            proposal,
            P_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        let digest = proposal_digest(proposal).unwrap().to_vec();
        set_field(proposal, P_DIGEST, PccValue::Bytes(digest));
    }
    let proposal_digest_bytes = env
        .record(RecordKind::Proposal)
        .unwrap()
        .bytes(P_DIGEST)
        .unwrap()
        .to_vec();

    let warrant_id = vec![warrant_seed; 48];
    let nonce = vec![warrant_seed.wrapping_add(1); 24];
    let proposal_oid =
        ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
    let use_key = compute_use_key(
        HashAlgorithm::Sha384,
        &repository,
        &warrant_id,
        &proposal_oid,
    )
    .unwrap();
    let max_window = expiry.saturating_sub(not_before).max(300);

    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce: nonce.clone(),
        repository: repository.clone(),
        branch_or_target: b"refs/heads/main".to_vec(),
        run: run_id.clone(),
        delegation: delegation_id.clone(),
        agent_key: agent_kp.key_id(),
        delegator_key: device_kp.key_id(),
        action: ActionType::Land,
        paths: paths.clone(),
        previous_revision: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_revision)
            .unwrap(),
        previous_tree: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_tree).unwrap(),
        proposal: proposal_oid,
        policy_digest: ObjectId::from_digest(HashAlgorithm::Sha384, &policy_digest).unwrap(),
        policy_epoch,
        not_before,
        expiry,
        maximum_one_use_window: max_window,
        use_key: use_key.clone(),
    };
    let signed_warrant = sign_warrant(&warrant_record, &device_kp, Profile::Strict).unwrap();
    let signed_acw_bytes = signed_warrant.payload.clone();
    let warrant_sig_bytes = signed_warrant.signature.bytes().to_vec();

    let action_record = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_kp.key_id(),
        device: b"m7-agent-workload".to_vec(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run_id.clone()),
        scope: ActionScope {
            repository: repository.clone(),
            paths,
        },
        base: None,
        inputs: input_objects
            .iter()
            .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
            .collect(),
        outputs: output_objects
            .iter()
            .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
            .collect(),
        intent: None,
        client_time: not_before.saturating_add(1),
    };
    let signed_action = SignedRecord::sign(&action_record, &agent_kp, Profile::Strict).unwrap();
    let signed_action_bytes = signed_action.payload.clone();
    let action_sig_bytes = signed_action.signature.bytes().to_vec();

    {
        let warrant = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Warrant)
            .unwrap();
        set_field(warrant, W_ID, PccValue::Bytes(warrant_id));
        set_field(warrant, 4, PccValue::Bytes(nonce));
        set_field(
            warrant,
            W_DELEGATION_ID,
            PccValue::Bytes(delegation_id.clone()),
        );
        set_field(
            warrant,
            9,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            warrant,
            10,
            PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
        );
        set_field(
            warrant,
            W_PROPOSAL_DIGEST,
            PccValue::Bytes(proposal_digest_bytes),
        );
        set_field(warrant, W_NOT_BEFORE, PccValue::Uint(not_before));
        set_field(warrant, W_EXPIRY, PccValue::Uint(expiry));
        set_field(warrant, 21, PccValue::Uint(max_window));
        set_field(
            warrant,
            W_USE_KEY,
            PccValue::Bytes(use_key.digest().to_vec()),
        );
        set_field(warrant, 23, PccValue::Bytes(signed_acw_bytes));
        set_field(warrant, 24, PccValue::Bytes(warrant_sig_bytes));
        let digest = warrant_digest(warrant).unwrap().to_vec();
        set_field(warrant, W_DIGEST, PccValue::Bytes(digest));
    }
    {
        let auth = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_field(auth, 1, PccValue::Bytes(signed_action_bytes));
        set_field(
            auth,
            4,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, A_AGENT_RUN_ID, PccValue::Bytes(run_id));
        set_field(auth, A_DELEGATION_ID, PccValue::Bytes(delegation_id));
        set_field(
            auth,
            10,
            PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
        );
        set_field(auth, 11, PccValue::Bytes(b"ML-DSA-87".to_vec()));
        set_field(auth, 12, PccValue::Bytes(action_sig_bytes));
        set_field(auth, A_DELEGATION_BYTES, PccValue::Bytes(delegation_bytes));
        let digest = authorization_digest(auth).unwrap().to_vec();
        set_field(auth, A_DIGEST, PccValue::Bytes(digest));
    }
    {
        let durability = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Durability)
            .unwrap();
        set_field(durability, 14, PccValue::Bytes(use_key.digest().to_vec()));
        let digest = durability_digest(durability).unwrap().to_vec();
        set_field(durability, D_DIGEST, PccValue::Bytes(digest));
    }

    let provisional = proof_encode(&env).unwrap();
    let envelope_digest = proof_decode(&provisional).unwrap().transport_digest;
    if let Some(result) = env
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        set_field(result, 6, PccValue::Bytes(envelope_digest.to_vec()));
    }

    let proof_bytes = proof_encode(&env).unwrap();
    let trust_keys = vec![(device_pk.alg().id().to_vec(), device_pk.encode())];
    (proof_bytes, trust_keys)
}

fn parse_item_timestamps(bytes: &[u8]) -> (u64, Vec<u64>) {
    let mut r = Reader::new(bytes);
    let _subject = rbtest(&mut r);
    let _kind = rbtest(&mut r);
    let _outcome = rbtest(&mut r);
    let _basis = rbtest(&mut r);
    let _state = rbtest(&mut r);
    let _run = rbtest(&mut r);
    let _target = rbtest(&mut r);
    let _policy = rbtest(&mut r);
    let _assignee = opttest(&mut r);
    let _revision = r.u64().unwrap();
    let _duplicates = r.u64().unwrap();
    let first_received_ms = r.u64().unwrap();
    let _superseded_by = opttest(&mut r);
    let count = r.n().unwrap();
    let mut audit_times = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let _rev = r.u64().unwrap();
        let _actor = rbtest(&mut r);
        let _assignee = opttest(&mut r);
        let _op = rbtest(&mut r);
        let _result = rbtest(&mut r);
        audit_times.push(r.u64().unwrap());
    }
    (first_received_ms, audit_times)
}

#[test]
fn m7_review_proof_enforces_server_time_and_blocks_backdated_expired_warrant() {
    let dir = tempdir("expired-warrant");
    let server = start(&dir);
    let (proof_bytes, trust_keys) = signed_agent_proof_with_window(100, 200, 0x44);
    let scope = scope_for_proof(&proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let trust_refs: Vec<(&[u8], &[u8])> = trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "anchors-expired-1",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");

    let server_now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let control = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-honest-time",
        payload::proof(&wire, b"attempt-honest", &proof_bytes, server_now_ms),
    );
    assert_eq!(control.outcome, "host-conflict");

    let backdated = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-backdated-time",
        payload::proof(&wire, b"attempt-backdated", &proof_bytes, 150),
    );
    assert_eq!(backdated.outcome, "host-conflict");
    server.stop();
}

#[test]
fn m7_review_proof_replays_journaled_server_time_after_expiry_and_stamps_audit_with_server_time() {
    let dir = tempdir("replay-server-time");
    let server = start_with_clock(&dir, || Ok(150));
    let (proof_bytes, trust_keys) = signed_agent_proof_with_window(100, 200, 0x55);
    let (expired_later_bytes, expired_later_keys) = signed_agent_proof_with_window(100, 200, 0x66);
    let scope = scope_for_proof(&proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let mut all_trust_keys = trust_keys;
    all_trust_keys.extend(expired_later_keys);
    let trust_refs: Vec<(&[u8], &[u8])> = all_trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "anchors-replay-1",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");

    // Client sends an out-of-window timestamp (999_999), but the server clock is 150
    // (inside [100, 200]), so the proof is accepted with server time 150.
    let ingested = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-valid-at-150",
        payload::proof(&wire, b"attempt-150", &proof_bytes, 999_999),
    );
    assert_eq!(ingested.outcome, "host-accepted");
    let (subject, _, _) = ingest_subject(&ingested.result);

    // Audit mutations and refusal reports must also record server time (150), not client time.
    let claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "claim-server-time",
        payload::claim(&wire, subject, 0, 1),
    );
    assert_eq!(claim.outcome, "host-accepted");
    let handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "handoff-server-time",
        payload::handoff(&wire, subject, 1, 2, b"bob", b"handoff"),
    );
    assert_eq!(handoff.outcome, "host-accepted");
    let report = exchange(
        &alice,
        wire.clone(),
        "review",
        "report-server-time",
        payload::report(
            &wire,
            b"report-attempt-st",
            b"ERR_ACW_SCOPE demo/out-of-scope.txt",
            b"run-report-st",
            b"refs/heads/main",
            ([0x76; 48], 8, 1, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            3,
        ),
    );
    assert_eq!(report.outcome, "host-accepted");
    let (report_subject, _, _) = ingest_subject(&report.result);

    let report_detail = exchange(
        &alice,
        wire.clone(),
        "review",
        "get-report-st",
        payload::get(&wire, report_subject),
    );
    assert_eq!(report_detail.outcome, "host-accepted");
    let (report_first_ms, _) = parse_item_timestamps(&report_detail.result);
    assert_eq!(report_first_ms, 150);
    server.stop();

    // Restart with the live wall clock (well past expiry = 200).
    // Replay must succeed using the journaled server timestamp (150).
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let detail = exchange(
        &bob,
        wire.clone(),
        "review",
        "get-after-restart",
        payload::get(&wire, subject),
    );
    assert_eq!(detail.outcome, "host-accepted");
    let (first_received_ms, audit_times) = parse_item_timestamps(&detail.result);
    assert_eq!(first_received_ms, 150);
    assert_eq!(audit_times, vec![150, 150]);

    let retry = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-valid-at-150",
        payload::proof(&wire, b"attempt-150", &proof_bytes, 999_999),
    );
    assert_eq!(retry.outcome, "host-inert-retry");

    // A new expired proof submitted after restart is rejected even with backdated client time.
    let expired = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-expired-after-restart",
        payload::proof(&wire, b"attempt-expired", &expired_later_bytes, 150),
    );
    assert_eq!(expired.outcome, "host-conflict");
    server.stop();
}

#[test]
fn m7_review_proof_fails_closed_when_server_clock_is_unavailable() {
    let dir = tempdir("clock-unavailable");
    let server = start_with_clock(&dir, || {
        Err(pqvcs_hosted_net::TransportError::Rejected(
            "system clock before epoch".into(),
        ))
    });
    let (proof_bytes, trust_keys) = signed_agent_proof_with_window(100, 200, 0x77);
    let scope = scope_for_proof(&proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let trust_refs: Vec<(&[u8], &[u8])> = trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "anchors-clock-fail",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");

    let failed = alice.exchange(
        HostedRequest {
            scope: wire,
            operation: "review".to_owned(),
            request_id: b"proof-clock-fail".to_vec(),
            expected_revision: 0,
            payload: payload::proof(
                &scope_wire_from(&scope),
                b"attempt-clock-fail",
                &proof_bytes,
                150,
            ),
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    assert!(
        failed.is_err(),
        "live proof ingestion must fail closed when the server clock is unavailable"
    );
    server.stop();
}

fn scope_wire_from(scope: &HostedScope) -> WireScope {
    wire(scope)
}

#[test]
fn with_admission_scope_borrows_enrolled_scope_and_returns_none_for_unknown() {
    let dir = tempdir("with-admission-scope");
    let scope = scope();
    let wire = wire(&scope);
    let unknown_wire =
        WireScope::new([9; 16], [9; 16], [9; 16], [9; 16], "refs/heads/unknown").unwrap();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let preview = preview(&key, &scope).encode_vec().unwrap();
    let service = ControlPlaneService::open(FileStore::new(dir.clone())).unwrap();

    // Before enrollment, even the target wire scope is absent.
    let before = service
        .with_admission_scope(&wire, |_, core| core.is_some())
        .unwrap();
    assert!(!before);

    let first = service
        .enroll_bootstrap(
            "local-operator",
            b"bootstrap-enroll-borrow-1".to_vec(),
            &preview,
            &["alice"],
        )
        .unwrap();
    assert_eq!(first.outcome, "host-accepted");

    let (snapshot_service, snapshot_scopes) = service.admission_state().unwrap();
    let (borrowed_matches, alice_auth, bob_auth) = service
        .with_admission_scope(&wire, |scope_service, core_scope| {
            let core = core_scope.expect("enrolled scope must be present");
            assert_eq!(core, &scope);
            assert_eq!(snapshot_scopes.get(&wire), Some(core));
            let alice = HostedCaller::enrolled(core.team_id, principal_for_test("alice"));
            let bob = HostedCaller::enrolled(core.team_id, principal_for_test("bob"));
            (
                core == &scope,
                scope_service.authorized(alice, core, HostedOperation::ReadPolicy),
                scope_service.authorized(bob, core, HostedOperation::ReadPolicy),
            )
        })
        .unwrap();
    assert!(borrowed_matches);
    assert!(alice_auth);
    assert!(!bob_auth);
    assert_eq!(
        alice_auth,
        snapshot_service.authorized(
            HostedCaller::enrolled(scope.team_id, principal_for_test("alice")),
            &scope,
            HostedOperation::ReadPolicy,
        )
    );
    assert_eq!(
        bob_auth,
        snapshot_service.authorized(
            HostedCaller::enrolled(scope.team_id, principal_for_test("bob")),
            &scope,
            HostedOperation::ReadPolicy,
        )
    );

    let unknown_present = service
        .with_admission_scope(&unknown_wire, |_, core| core.is_some())
        .unwrap();
    assert!(!unknown_present);

    drop(service);
    let reopened = ControlPlaneService::open(FileStore::new(dir)).unwrap();
    let replayed_ok = reopened
        .with_admission_scope(&wire, |scope_service, core_scope| {
            let core = core_scope.expect("replayed scope must be present");
            core == &scope
                && scope_service.authorized(
                    HostedCaller::enrolled(core.team_id, principal_for_test("alice")),
                    core,
                    HostedOperation::ReadPolicy,
                )
        })
        .unwrap();
    assert!(replayed_ok);
}

#[test]
fn network_self_enrollment_is_denied_for_client_and_operator_peers() {
    let dir = tempdir("deny-self-enroll");
    let scope_a = scope();
    let wire_a = wire(&scope_a);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let preview_a = preview(&key, &scope_a).encode_vec().unwrap();

    let peers = vec![
        PeerCredential::client("low-priv-client", vec![b'l'; 32]),
        PeerCredential::operator("witness-op", vec![b'w'; 32]),
    ];
    let config = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".to_owned(),
        peers,
    };
    let service = Arc::new(ControlPlaneService::open(FileStore::new(dir.clone())).unwrap());
    let listener = ServiceListener::bind(config, SharedControlPlane(Arc::clone(&service))).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let thread = std::thread::spawn(move || listener.serve_until(&thread_cancel));

    let low_priv = AuthenticatedClient::new(
        addr,
        PeerCredential::client("low-priv-client", vec![b'l'; 32]),
    );
    let enroll_resp = low_priv.exchange(
        HostedRequest {
            scope: wire_a.clone(),
            operation: "enroll".to_owned(),
            request_id: b"req-self-enroll-client".to_vec(),
            expected_revision: 0,
            payload: payload::enroll(&preview_a, &["low-priv-client", "colluding-peer"]),
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    match enroll_resp {
        Err(TransportError::ScopeDenied) => {}
        Ok(resp) => assert_eq!(resp.outcome, "host-deny-scope"),
        other => panic!("expected ScopeDenied or host-deny-scope, got {other:?}"),
    }

    // State must remain completely unenrolled after denied client attempt.
    let (_, enrolled) = service.admission_state().unwrap();
    assert!(enrolled.is_empty());

    // Low-privilege client must not be able to install trust anchors or publish policies.
    let (pub_key, rel_bytes, _) = release(&key, &scope_a, 1, 1, None);
    let trust_resp = exchange(
        &low_priv,
        wire_a.clone(),
        "review",
        "req-trust-anchors",
        payload::trust_anchors(&wire_a, &[(b"ml-dsa-87", &pub_key)]),
    );
    assert_ne!(trust_resp.outcome, "host-accepted");

    let pub_resp = exchange(
        &low_priv,
        wire_a.clone(),
        "policy-publish",
        "req-policy-publish",
        payload::policy(&wire_a, &pub_key, &rel_bytes),
    );
    assert_ne!(pub_resp.outcome, "host-accepted");

    // Operator peer sending "enroll" must receive ScopeDenied.
    let op_client =
        OperatorClient::new(addr, PeerCredential::operator("witness-op", vec![b'w'; 32])).unwrap();
    let op_enroll = op_client.exchange_operator(
        HostedRequest {
            scope: wire_a.clone(),
            operation: "enroll".to_owned(),
            request_id: b"req-self-enroll-operator".to_vec(),
            expected_revision: 0,
            payload: payload::enroll(&preview_a, &["witness-op"]),
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    assert!(matches!(op_enroll, Err(TransportError::ScopeDenied)));

    // Local bootstrap enrollment must still succeed cleanly without conflict.
    let bootstrap = service
        .enroll_bootstrap(
            "legit-team-admin",
            b"req-legit-bootstrap".to_vec(),
            &preview_a,
            &["legit-team-admin"],
        )
        .unwrap();
    assert_eq!(bootstrap.outcome, "host-accepted");

    // Operator peer must also be denied on all client control-plane routes even after enrollment.
    for (op, id, body) in [
        ("policy-fetch", "op-fetch", Vec::new()),
        ("policy-sync", "op-sync", Vec::new()),
        (
            "policy-publish",
            "op-pub",
            payload::policy(&wire_a, &pub_key, &rel_bytes),
        ),
        (
            "review",
            "op-review",
            payload::trust_anchors(&wire_a, &[(b"ml-dsa-87", &pub_key)]),
        ),
    ] {
        let resp = op_client.exchange_operator(
            HostedRequest {
                scope: wire_a.clone(),
                operation: op.to_owned(),
                request_id: id.as_bytes().to_vec(),
                expected_revision: 0,
                payload: body,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        );
        assert!(
            matches!(resp, Err(TransportError::ScopeDenied)),
            "operator peer must be denied {op}, got {resp:?}"
        );
    }

    cancel.cancel();
    let _ = thread.join();
    let _ = fs::remove_dir_all(&dir);
}

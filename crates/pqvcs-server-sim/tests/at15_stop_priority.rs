// Feature: m4-server-core, Property AT-15/AT-C03: stop-priority intake,
// fenced land exclusion, exact retry and crash-recovery invariants.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use pqvcs_server_core::group_boundary::{StorageRole, Tuple};
use pqvcs_server_core::rec_codec::{HashAlg, SignedHeader};
use pqvcs_server_core::{
    deny_entry_digest, DenyPackage, FenceToken, FloorCustodyError, FloorOperatorPin, FloorQuorum,
    FloorStatement, FloorStorageFs, LineageStatus, LineageStops, OrdinaryInstallFence, Profile,
    ProfileSet, PublishMode, PublishReceipt, RecoveredFloor, Signed, StopFloorEvidence,
    StopIntakeStatus, StopLineage, StopPriorityError, StopPriorityIntake, StopPriorityRequest,
    StorageFailure, StorageFs, StoragePath, FLOOR_CONTEXT,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

const DOMAIN: [u8; 16] = [9; 16];
const ACCOUNT: [u8; 16] = [0xa0; 16];
const ISSUER: [u8; 16] = [0x11; 16];
const TARGET: [u8; 16] = [0x22; 16];
const TARGET_TWO: [u8; 16] = [0x33; 16];
const ISSUER_KEY: [u8; 48] = [0x51; 48];
const TARGET_KEY: [u8; 48] = [0x52; 48];
const TARGET_TWO_KEY: [u8; 48] = [0x53; 48];

#[derive(Clone)]
struct SharedStorage {
    inner: Rc<RefCell<SimStorageFs>>,
}

impl SharedStorage {
    fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(SimStorageFs::new())),
        }
    }
}

impl StorageFs for SharedStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.borrow_mut().read_at(path, offset, buf)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.borrow_mut().publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dir(path)
    }
}

impl FloorStorageFs for SharedStorage {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.inner
            .borrow()
            .metadata(path)
            .ok_or(StorageFailure::NotFound)
    }
}

fn hash64(seed: u64, bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut hasher);
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let width = match algorithm {
        b"sha384" => 48,
        b"sha512" => 64,
        _ => return None,
    };
    let mut out = Vec::with_capacity(width);
    let mut round = 0u64;
    while out.len() < width {
        out.extend_from_slice(&hash64(round, bytes).to_be_bytes());
        round = round.wrapping_add(1);
    }
    out.truncate(width);
    Some(out)
}

fn signature(payload: &[u8]) -> Vec<u8> {
    let digest = native_digest(b"sha384", payload).expect("sha384 test digest");
    [b"sim-stop-floor".as_slice(), digest.as_slice()].concat()
}

fn verify(payload: &[u8], _algorithm: &[u8], signature_bytes: &[u8]) -> bool {
    signature_bytes == signature(payload)
}

fn operator(number: u8) -> FloorOperatorPin {
    FloorOperatorPin {
        operator: [number; 16],
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![[number; 48]],
    }
}

fn quorum() -> FloorQuorum {
    FloorQuorum {
        domain: DOMAIN,
        native_hash: HashAlg::Sha384,
        storage_role: StorageRole::A,
        f: 1,
        q: 3,
        operators: vec![operator(1), operator(2), operator(3), operator(4)],
        profiles: ProfileSet::singleton(Profile::Strict),
    }
}

fn empty_hwm() -> Tuple {
    Tuple {
        count: 0,
        end: StorageRole::A.header_len(),
        root: vec![0; 48],
    }
}

fn hwm(count: u64) -> Tuple {
    Tuple {
        count,
        end: StorageRole::A
            .header_len()
            .saturating_add(count.saturating_mul(8)),
        root: vec![count as u8 + 1; 48],
    }
}

fn lineage(
    lineage: [u8; 16],
    key: [u8; 48],
    generation: u64,
    status: LineageStatus,
) -> StopLineage {
    StopLineage {
        lineage,
        account: ACCOUNT,
        key,
        generation,
        status,
        not_after_ms: 1_000,
    }
}

fn issuer() -> StopLineage {
    lineage(ISSUER, ISSUER_KEY, 3, LineageStatus::Active)
}

fn target() -> StopLineage {
    lineage(TARGET, TARGET_KEY, 7, LineageStatus::Active)
}

fn target_two() -> StopLineage {
    lineage(TARGET_TWO, TARGET_TWO_KEY, 4, LineageStatus::Active)
}

fn payload(marker: u8) -> Vec<u8> {
    let mut out = b"stop-priority-test-payload".to_vec();
    out.push(marker);
    out
}

fn package(marker: u8) -> DenyPackage {
    DenyPackage {
        role: 1,
        signer: [0x80u8.wrapping_add(marker); 48],
        algorithm: b"ML-DSA-87".to_vec(),
        signature: vec![0x40, marker],
    }
}

fn request(marker: u8, target: StopLineage, expected: u64) -> StopPriorityRequest {
    StopPriorityRequest {
        issuer: issuer(),
        target,
        expected_generation: expected,
        target_key: target.key,
        stop_payload: payload(marker),
        packages: vec![package(marker)],
        at_ms: 10,
        active_lineages: 3,
    }
}

fn bootstrap_sim() -> StopPriorityIntake<SimFs> {
    StopPriorityIntake::bootstrap(
        SimFs::new(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap intake")
}

fn reopen_sim(fs: SimFs) -> StopPriorityIntake<SimFs> {
    StopPriorityIntake::open(fs, quorum(), LineageStops::default(), &native_digest)
        .expect("reopen intake")
}

fn floor_statement(pin: &FloorOperatorPin, entry: &pqvcs_server_core::DenyEntry) -> FloorStatement {
    FloorStatement {
        header: SignedHeader {
            profile: pin.profile,
            algorithm: pin.algorithm.clone(),
            key_ids: pin.key_ids.clone(),
            profile_offset: FLOOR_CONTEXT.len() + 4,
        },
        operator: pin.operator,
        domain: DOMAIN,
        fence: entry.fence,
        deny_hash: deny_entry_digest(&native_digest, HashAlg::Sha384, entry).expect("deny digest"),
        old_count: entry.old_count,
        old_end: entry.old_end,
        old_root: entry.old_root.clone(),
    }
}

fn signed_floor(statement: &FloorStatement) -> Signed<FloorStatement> {
    let sig = signature(&statement.encode().expect("floor bytes"));
    FloorStatement::decode_signed(&statement.encode_signed(&sig).expect("signed floor"))
        .expect("decode signed floor")
}

fn floor_quorum(entry: &pqvcs_server_core::DenyEntry, count: usize) -> Vec<Signed<FloorStatement>> {
    quorum()
        .operators
        .iter()
        .take(count)
        .map(|pin| signed_floor(&floor_statement(pin, entry)))
        .collect()
}

fn operator_set(count: usize) -> BTreeSet<[u8; 16]> {
    quorum()
        .operators
        .iter()
        .take(count)
        .map(|pin| pin.operator)
        .collect()
}

fn install_first(intake: &mut StopPriorityIntake<SimFs>) -> pqvcs_server_core::StopIntakeReceipt {
    intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("install first stop")
}

#[test]
fn at15_positive_stop_intake_is_pending_then_received_and_exact_retry_is_stable() {
    let mut intake = bootstrap_sim();
    assert!(!intake.ordinary_open());

    let first = install_first(&mut intake);
    assert_eq!(first.fence, 0);
    assert_eq!(first.expected_generation, 7);
    assert_eq!(first.installed_generation, 8);
    assert_eq!(first.status, StopIntakeStatus::Pending);
    assert_eq!(intake.deny_generation(), 1);
    assert_eq!(intake.floor_generation(), 0);
    assert!(!intake.ordinary_open());
    let entry = intake.entries().first().expect("entry").clone();
    assert_eq!(entry.old_count, empty_hwm().count);
    assert_eq!(entry.old_end, empty_hwm().end);
    assert_eq!(entry.old_root, empty_hwm().root);

    let retry = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("exact retry");
    assert_eq!(retry, first);
    assert_eq!(intake.entries().len(), 1);

    let quorum = floor_quorum(&entry, 3);
    let received = intake
        .confirm_floor(&quorum, &native_digest, &verify)
        .expect("floor quorum");
    assert_eq!(received.status, StopIntakeStatus::Received);
    assert_eq!(received.fence, 0);
    assert_eq!(intake.floor_generation(), 1);
    assert!(!intake.ordinary_open());
    let received_retry = intake
        .confirm_floor(&quorum, &native_digest, &verify)
        .expect("exact floor completion retry");
    assert_eq!(received_retry, received);

    let retry = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("exact retry after floor");
    assert_eq!(retry.status, StopIntakeStatus::Received);

    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("journal stop");
    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("exact journal completion retry");
    assert!(intake.ordinary_open());

    let stopped_fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: vec![TARGET],
    };
    let err = intake
        .install_ordinary_land(&stopped_fence, hwm(2))
        .expect_err("dependent land inhibited");
    assert!(matches!(
        err,
        StopPriorityError::StoppedDependency {
            lineage: TARGET,
            ..
        }
    ));

    let independent_fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: vec![[0x44; 16]],
    };
    intake
        .install_ordinary_land(&independent_fence, hwm(2))
        .expect("independent land");
    intake
        .install_ordinary_land(&independent_fence, hwm(2))
        .expect("exact ordinary-install retry");
    assert_eq!(intake.hwm(), &hwm(2));
}

#[test]
fn at15_mutant_stale_second_pre_generation_never_advances_target_or_global_fence() {
    let mut intake = bootstrap_sim();
    let first = install_first(&mut intake);
    let durable_entry = intake.entries().first().expect("entry").clone();

    let mut stale_request = request(2, target(), 7);
    stale_request.stop_payload.push(0xee);
    let err = intake
        .submit_stop(&stale_request, &native_digest)
        .expect_err("distinct stale pre-generation");
    assert_eq!(
        err,
        StopPriorityError::Stop(pqvcs_server_core::StopError::AlreadyStopped {
            edge: pqvcs_server_core::StopEdgeId {
                issuer: ISSUER,
                target: TARGET,
            },
            generation: first.installed_generation,
        })
    );
    assert_eq!(intake.deny_generation(), 1);
    assert_eq!(intake.entries(), &[durable_entry]);

    let restarted = reopen_sim(intake.into_storage());
    assert_eq!(restarted.deny_generation(), 1);
    assert!(!restarted.ordinary_open());
}

#[test]
fn at15_positive_two_distinct_targets_have_independent_lineage_generations_and_ordered_fences() {
    let mut intake = bootstrap_sim();
    let first = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("first target");
    let second = intake
        .submit_stop(&request(2, target_two(), 4), &native_digest)
        .expect("second target");
    assert_eq!((first.fence, first.installed_generation), (0, 8));
    assert_eq!((second.fence, second.installed_generation), (1, 5));
    assert_eq!(intake.deny_generation(), 2);

    let tip = intake.entries().last().expect("tip").clone();
    let received = intake
        .confirm_floor(&floor_quorum(&tip, 3), &native_digest, &verify)
        .expect("tip floor covers exact prefix");
    assert_eq!(received.fence, 1);
    assert_eq!(received.status, StopIntakeStatus::Received);
    assert_eq!(intake.floor_generation(), 2);
}

#[test]
fn at15_positive_concurrent_stop_and_land_linearize_on_one_fenced_prefix() {
    let shared = SharedStorage::new();
    let mut boot = StopPriorityIntake::bootstrap(
        shared.clone(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap");
    boot.reopen_after_recovery(
        StopFloorEvidence::Empty {
            operators: &operator_set(3),
        },
        empty_hwm(),
    )
    .expect("open empty floor");
    assert!(boot.ordinary_open());

    let mut stop_side = StopPriorityIntake::open(
        shared.clone(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("stop side");
    let prepared = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };

    stop_side
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("stop wins fence");
    let err = boot
        .install_ordinary_land(&prepared, hwm(1))
        .expect_err("stale land loses fence");
    assert_eq!(err, StopPriorityError::FencedPrefixChanged);

    let reopened = StopPriorityIntake::open(
        stop_side.into_storage(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("reopen winner");
    assert_eq!(reopened.deny_generation(), 1);
    assert_eq!(reopened.hwm(), &empty_hwm());
}

#[test]
fn at15_positive_losing_stop_retry_uses_the_new_preceding_hwm() {
    let shared = SharedStorage::new();
    let mut land_side = StopPriorityIntake::bootstrap(
        shared.clone(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap");
    land_side
        .reopen_after_recovery(
            StopFloorEvidence::Empty {
                operators: &operator_set(3),
            },
            empty_hwm(),
        )
        .expect("open empty floor");
    let mut stale_stop_side = StopPriorityIntake::open(
        shared.clone(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("stale stop side");
    let land_fence = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };
    land_side
        .install_ordinary_land(&land_fence, hwm(1))
        .expect("land wins fence");

    let err = stale_stop_side
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect_err("stale stop loses fence");
    assert_eq!(err, StopPriorityError::FencedPrefixChanged);

    let mut refreshed =
        StopPriorityIntake::open(shared, quorum(), LineageStops::default(), &native_digest)
            .expect("refresh after race");
    let installed = refreshed
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("same stop payload can be revalidated after losing unacknowledged race");
    assert_eq!(installed.fence, 0);
    let entry = refreshed.entries().first().expect("entry");
    assert_eq!(entry.old_count, hwm(1).count);
    assert_eq!(entry.old_end, hwm(1).end);
    assert_eq!(entry.old_root, hwm(1).root);
}

#[test]
fn at15_mutant_missing_or_short_floor_keeps_restart_closed() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let entry = intake.entries().first().expect("entry").clone();
    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("journal stop");
    let storage = intake.into_storage();

    let mut restarted = reopen_sim(storage);
    assert!(!restarted.ordinary_open());
    let fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: Vec::new(),
    };
    let err = restarted
        .install_ordinary_land(&fence, hwm(2))
        .expect_err("closed before floor recovery");
    assert_eq!(err, StopPriorityError::Closed);

    let short = RecoveredFloor {
        fence: 0,
        entries: vec![entry.clone()],
        operators: operator_set(2),
    };
    let err = restarted
        .reopen_after_recovery(StopFloorEvidence::Floor(&short), hwm(1))
        .expect_err("short quorum");
    assert_eq!(err, StopPriorityError::MissingFloor { fence: 0 });
    assert!(!restarted.ordinary_open());

    let recovered = RecoveredFloor {
        fence: 0,
        entries: vec![entry],
        operators: operator_set(3),
    };
    restarted
        .reopen_after_recovery(StopFloorEvidence::Floor(&recovered), hwm(1))
        .expect("exact recovered floor");
    assert!(restarted.ordinary_open());
}

#[test]
fn at15_mutant_incomplete_floor_quorum_leaves_state_unchanged() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let entry = intake.entries().first().expect("entry").clone();
    let err = intake
        .confirm_floor(&floor_quorum(&entry, 2), &native_digest, &verify)
        .expect_err("two operators are not quorum");
    assert_eq!(
        err,
        StopPriorityError::Floor(FloorCustodyError::QuorumUnavailable)
    );
    assert_eq!(intake.floor_generation(), 0);
    assert_eq!(intake.deny_generation(), 1);
    assert!(!intake.ordinary_open());
}

fn submit_one(fs: &mut SimFs) {
    let mut intake =
        StopPriorityIntake::open(&mut *fs, quorum(), LineageStops::default(), &native_digest)
            .expect("open in crash closure");
    intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("submit in crash closure");
}

#[test]
fn at_c03_crash_before_after_every_submit_sync_preserves_exact_retry_and_chain() {
    let seed = bootstrap_sim().into_storage();
    let runs = SimFs::enumerate_crashes(&seed, submit_one).expect("enumerate crashes");
    assert!(!runs.is_empty());

    for run in runs {
        let crashed = run.into_fs();
        let mut reopened = reopen_sim(crashed);
        assert!(reopened.deny_generation() <= 1);
        match reopened.deny_generation() {
            0 => {
                let installed = reopened
                    .submit_stop(&request(1, target(), 7), &native_digest)
                    .expect("retry after rolled-back install");
                assert_eq!(installed.fence, 0);
                assert_eq!(reopened.entries().len(), 1);
            }
            1 => {
                let retry = reopened
                    .submit_stop(&request(1, target(), 7), &native_digest)
                    .expect("exact retry after durable install");
                assert_eq!(retry.fence, 0);
                assert_eq!(retry.expected_generation, 7);
                assert_eq!(retry.installed_generation, 8);
                assert_eq!(reopened.entries().len(), 1);
            }
            _ => unreachable!("bounded setup cannot advance further"),
        }
    }
}

#[test]
fn at_c03_crash_during_floor_confirmation_never_invents_received() {
    let mut installed = bootstrap_sim();
    install_first(&mut installed);
    let entry = installed.entries().first().expect("entry").clone();
    let statements = floor_quorum(&entry, 3);
    let seed = installed.into_storage();

    let confirm = |fs: &mut SimFs| {
        let mut intake =
            StopPriorityIntake::open(&mut *fs, quorum(), LineageStops::default(), &native_digest)
                .expect("open in floor crash closure");
        intake
            .confirm_floor(&statements, &native_digest, &verify)
            .expect("confirm in crash closure");
    };
    let runs = SimFs::enumerate_crashes(&seed, confirm).expect("enumerate floor crashes");
    assert!(!runs.is_empty());

    for run in runs {
        let crashed = run.into_fs();
        let mut reopened = reopen_sim(crashed);
        assert_eq!(reopened.deny_generation(), 1);
        assert!(reopened.floor_generation() <= 1);
        let retry = reopened
            .submit_stop(&request(1, target(), 7), &native_digest)
            .expect("exact retry after floor crash");
        if reopened.floor_generation() == 0 {
            assert_eq!(retry.status, StopIntakeStatus::Pending);
            let completed = reopened
                .confirm_floor(&floor_quorum(&entry, 3), &native_digest, &verify)
                .expect("idempotent completion after uncertain crash");
            assert_eq!(completed.status, StopIntakeStatus::Received);
        } else {
            assert_eq!(retry.status, StopIntakeStatus::Received);
        }
    }
}

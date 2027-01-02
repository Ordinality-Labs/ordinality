use std::io;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::fs::FsStore;
use pqvcs_kernel_test_support::sim::{
    FaultInjectingStore, FaultKind, FaultPlan, FaultPoint, SimConfig, SimRng, SimScheduler,
    SimTrace, TraceEvent,
};

use super::{assert_no_temp_files_with_context, encoded_blob};
use crate::test_dir::TestDir;

const ALG: HashAlgorithm = HashAlgorithm::Sha384;
const ACTORS: usize = 3;
const OPS_PER_ACTOR: usize = 6;
const MAX_STEPS: usize = ACTORS * OPS_PER_ACTOR;

struct Blob {
    id: ObjectId,
    bytes: Vec<u8>,
}

impl Blob {
    fn new(payload: &[u8]) -> Self {
        let bytes = encoded_blob(payload);
        Self {
            id: ObjectId::of_encoded(ALG, &bytes),
            bytes,
        }
    }
}

fn check_get(store: &impl ObjectStore, blob: &Blob, committed: bool) -> Result<(), String> {
    match store.get(&blob.id) {
        Ok(bytes) if committed && bytes == blob.bytes => Ok(()),
        Err(KernelError::NotFound(id)) if !committed && id == blob.id => Ok(()),
        result => Err(format!(
            "get({}): expected committed={committed} with exact bytes; got {result:?}",
            blob.id
        )),
    }
}

fn check_contains(store: &impl ObjectStore, blob: &Blob, committed: bool) -> Result<(), String> {
    match store.contains(&blob.id) {
        Ok(found) if found == committed => Ok(()),
        result => Err(format!(
            "contains({}): expected {committed}; got {result:?}",
            blob.id
        )),
    }
}

fn assert_ok<T, E: std::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    result.unwrap_or_else(|error| panic!("{error:?}\n{context}"))
}

fn crash_trial(seed: u64) {
    let dir = TestDir::new("sim-crash");
    let store = FsStore::new(dir.path(), ALG);
    let mut rng = SimRng::new(seed);
    let count = 2 + rng.gen_range(4);
    let abort_call = 2 + rng.gen_range(count - 1);
    let baseline = [Blob::new(b"baseline a"), Blob::new(b"baseline b")];
    let candidates: Vec<_> = (0..count)
        .map(|index| {
            let mut payload = rng.next_u64().to_le_bytes().to_vec();
            payload.push(u8::try_from(index).unwrap());
            Blob::new(&payload)
        })
        .collect();
    let mut plan = FaultPlan::default();
    plan.fail_on_call(FaultPoint::StageWrite, abort_call, FaultKind::CrashAbort);

    let mut trace = SimTrace::new(count);
    let context = trace.format_for_failure(seed);
    let batch = store.batch();
    for blob in &baseline {
        assert_eq!(
            assert_ok(batch.put_loose(&blob.bytes), &context),
            blob.id,
            "{context}"
        );
    }
    assert_ok(batch.finish(), &context);

    let batch = store.batch();
    for (step, blob) in candidates.iter().enumerate() {
        if let Some(fault) = plan.next_fault(FaultPoint::StageWrite) {
            trace.record(TraceEvent {
                step,
                actor: 0,
                op: "stage_write".into(),
                outcome: format!("{fault:?} before {}", blob.id),
            });
            let context = trace.format_for_failure(seed);
            assert_eq!(fault, FaultKind::CrashAbort, "{context}");
            assert_eq!(batch.staged_counts(), (step, step), "{context}");
            break;
        }
        let result = batch.put_loose(&blob.bytes);
        trace.record(TraceEvent {
            step,
            actor: 0,
            op: "stage_write".into(),
            outcome: format!("{result:?}"),
        });
        let context = trace.format_for_failure(seed);
        assert_eq!(assert_ok(result, &context), blob.id, "{context}");
    }
    let context = trace.format_for_failure(seed);
    assert_eq!(plan.injected_count(), 1, "{context}");
    drop(batch);
    assert_no_temp_files_with_context(dir.path(), &context);
    drop(store);

    let reopened = FsStore::new(dir.path(), ALG);
    for blob in &baseline {
        assert_ok(check_get(&reopened, blob, true), &context);
    }
    for blob in &candidates {
        assert_ok(check_contains(&reopened, blob, false), &context);
        assert_ok(check_get(&reopened, blob, false), &context);
    }

    let retry = reopened.batch();
    for blob in &candidates {
        assert_eq!(
            assert_ok(retry.put_loose(&blob.bytes), &context),
            blob.id,
            "{context}"
        );
    }
    assert_ok(retry.finish(), &context);
    assert_no_temp_files_with_context(dir.path(), &context);
    let committed = FsStore::new(dir.path(), ALG);
    for blob in baseline.iter().chain(&candidates) {
        assert_ok(check_get(&committed, blob, true), &context);
    }
}

#[test]
fn sim_pilot_fs_batch_crash_durability_matrix() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    if std::env::var_os("ORD_SIM_SEED").is_some() {
        crash_trial(SimConfig::from_env_or(0, MAX_STEPS).seed);
    } else {
        for seed in 0..12 {
            crash_trial(seed);
        }
    }
}

fn forwarded<T>(result: Result<T, KernelError>) -> Result<Option<T>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(KernelError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
        Err(error) => Err(format!("unexpected store error: {error:?}")),
    }
}

type Snapshot = Vec<Option<Vec<u8>>>;

fn interleaved_trial(config: SimConfig) -> (SimTrace, SimTrace, Snapshot) {
    let dir = TestDir::new("sim-interleaved");
    let inner = FsStore::new(dir.path(), ALG);
    let blobs: Vec<_> = (0..=ACTORS * 3)
        .map(|i| Blob::new(format!("simulation object {i}").as_bytes()))
        .collect();
    let baseline = blobs.len() - 1;
    let context = SimTrace::new(0).format_for_failure(config.seed);
    assert_eq!(
        assert_ok(inner.put(&blobs[baseline].bytes), &context),
        blobs[baseline].id,
        "{context}"
    );
    let mut plan = FaultPlan::seeded(config.seed ^ 0x234c, 1, 5);
    plan.fail_on_call(
        FaultPoint::Get,
        1,
        FaultKind::IoError(io::ErrorKind::PermissionDenied),
    );
    let store = FaultInjectingStore::new(inner, plan, config.max_steps);
    let mut scheduler = SimScheduler::new(config);
    let mut cursors = [0; ACTORS];
    let mut committed = vec![false; blobs.len()];
    committed[baseline] = true;

    loop {
        let ready: Vec<_> = (0..ACTORS)
            .filter(|&actor| cursors[actor] < OPS_PER_ACTOR)
            .collect();
        let mut failure = None;
        let choice = scheduler
            .step(&ready, |actor| {
                let turn = cursors[actor];
                cursors[actor] += 1;
                let own = actor * 3;
                let peer = ((actor + 1) % ACTORS) * 3;
                let faults_before = store.injected_count();
                let (op, result) = match turn {
                    0 | 5 => ("get", actor_get(&store, &blobs[peer], committed[peer])),
                    1 => ("put", actor_put(&store, &blobs[own], &mut committed[own])),
                    2 => (
                        "contains",
                        actor_contains(&store, &blobs[peer + 1], committed[peer + 1]),
                    ),
                    3 => (
                        "put_batch",
                        actor_put_batch(
                            &store,
                            &blobs[own + 1..own + 3],
                            &mut committed[own + 1..own + 3],
                        ),
                    ),
                    4 => ("get", actor_get(&store, &blobs[baseline], true)),
                    _ => unreachable!(),
                };
                let result = match (result, store.injected_count() != faults_before) {
                    (Ok(Some(outcome)), false) => Ok(outcome),
                    (Ok(None), true) => Ok("injected PermissionDenied".into()),
                    (Ok(Some(outcome)), true) => Err(format!("injected fault returned {outcome}")),
                    (Ok(None), false) => Err("real I/O error matched injected error kind".into()),
                    (Err(error), _) => Err(error),
                };
                let outcome = result.unwrap_or_else(|error| {
                    failure = Some(error.clone());
                    error
                });
                (op, outcome)
            })
            .unwrap_or_else(|error| panic!("{error}"));
        let Some(actor) = choice else { break };
        assert!(
            failure.is_none(),
            "{failure:?}\n{}",
            scheduler.trace().format_for_failure(config.seed)
        );
        for (blob, &expected) in blobs.iter().zip(&committed) {
            check_get(store.inner(), blob, expected).unwrap_or_else(|error| {
                panic!(
                    "actor {actor}: {error}\n{}",
                    scheduler.trace().format_for_failure(config.seed)
                )
            });
        }
    }
    let context = scheduler.trace().format_for_failure(config.seed);
    assert!(store.injected_count() > 0, "{context}");
    assert_no_temp_files_with_context(dir.path(), &context);
    let snapshot = blobs
        .iter()
        .zip(&committed)
        .map(|(blob, &present)| present.then(|| assert_ok(store.inner().get(&blob.id), &context)))
        .collect();
    (scheduler.trace().clone(), store.trace(), snapshot)
}

fn actor_get(
    store: &impl ObjectStore,
    blob: &Blob,
    visible: bool,
) -> Result<Option<String>, String> {
    match store.get(&blob.id) {
        Ok(bytes) if visible && bytes == blob.bytes => Ok(Some(format!("read {}", blob.id))),
        Err(KernelError::NotFound(id)) if !visible && id == blob.id => {
            Ok(Some(format!("missing {id}")))
        }
        Err(KernelError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
        result => Err(format!(
            "get({}): expected committed={visible} with exact bytes; got {result:?}",
            blob.id
        )),
    }
}

fn actor_contains(
    store: &impl ObjectStore,
    blob: &Blob,
    visible: bool,
) -> Result<Option<String>, String> {
    forwarded(store.contains(&blob.id))?
        .map(|actual| {
            if actual == visible {
                Ok(format!("contains {}: {actual}", blob.id))
            } else {
                Err(format!(
                    "contains {}: expected {visible}, got {actual}",
                    blob.id
                ))
            }
        })
        .transpose()
}

fn actor_put(
    store: &impl ObjectStore,
    blob: &Blob,
    committed: &mut bool,
) -> Result<Option<String>, String> {
    forwarded(store.put(&blob.bytes))?
        .map(|id| {
            if id != blob.id {
                return Err(format!("put: expected {}, got {id}", blob.id));
            }
            *committed = true;
            Ok(format!("wrote {id}"))
        })
        .transpose()
}

fn actor_put_batch(
    store: &impl ObjectStore,
    blobs: &[Blob],
    committed: &mut [bool],
) -> Result<Option<String>, String> {
    let bytes: Vec<_> = blobs.iter().map(|blob| blob.bytes.as_slice()).collect();
    let expected: Vec<_> = blobs.iter().map(|blob| blob.id.clone()).collect();
    forwarded(store.put_batch(&bytes))?
        .map(|ids| {
            if ids != expected {
                return Err(format!("put_batch: expected {expected:?}, got {ids:?}"));
            }
            committed.fill(true);
            Ok(format!("wrote {ids:?}"))
        })
        .transpose()
}

#[test]
fn sim_pilot_multi_actor_interleaved_fault_injection() {
    interleaved_trial(SimConfig::from_env_or(0x9a11, MAX_STEPS));
}

#[test]
fn sim_pilot_seed_reproducibility() {
    let config = SimConfig::from_env_or(0xab12, MAX_STEPS);
    let first = interleaved_trial(config);
    let replay = interleaved_trial(config);
    assert_eq!(first, replay, "{}", first.0.format_for_failure(config.seed));
}

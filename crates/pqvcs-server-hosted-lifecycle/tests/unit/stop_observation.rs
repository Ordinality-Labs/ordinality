use std::collections::BTreeMap;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted_lifecycle::stop_observation::{
    IndependentStopObservation, ObservedStopInput, StopObservationLimits, StopObservationPaths,
    StopObservationPin, StopObservationSignFailure,
};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_proofs_custody::intake_fence::TICKET_CONTEXT;
use pqvcs_wire::signer_roster::{Operator, Roster};

#[derive(Clone)]
struct StoredObject {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

#[derive(Default)]
struct CountingMemFs {
    objects: BTreeMap<StoragePath, StoredObject>,
    create_single_calls: usize,
    create_batch_calls: usize,
    sync_dir_calls: Vec<StoragePath>,
    sync_dirs_calls: Vec<Vec<StoragePath>>,
}

impl CountingMemFs {
    fn reset_counts(&mut self) {
        self.create_single_calls = 0;
        self.create_batch_calls = 0;
        self.sync_dir_calls.clear();
        self.sync_dirs_calls.clear();
    }
}

impl StorageFs for CountingMemFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let obj = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start >= obj.bytes.len() {
            return Ok(0);
        }
        let len = (obj.bytes.len() - start).min(buf.len());
        buf[..len].copy_from_slice(&obj.bytes[start..start + len]);
        Ok(len)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let obj = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        Ok(StorageObjectMetadata {
            generation: obj.generation,
            fence: obj.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_single_calls += 1;
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(
            path.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation: 0,
                fence: FenceToken::new(0),
            },
        );
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            if self.objects.contains_key(*path) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                self.objects.insert(
                    (*path).clone(),
                    StoredObject {
                        bytes: bytes.to_vec(),
                        generation: 0,
                        fence: FenceToken::new(0),
                    },
                );
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let (generation, fence) = match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                (0, 0)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let current = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
                (generation.saturating_add(1), fence.get().saturating_add(1))
            }
        };
        let receipt = PublishReceipt {
            generation,
            fence: FenceToken::new(fence),
        };
        self.objects.insert(
            path.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation: receipt.generation,
                fence: receipt.fence,
            },
        );
        Ok(receipt)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.sync_dir_calls.push(path.clone());
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|path| (*path).clone()).collect());
        Ok(())
    }
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        b"sha384" => Some(sha384(bytes)),
        _ => None,
    }
}

fn derive_key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    let mut encoded = Vec::new();
    put_b(&mut encoded, algorithm).expect("encode algorithm");
    put_b(&mut encoded, public).expect("encode public key");
    sha384(&encoded).try_into().expect("sha384 width")
}

struct TestKeys;

impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        Some(derive_key_id(algorithm, public))
    }
}

fn typed_key(public: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"ML-DSA-87").expect("encode algorithm");
    put_b(&mut out, public).expect("encode public key");
    out
}

fn account_hex(account: &[u8; 16]) -> String {
    account.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sign_test(_algorithm: &[u8], payload: &[u8]) -> Result<Vec<u8>, StopObservationSignFailure> {
    let mut sig = b"unit-stop-sig:".to_vec();
    sig.extend_from_slice(&sha384(payload));
    Ok(sig)
}

fn verify_test(algorithm: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    sign_test(algorithm, payload).ok().as_deref() == Some(sig)
}

#[test]
fn independent_stop_observation_open_coalesces_directory_syncs_into_single_sync_dirs() {
    let domain = [0xd0; 16];
    let operator = [0x77; 16];
    let account_a = [0xa1; 16];
    let account_b = [0xa2; 16];
    let lineage = [0x11; 16];

    let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[0x51; 32]).expect("test monitor key");
    let strict_pair =
        PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[0x52; 32]).expect("test strict key");
    let public = pair.public_key().as_ref();
    let strict_public = strict_pair.public_key().as_ref();
    let roster = Roster {
        log: [8; 16],
        origin: b"monitor.example/unit".to_vec(),
        epoch: 0,
        f: 0,
        q: 1,
        operators: vec![Operator {
            id: operator,
            note_keys: vec![b"note-key".to_vec()],
            strict_pk: Some(typed_key(strict_public)),
            monitor_pk: typed_key(public),
        }],
    };
    let roster_bytes = roster.encode().expect("encode roster");
    let pin = StopObservationPin {
        domain,
        operator,
        roster_epoch: 0,
        roster_digest: sha384(&roster_bytes).try_into().expect("sha384 width"),
        native_hash: HashAlg::Sha384,
        header: SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![derive_key_id(b"ML-DSA-87", public)],
            profile_offset: TICKET_CONTEXT.len() + 4,
        },
    };
    let paths = StopObservationPaths::new(
        StoragePath::parse(b"monitor/state.bin").unwrap(),
        StoragePath::parse(b"monitor/preimages").unwrap(),
        StoragePath::parse(b"monitor/tickets").unwrap(),
    )
    .expect("distinct paths");

    let mut fs = CountingMemFs::default();
    {
        let mut monitor = IndependentStopObservation::bootstrap(
            &mut fs,
            paths.clone(),
            pin.clone(),
            StopObservationLimits::default(),
            &roster,
            &ProfileSet::all(),
            &TestKeys,
        )
        .expect("bootstrap monitor");

        for (account, fill) in [(account_a, 1u8), (account_b, 2u8)] {
            let stop = ObservedStopInput {
                account,
                lineage,
                stop_payload: vec![fill; 64],
                packages: vec![vec![0x40, fill, 1]],
                issue_j_head: TypedId::sha384_filled(0x31),
                policy: TypedId::sha384_filled(0x32),
            };
            monitor
                .observe_stop(&stop, &mut sign_test, &verify_test, &native_digest)
                .expect("observe stop");
        }
    }

    fs.reset_counts();
    let reopened =
        IndependentStopObservation::open(&mut fs, paths.clone(), pin, &verify_test, &native_digest)
            .expect("reopen monitor");
    assert_eq!(reopened.intake_size(&account_a), 1);
    assert_eq!(reopened.intake_size(&account_b), 1);
    drop(reopened);

    assert_eq!(fs.create_single_calls, 0);
    assert_eq!(fs.create_batch_calls, 0);
    assert!(fs.sync_dir_calls.is_empty());
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    assert_eq!(
        fs.sync_dirs_calls[0],
        vec![
            paths.state().parent(),
            StoragePath::parse(format!("monitor/preimages/{}", account_hex(&account_a)).as_bytes())
                .unwrap(),
            StoragePath::parse(format!("monitor/tickets/{}", account_hex(&account_a)).as_bytes())
                .unwrap(),
            StoragePath::parse(format!("monitor/preimages/{}", account_hex(&account_b)).as_bytes())
                .unwrap(),
            StoragePath::parse(format!("monitor/tickets/{}", account_hex(&account_b)).as_bytes())
                .unwrap(),
        ]
    );
}

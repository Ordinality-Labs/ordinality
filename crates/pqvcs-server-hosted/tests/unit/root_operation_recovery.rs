use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::id::SignRequestId;
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StoragePath};
use pqvcs_server_identity::sign::{Remaining, RootKeyType, SignPurpose, VerifiedPackage};
use pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES;
use pqvcs_server_proofs::floor_custody::FloorStorageFs;

use pqvcs_server_foundation::storage::{FenceToken, StorageFs, StorageObjectMetadata};
use pqvcs_server_hosted::root_operation_recovery::*;
use pqvcs_server_identity::sign::VerifiedPackageParts;
use pqvcs_server_identity::strict_cert_fixtures::{decode_vector, VECTOR_Q0};

// Replaying an idle result must only read and sync the stored record.
struct StoredResult {
    path: StoragePath,
    bytes: Vec<u8>,
}

impl StorageFs for StoredResult {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        assert_eq!(path, &self.path);
        let offset = usize::try_from(offset)
            .expect("test offset")
            .min(self.bytes.len());
        let count = buf.len().min(self.bytes.len() - offset);
        buf[..count].copy_from_slice(&self.bytes[offset..offset + count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let (generation, fence) = self.object_metadata(path)?;
        Ok(StorageObjectMetadata { generation, fence })
    }

    fn create_exclusive(&mut self, _: &StoragePath, _: &[u8]) -> Result<(), StorageFailure> {
        panic!("completed-result replay must not create an object")
    }

    fn publish(
        &mut self,
        _: &StoragePath,
        _: &[u8],
        _: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        panic!("completed-result replay must not publish a head")
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        assert_eq!(path, &self.path.parent());
        Ok(())
    }
}

impl FloorStorageFs for StoredResult {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        if path == &self.path {
            Ok((1, FenceToken::new(1)))
        } else {
            Err(StorageFailure::NotFound)
        }
    }
}

fn completed_ledger(
    root: [u8; 48],
    package: VerifiedPackage,
) -> RootOperationRecovery<StoredResult> {
    let id = package.request_id();
    let outcome = RootOperationOutcome::Success(Box::new(package.clone()));
    let storage = StoredResult {
        path: result_path(&root, id).expect("result path"),
        bytes: encode_result(&root, id, package.purpose(), package.digest48(), &outcome)
            .expect("stored result"),
    };
    let mut ledger = RootOperationRecovery::open_admitted(
        storage,
        root,
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 1,
        },
    )
    .expect("strict ledger");
    ledger.head.state = Some(HeadState::Idle);
    ledger.head.leaves.push(LeafEntry {
        q: 0,
        state: LeafState::Issued,
        purpose: package.purpose(),
        request_id: id,
        digest48: package.digest48().to_array(),
    });
    ledger
}

fn fixture_package() -> ([u8; 48], VerifiedPackage) {
    let vector = decode_vector(&VECTOR_Q0).expect("strict fixture");
    let pin = pqvcs_server_identity::certificate_lifecycle::RootPin::new(
        [9; 16],
        pqvcs_server_foundation::config::Profile::Strict,
        pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS.to_vec(),
        vector.public_key.to_vec(),
    )
    .expect("fixture root");
    let package = VerifiedPackage::new(VerifiedPackageParts {
        request_id: SignRequestId::from_u64(4604),
        purpose: SignPurpose::WitnessConfiguration,
        digest48: vector.digest48,
        key_type: RootKeyType::HssL1,
        signature: vector.signature.to_vec(),
        verification_key: vector.public_key.to_vec(),
        one_time_index: Some(u64::from(vector.q)),
        remaining: Remaining::Count(u64::from(HSS_L1_LEAVES - 1)),
    })
    .expect("fixture package");
    (pin.root_key_id, package)
}

#[test]
fn completed_result_rejects_another_root_on_retry_and_durable_lookup() {
    let (mut root, package) = fixture_package();
    root[0] ^= 1;
    let id = package.request_id();
    let purpose = package.purpose();
    let digest48 = package.digest48();
    let mut ledger = completed_ledger(root, package);
    for _ in 0..2 {
        assert_eq!(ledger.in_flight(), None);
        assert_eq!(
            ledger.begin_operation(id, purpose, digest48),
            Err(RootOperationError::KeyMismatch)
        );
        assert_eq!(
            ledger.durable_outcome_for_operation(id, purpose, digest48),
            Err(RootOperationError::KeyMismatch)
        );
    }
}

#[test]
fn completed_matching_result_replays_without_an_active_reservation() {
    let (root, package) = fixture_package();
    let id = package.request_id();
    let purpose = package.purpose();
    let digest48 = package.digest48();
    let expected = RootOperationOutcome::Success(Box::new(package.clone()));
    let mut ledger = completed_ledger(root, package);
    for _ in 0..2 {
        assert_eq!(ledger.in_flight(), None);
        assert_eq!(
            ledger.begin_operation(id, purpose, digest48),
            Ok(BeginRootOperation::Complete(Box::new(expected.clone())))
        );
        assert_eq!(
            ledger.durable_outcome_for_operation(id, purpose, digest48),
            Ok(Some(expected.clone()))
        );
        assert_eq!(ledger.inventory().expect("inventory").reserved, 0);
    }
}

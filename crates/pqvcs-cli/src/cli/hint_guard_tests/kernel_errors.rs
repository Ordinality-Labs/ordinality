use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::error::{
    ArtifactError, DecodeError, DelegationError, KernelError, ProofError, SigError,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::identity::KeyState;
use pqvcs_kernel::log::ServerEnvelope;
use pqvcs_keystore::KeyStoreError;

fn dummy_object_id() -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, b"hint-guard")
}

fn dummy_key_id() -> KeyId {
    KeyId::from_slice(&[0xab; 48]).expect("48-byte key id")
}

fn dummy_envelope() -> Box<ServerEnvelope> {
    Box::new(ServerEnvelope {
        index: 1,
        prev_entry_hash: vec![0x00; 48],
        entry_id: vec![0xaa; 48],
        sig_hash: vec![0xbb; 48],
        server_time: 1_700_000_000_000,
        identity_position: 1,
        merge_record: None,
    })
}

pub(super) fn all_representative_kernel_and_keystore_errors() -> Vec<(&'static str, CliError)> {
    vec![
        (
            "Kernel::Decode",
            CliError::Kernel(DecodeError::Truncated.into()),
        ),
        (
            "Kernel::NotFound",
            CliError::Kernel(KernelError::NotFound(dummy_object_id())),
        ),
        (
            "Kernel::ProfileMismatch",
            CliError::Kernel(KernelError::ProfileMismatch {
                expected: Profile::Default,
                found: b"strict".to_vec(),
            }),
        ),
        (
            "Kernel::DuplicateEntry",
            CliError::Kernel(KernelError::DuplicateEntry {
                entry_id: "deadbeef".to_owned(),
                existing: dummy_envelope(),
            }),
        ),
        (
            "Kernel::KeyState",
            CliError::Kernel(KernelError::KeyState {
                key: dummy_key_id(),
                state: KeyState::Revoked,
            }),
        ),
        (
            "Kernel::Sig",
            CliError::Kernel(SigError::MlDsaFailed.into()),
        ),
        (
            "Kernel::Delegation::NotCovered",
            CliError::Kernel(DelegationError::NotCovered { reason: "path" }.into()),
        ),
        (
            "Kernel::Delegation::OutsideWindow",
            CliError::Kernel(DelegationError::OutsideWindow.into()),
        ),
        (
            "Kernel::Delegation::TooLong",
            CliError::Kernel(DelegationError::TooLong.into()),
        ),
        (
            "Kernel::Delegation::BadSignature",
            CliError::Kernel(DelegationError::BadSignature.into()),
        ),
        (
            "Kernel::Delegation::Missing",
            CliError::Kernel(DelegationError::Missing.into()),
        ),
        (
            "Kernel::Proof::IndexOutOfRange",
            CliError::Kernel(ProofError::IndexOutOfRange { index: 5, size: 3 }.into()),
        ),
        (
            "Kernel::Proof::RootMismatch",
            CliError::Kernel(ProofError::RootMismatch.into()),
        ),
        (
            "Kernel::Corrupt",
            CliError::Kernel(KernelError::Corrupt { index: 1 }),
        ),
        (
            "Kernel::PackIndex",
            CliError::Kernel(KernelError::PackIndex {
                path: PathBuf::from(".ord/objects/pack/p.idx"),
                reason: "bad".to_owned(),
            }),
        ),
        (
            "Kernel::Artifact",
            CliError::Kernel(
                ArtifactError::UnsupportedInThisBuild {
                    alg: SigAlgorithm::CompositeMlDsa87EcdsaP384,
                }
                .into(),
            ),
        ),
        (
            "KeyStore::NoLocation",
            CliError::KeyStore(KeyStoreError::NoLocation),
        ),
    ]
}

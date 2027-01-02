//! Shared delivery-group, journal frame, and request-intent fixtures for `pqvcs-server-sim` tests.

use pqvcs_server_admission::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_admission::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier, MerkleFrontier,
    Rfc9162FrontierVerifier,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_governance::request_index::{RequestIntent, RequestScope, RequestToken};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{crc32c, Descriptor, StorageRole, Tuple};
use pqvcs_server_ops::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_sim_fs::SimFs;

use super::helpers::root_of;

pub struct Rfc9162Roots(Rfc9162FrontierVerifier);

impl Default for Rfc9162Roots {
    fn default() -> Self {
        Self(Rfc9162FrontierVerifier::new(NativeHash::Sha384))
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.0.reset();
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        self.0.restore_frontier(frontier)
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        self.0.add_frame(position, payload);
    }

    fn root(&self) -> Option<Vec<u8>> {
        self.0.root()
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        self.0.snapshot_frontier()
    }
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

pub fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

pub fn bootstrap_fs(role: StorageRole) -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, role, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

pub fn frame_into(out: &mut Vec<u8>, payload: &[u8]) {
    out.reserve(payload.len() + 8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
}

pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    frame_into(&mut out, payload);
    out
}

pub fn group_input(role: StorageRole, payloads: &[&[u8]]) -> GroupInstallInput {
    assert!(!payloads.is_empty());
    let total_bytes: usize = payloads.iter().map(|payload| payload.len() + 8).sum();
    let mut frame_bytes = Vec::with_capacity(total_bytes);
    for payload in payloads {
        frame_into(&mut frame_bytes, payload);
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: role
            .header_len()
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    GroupInstallInput::new(
        Descriptor {
            old: Tuple {
                count: 0,
                end: role.header_len(),
                root: vec![0; 48],
            },
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

pub fn make_installer(fs: SimFs, role: StorageRole) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        role,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

pub fn installed_group(
    role: StorageRole,
) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = group_input(role, &[b"genesis payload", b"first land payload"]);
    let mut installer = make_installer(bootstrap_fs(role), role);
    installer.install(&input).expect("install test group");
    (installer, input)
}

pub fn intent(scope: RequestScope, token: u64, payload: &[u8], signed: &[u8]) -> RequestIntent {
    RequestIntent::new(
        scope,
        RequestToken::from_u64(token),
        payload.to_vec(),
        signed.to_vec(),
    )
    .expect("valid request intent")
}

pub fn covering_cursor(scope: RequestScope, tuple: &Tuple) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: *scope.domain(),
        repo_log: *scope.repo_log(),
        publication_size: 2,
        publication_root: [4; 32],
        note_digest: [5; 32],
        cut_size: tuple.count,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: tuple.root.clone(),
        },
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! delegate_recover_preseal {
    (none) => {
        fn recover_preseal(
            &mut self,
            _request_id: pqvcs_server_foundation::id::SignRequestId,
            _payload: &pqvcs_server_governance::preseal::PresealPayload,
        ) -> Result<Option<pqvcs_server_identity::sign::VerifiedPackage>, pqvcs_server_error::error::SignFailure> {
            Ok(None)
        }
    };
    ($self:ident . $field:ident) => {
        fn recover_preseal(
            &mut $self,
            request_id: pqvcs_server_foundation::id::SignRequestId,
            payload: &pqvcs_server_governance::preseal::PresealPayload,
        ) -> Result<Option<pqvcs_server_identity::sign::VerifiedPackage>, pqvcs_server_error::error::SignFailure> {
            Ok($self.$field.get(&(request_id, payload.digest())).cloned())
        }
    };
}

pub use crate::delegate_recover_preseal;

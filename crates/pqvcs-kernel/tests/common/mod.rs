//! Shared integration-test helpers for `pqvcs-kernel`.

use std::fmt;

use pqvcs_kernel::crypto::{KeyPair, Profile, PublicKey};
use pqvcs_kernel::root::{Remaining, RootSignature, RootSigner, StateAttestation};
use pqvcs_kernel::KernelError;

/// Integration-test software root signer built strictly on public `pqvcs-kernel`
/// APIs so integration tests do not require a self dev-dependency.
pub struct TestRootSigner {
    key: KeyPair,
}

impl fmt::Debug for TestRootSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestRootSigner")
            .field("key", &self.key)
            .finish()
    }
}

impl TestRootSigner {
    /// Creates a software root signer with a fresh `Default` composite key.
    pub fn new(production: bool) -> Result<Self, KernelError> {
        if production {
            return Err(KernelError::ProductionProfile);
        }
        Ok(Self {
            key: KeyPair::generate(Profile::Default)?,
        })
    }
}

impl RootSigner for TestRootSigner {
    fn public_key(&self) -> &PublicKey {
        self.key.public()
    }

    fn sign(&self, digest: &[u8]) -> Result<RootSignature, KernelError> {
        Ok(RootSignature {
            signature: self.key.sign(digest)?,
            one_time_index: None,
        })
    }

    fn remaining_signatures(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn attest_state(&self) -> StateAttestation {
        StateAttestation {
            kind: "test-software-root",
            remaining: self.remaining_signatures(),
            detail: Vec::new(),
        }
    }
}

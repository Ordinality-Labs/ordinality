//! Integration-test-only software root signer (Requirements 13.3 to 13.5).

use std::fmt;

use pqvcs_kernel::crypto::{KeyPair, Profile, PublicKey};
use pqvcs_kernel::root::{Remaining, RootSignature, RootSigner, StateAttestation};
use pqvcs_kernel::KernelError;

/// A software root signer for integration tests only: a Default_Profile
/// composite key held in memory.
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
    /// A signer with a fresh Default_Profile composite key.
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

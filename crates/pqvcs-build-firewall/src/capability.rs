//! Typed build-capability refusal contract used by the firewall tests.
//!
//! The important ordering property is structural: an effectful closure is not
//! invoked until [`CapabilityManifest::enter`] has produced a typed permit. A
//! missing capability therefore returns `501 ERR_NOT_BUILT` before repository
//! open, key generation, network dispatch, body staging or lease acquisition.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

/// HTTP status for an inactive build capability.
pub const NOT_BUILT_STATUS: u16 = 501;
/// Stable reason code for an inactive build capability.
pub const ERR_NOT_BUILT: &str = "ERR_NOT_BUILT";

/// A feature that may be present in a selected build profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// The remote server HTTP transport.
    ServerHttp,
    /// M4 wire-format version 2 records.
    WireV2,
    /// The independently operated strict witness.
    StrictWitness,
    /// Deterministic simulated filesystem adapter.
    SimFs,
    /// Deterministic simulated signing adapter.
    SimSigner,
    /// In-memory software root signer for tests.
    TestRootSigner,
    /// The dev-only server simulation crate.
    ServerSim,
}

impl Capability {
    /// Stable machine-readable identifier.
    pub fn id(self) -> &'static str {
        match self {
            Self::ServerHttp => "server-http",
            Self::WireV2 => "wire-v2",
            Self::StrictWitness => "strict-witness",
            Self::SimFs => "sim-fs",
            Self::SimSigner => "sim-signer",
            Self::TestRootSigner => "test-root-signer",
            Self::ServerSim => "server-sim",
        }
    }

    /// Whether this capability is a test double forbidden in release builds.
    pub fn is_test_double(self) -> bool {
        matches!(
            self,
            Self::SimFs | Self::SimSigner | Self::TestRootSigner | Self::ServerSim
        )
    }
}

/// Whether the binary retains debug assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildProfile {
    /// A development or test build.
    Debug,
    /// A release build (`not(debug_assertions)`).
    Release,
}

/// A capability permit. Construction is private, so user code cannot mint one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityPermit {
    capability: Capability,
}

impl CapabilityPermit {
    /// Capability this permit authorizes.
    pub fn capability(self) -> Capability {
        self.capability
    }
}

/// The typed `501 ERR_NOT_BUILT` refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotBuilt {
    capability: Capability,
}

impl NotBuilt {
    /// The inactive capability.
    pub fn capability(&self) -> Capability {
        self.capability
    }

    /// HTTP status, always 501.
    pub fn status(&self) -> u16 {
        NOT_BUILT_STATUS
    }

    /// Stable reason code, always `ERR_NOT_BUILT`.
    pub fn code(&self) -> &'static str {
        ERR_NOT_BUILT
    }
}

impl fmt::Display for NotBuilt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: capability '{}' is not built",
            self.status(),
            self.code(),
            self.capability.id()
        )
    }
}

impl Error for NotBuilt {}

/// A release startup refusal caused by a test double.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupRefusal {
    /// A test double was selected in a release build.
    TestDoubleInRelease {
        /// The forbidden capability.
        capability: Capability,
    },
}

impl fmt::Display for StartupRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TestDoubleInRelease { capability } => write!(
                f,
                "ERR_TEST_DOUBLE_IN_RELEASE: capability '{}' is unavailable in release builds",
                capability.id()
            ),
        }
    }
}

impl Error for StartupRefusal {}

/// Capabilities approved, configured and verified for one build profile.
///
/// Advertisement is derived from this single set; there is no independent
/// advertisement list that could announce an inactive capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityManifest {
    profile: BuildProfile,
    built: BTreeSet<Capability>,
}

impl CapabilityManifest {
    /// Constructs and validates a manifest. Release manifests reject test
    /// doubles before any repository, key, network, staging or lease operation.
    pub fn new(
        profile: BuildProfile,
        built: impl IntoIterator<Item = Capability>,
    ) -> Result<Self, StartupRefusal> {
        let manifest = Self {
            profile,
            built: built.into_iter().collect(),
        };
        manifest.validate_startup()?;
        Ok(manifest)
    }

    /// Validates the selected profile at startup.
    pub fn validate_startup(&self) -> Result<(), StartupRefusal> {
        if self.profile == BuildProfile::Release
            && let Some(capability) = self.built.iter().find(|c| c.is_test_double())
        {
            return Err(StartupRefusal::TestDoubleInRelease {
                capability: *capability,
            });
        }
        Ok(())
    }

    /// Exactly the active capabilities, sorted deterministically.
    pub fn advertised(&self) -> Vec<Capability> {
        self.built.iter().copied().collect()
    }

    /// Enters a capability, producing a typed permit only when it is active.
    pub fn enter(&self, capability: Capability) -> Result<CapabilityPermit, NotBuilt> {
        if self.built.contains(&capability) {
            Ok(CapabilityPermit { capability })
        } else {
            Err(NotBuilt { capability })
        }
    }

    /// Runs an effectful operation only after the capability permit exists.
    pub fn run<T>(
        &self,
        capability: Capability,
        operation: impl FnOnce(CapabilityPermit) -> T,
    ) -> Result<T, NotBuilt> {
        let permit = self.enter(capability)?;
        Ok(operation(permit))
    }
}

#[cfg(test)]
mod tests {
    use super::{BuildProfile, Capability, CapabilityManifest, StartupRefusal};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Effect {
        RepoOpen,
        Keygen,
        NetworkDispatch,
        BodyStaging,
        LeaseAcquisition,
    }

    #[test]
    fn at_c20_unbuilt_feature_refusal_precedes_every_effect() {
        let manifest = CapabilityManifest::new(BuildProfile::Debug, []).unwrap();
        for effect in [
            Effect::RepoOpen,
            Effect::Keygen,
            Effect::NetworkDispatch,
            Effect::BodyStaging,
            Effect::LeaseAcquisition,
        ] {
            let mut effects = Vec::new();
            let result = manifest.run(Capability::ServerHttp, |_| effects.push(effect));
            let refusal = result.unwrap_err();
            assert_eq!(refusal.capability(), Capability::ServerHttp);
            assert_eq!(refusal.status(), 501);
            assert_eq!(refusal.code(), "ERR_NOT_BUILT");
            assert!(effects.is_empty());
        }
        assert!(!manifest.advertised().contains(&Capability::ServerHttp));
    }

    #[test]
    fn at_c20_release_test_doubles_are_refused_at_startup() {
        for capability in [
            Capability::TestRootSigner,
            Capability::SimFs,
            Capability::SimSigner,
            Capability::ServerSim,
        ] {
            let refusal = CapabilityManifest::new(BuildProfile::Release, [capability]).unwrap_err();
            assert_eq!(refusal, StartupRefusal::TestDoubleInRelease { capability });
        }
    }

    #[test]
    fn active_capabilities_are_the_only_advertised_capabilities() {
        let manifest =
            CapabilityManifest::new(BuildProfile::Debug, [Capability::ServerHttp]).unwrap();
        assert_eq!(manifest.advertised(), vec![Capability::ServerHttp]);
        let permit = manifest.enter(Capability::ServerHttp).unwrap();
        assert_eq!(permit.capability(), Capability::ServerHttp);
    }
}

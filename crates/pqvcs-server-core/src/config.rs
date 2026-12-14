//! Typed log configuration and binding validation.
//!
//! AT-04 is intentionally enforced in two layers. First, typed constructors
//! make width and emptiness mistakes unrepresentable. Second,
//! [`LogConfigBook`] validates every incoming configuration's
//! domain/repository/kind/pin binding *before* deciding whether it is an exact
//! duplicate that can be de-duplicated. De-duplication therefore cannot mask a
//! configuration conflict.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{DomainError, RefusalReason};
use crate::id::{AuthorityDomainId, GenesisPin, LogId, RepoLogId};

/// A signature policy profile accepted by an authority domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    /// Composite ML-DSA-87 + ECDSA P-384 profile.
    Default,
    /// Strict ML-DSA-87-only profile.
    Strict,
}

impl Profile {
    /// Every currently defined profile.
    pub const ALL: [Self; 2] = [Self::Default, Self::Strict];
}

/// A nonempty set of accepted profiles.
///
/// The backing collection is a `BTreeSet`, so ordering is deterministic and
/// duplicate *identical* profiles collapse. A `LogConfig` conflict is still a
/// conflict even if only this set differs; it is never silently unioned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProfileSet(BTreeSet<Profile>);

impl ProfileSet {
    /// Builds a nonempty profile set.
    pub fn new(profiles: impl IntoIterator<Item = Profile>) -> Result<Self, DomainError> {
        let set: BTreeSet<Profile> = profiles.into_iter().collect();
        if set.is_empty() {
            Err(DomainError::refused(RefusalReason::EmptyProfileSet))
        } else {
            Ok(Self(set))
        }
    }

    /// A set containing exactly one profile.
    pub fn singleton(profile: Profile) -> Self {
        Self(BTreeSet::from([profile]))
    }

    /// A set containing every currently defined profile.
    pub fn all() -> Self {
        Self(BTreeSet::from(Self::ALL_PROFILES))
    }

    const ALL_PROFILES: [Profile; 2] = Profile::ALL;

    /// Whether `profile` is present.
    pub fn contains(&self, profile: Profile) -> bool {
        self.0.contains(&profile)
    }

    /// Number of distinct profiles.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty. Valid construction makes this `false`.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates in deterministic profile order.
    pub fn iter(&self) -> impl Iterator<Item = Profile> + '_ {
        self.0.iter().copied()
    }
}

/// A monotone authority-era number. Era zero is the genesis era.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorityEra(u64);

impl AuthorityEra {
    /// The genesis era.
    pub const GENESIS: Self = Self(0);

    /// Wraps an era number.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The era number.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next era, or a bounded-domain error on overflow.
    pub fn successor(self) -> Result<Self, DomainError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(DomainError::refused(RefusalReason::BoundExceeded))
    }
}

/// What a configured log accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogKind {
    /// A repository landing log.
    Repo,
    /// An identity/approval log.
    Identity,
}

/// Complete fixed configuration of one concrete log instance.
///
/// All fields are part of the binding compared by [`LogConfigBook`]. In
/// particular, a matching `LogId` does not make differing repository, kind,
/// genesis-pin, era or profile values interchangeable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    authority_domain: AuthorityDomainId,
    log_id: LogId,
    repo_log_id: RepoLogId,
    genesis_pin: GenesisPin,
    profiles: ProfileSet,
    authority_era: AuthorityEra,
    kind: LogKind,
}

impl LogConfig {
    /// Constructs a typed log configuration. Width and nonempty-set validation
    /// have already happened in the typed arguments.
    pub const fn new(
        authority_domain: AuthorityDomainId,
        log_id: LogId,
        repo_log_id: RepoLogId,
        genesis_pin: GenesisPin,
        profiles: ProfileSet,
        authority_era: AuthorityEra,
        kind: LogKind,
    ) -> Self {
        Self {
            authority_domain,
            log_id,
            repo_log_id,
            genesis_pin,
            profiles,
            authority_era,
            kind,
        }
    }

    /// Validates this configuration's local invariants.
    ///
    /// Most invariants are type-level, but keeping this as an explicit fallible
    /// gate gives the registry one place where every configuration is checked
    /// before either conflict detection or exact-duplicate de-duplication.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.profiles.is_empty() {
            Err(DomainError::refused(RefusalReason::EmptyProfileSet))
        } else {
            Ok(())
        }
    }

    /// Sixteen-byte authority-domain identifier.
    pub const fn authority_domain(&self) -> AuthorityDomainId {
        self.authority_domain
    }

    /// Concrete log-instance identifier.
    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Repository-log identifier.
    pub const fn repo_log_id(&self) -> RepoLogId {
        self.repo_log_id
    }

    /// Genesis pin binding this log lineage.
    pub const fn genesis_pin(&self) -> GenesisPin {
        self.genesis_pin
    }

    /// Accepted profile set.
    pub const fn profiles(&self) -> &ProfileSet {
        &self.profiles
    }

    /// Authority era of this concrete log instance.
    pub const fn authority_era(&self) -> AuthorityEra {
        self.authority_era
    }

    /// Log kind.
    pub const fn kind(&self) -> LogKind {
        self.kind
    }
}

/// Whether insertion added a new binding or recognized an exact duplicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigInsertion {
    /// The configuration was not present and has been inserted.
    Inserted,
    /// The exact same configuration was already present; nothing changed.
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RepoKindEra {
    repo_log_id: RepoLogId,
    kind: LogKind,
    authority_era: AuthorityEra,
}

/// Validated log configurations indexed both ways needed by the core.
///
/// The book never silently unions or overwrites bindings. It indexes a
/// concrete `LogId` and the `(RepoLogId, LogKind, AuthorityEra)` slot that
/// names the log lineage position. Exact duplicates are de-duplicated only
/// after the incoming configuration has passed [`LogConfig::validate`] and a
/// full binding comparison.
#[derive(Debug, Clone, Default)]
pub struct LogConfigBook {
    by_log_id: BTreeMap<LogId, LogConfig>,
    by_repo_kind_era: BTreeMap<RepoKindEra, LogId>,
}

impl LogConfigBook {
    /// An empty configuration book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a book from configurations, applying AT-04 validation to every
    /// element before de-duplicating exact duplicates.
    pub fn from_configs(configs: impl IntoIterator<Item = LogConfig>) -> Result<Self, DomainError> {
        let mut book = Self::new();
        for config in configs {
            book.insert(config)?;
        }
        Ok(book)
    }

    /// Inserts or de-duplicates one configuration.
    ///
    /// Validation happens before either index is consulted for duplicate
    /// collapse. A conflict is reported with the first binding dimension that
    /// differs in domain, repository, kind, pin, era, profile and log-ID order.
    pub fn insert(&mut self, config: LogConfig) -> Result<ConfigInsertion, DomainError> {
        config.validate()?;

        if let Some(existing) = self.by_log_id.get(&config.log_id()) {
            if *existing == config {
                return Ok(ConfigInsertion::Duplicate);
            }
            return Err(DomainError::refused(binding_mismatch(existing, &config)));
        }

        let slot = RepoKindEra {
            repo_log_id: config.repo_log_id(),
            kind: config.kind(),
            authority_era: config.authority_era(),
        };
        if let Some(existing_log_id) = self.by_repo_kind_era.get(&slot) {
            if let Some(existing) = self.by_log_id.get(existing_log_id) {
                if *existing == config {
                    return Ok(ConfigInsertion::Duplicate);
                }
                return Err(DomainError::refused(binding_mismatch(existing, &config)));
            }
            return Err(DomainError::refused(RefusalReason::LogIdMismatch));
        }

        self.by_log_id.insert(config.log_id(), config.clone());
        self.by_repo_kind_era.insert(slot, config.log_id());
        Ok(ConfigInsertion::Inserted)
    }

    /// Looks up a concrete log by ID.
    pub fn get_by_log_id(&self, log_id: &LogId) -> Option<&LogConfig> {
        self.by_log_id.get(log_id)
    }

    /// Looks up a repository log slot.
    pub fn get_by_repo_kind_era(
        &self,
        repo_log_id: RepoLogId,
        kind: LogKind,
        authority_era: AuthorityEra,
    ) -> Option<&LogConfig> {
        let slot = RepoKindEra {
            repo_log_id,
            kind,
            authority_era,
        };
        self.by_repo_kind_era
            .get(&slot)
            .and_then(|log_id| self.by_log_id.get(log_id))
    }

    /// Looks up the repository log in any era. If multiple eras exist this
    /// deliberately returns `None`; callers must name the era rather than let
    /// an ordering accident choose one.
    pub fn get_repo_log(&self, repo_log_id: RepoLogId) -> Option<&LogConfig> {
        let mut found = None;
        for config in self.by_log_id.values() {
            if config.repo_log_id() == repo_log_id && config.kind() == LogKind::Repo {
                if found.is_some() {
                    return None;
                }
                found = Some(config);
            }
        }
        found
    }

    /// Number of concrete log configurations.
    pub fn len(&self) -> usize {
        self.by_log_id.len()
    }

    /// Whether no configurations are present.
    pub fn is_empty(&self) -> bool {
        self.by_log_id.is_empty()
    }

    /// Iterates configurations ordered by concrete log ID.
    pub fn iter(&self) -> impl Iterator<Item = &LogConfig> {
        self.by_log_id.values()
    }
}

fn binding_mismatch(existing: &LogConfig, incoming: &LogConfig) -> RefusalReason {
    if existing.authority_domain() != incoming.authority_domain() {
        RefusalReason::AuthorityDomainMismatch
    } else if existing.repo_log_id() != incoming.repo_log_id() {
        RefusalReason::RepoLogMismatch
    } else if existing.kind() != incoming.kind() {
        RefusalReason::LogKindMismatch
    } else if existing.genesis_pin() != incoming.genesis_pin() {
        RefusalReason::GenesisPinMismatch
    } else if existing.authority_era() != incoming.authority_era() {
        RefusalReason::AuthorityEraMismatch
    } else if existing.profiles() != incoming.profiles() {
        RefusalReason::ProfileSetMismatch
    } else {
        RefusalReason::LogIdMismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn byte_id<T>(byte: u8) -> T
    where
        T: FixedTestId,
    {
        T::make(byte)
    }

    trait FixedTestId {
        fn make(byte: u8) -> Self;
    }

    impl FixedTestId for AuthorityDomainId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 16])
        }
    }
    impl FixedTestId for LogId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 48])
        }
    }
    impl FixedTestId for RepoLogId {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 48])
        }
    }
    impl FixedTestId for GenesisPin {
        fn make(byte: u8) -> Self {
            Self::from_array([byte; 48])
        }
    }

    fn config(byte: u8) -> LogConfig {
        LogConfig::new(
            byte_id(byte),
            byte_id(byte),
            byte_id(byte),
            byte_id(byte),
            ProfileSet::all(),
            AuthorityEra::GENESIS,
            LogKind::Repo,
        )
    }

    #[test]
    fn exact_duplicates_dedup_only_after_validation() {
        let first = config(1);
        let mut book = LogConfigBook::new();
        assert_eq!(
            book.insert(first.clone()).unwrap(),
            ConfigInsertion::Inserted
        );
        assert_eq!(book.insert(first).unwrap(), ConfigInsertion::Duplicate);
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn same_log_id_conflicting_pin_is_not_deduplicated() {
        let first = config(1);
        let mut changed = config(1);
        changed = LogConfig::new(
            changed.authority_domain(),
            changed.log_id(),
            changed.repo_log_id(),
            GenesisPin::from_array([9; 48]),
            changed.profiles().clone(),
            changed.authority_era(),
            changed.kind(),
        );
        let mut book = LogConfigBook::new();
        book.insert(first).unwrap();
        assert_eq!(
            book.insert(changed).unwrap_err(),
            DomainError::refused(RefusalReason::GenesisPinMismatch)
        );
    }
}

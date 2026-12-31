use super::{
    AuthorityDomainId, AuthorityEra, ConfigInsertion, DomainError, ExternalLogPin, GenesisPin,
    LogConfig, LogConfigBook, LogId, LogKind, ProfileSet, RefusalReason, RepoLogId,
    ValidatedLogConfig,
};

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
        Self::from_array([byte; 16])
    }
}
impl FixedTestId for RepoLogId {
    fn make(byte: u8) -> Self {
        Self::from_array([byte; 16])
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

fn validated(config: &LogConfig) -> ValidatedLogConfig {
    let pin = ExternalLogPin::new(
        config.authority_domain(),
        config.log_id(),
        config.repo_log_id(),
        config.genesis_pin(),
        config.kind(),
    );
    pin.validate_config(config).expect("matching test pin")
}

#[test]
fn exact_duplicates_dedup_only_after_validation() {
    let first = config(1);
    let mut book = LogConfigBook::new();
    assert_eq!(
        book.insert(validated(&first)).unwrap(),
        ConfigInsertion::Inserted
    );
    assert_eq!(
        book.insert(validated(&first)).unwrap(),
        ConfigInsertion::Duplicate
    );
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
    book.insert(validated(&first)).unwrap();
    assert_eq!(
        book.insert(validated(&changed)).unwrap_err(),
        DomainError::refused(RefusalReason::GenesisPinMismatch)
    );
}

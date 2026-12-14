mod common;

use common::{config, digest, domain, genesis_pin, log_id, repo_log_id};
use pqvcs_server_core::{
    AuthorityDomainId, AuthorityEra, BoundedEffects, ConfigInsertion, Core, CoreEvent, CoreLimits,
    DomainError, Effect, GenesisPin, LandBegin, LogConfig, LogConfigBook, LogId, LogKind,
    OperationId, Profile, ProfileSet, RefusalReason, RepoLogId, ScheduledTaskKind, SignRequestId,
};

fn variant_config(
    domain_byte: u8,
    log_byte: u8,
    repo_byte: u8,
    pin_byte: u8,
    kind: LogKind,
) -> LogConfig {
    LogConfig::new(
        domain(domain_byte),
        log_id(log_byte),
        repo_log_id(repo_byte),
        genesis_pin(pin_byte),
        ProfileSet::all(),
        AuthorityEra::GENESIS,
        kind,
    )
}

#[test]
fn at04_positive_validated_exact_duplicates_dedup_deterministically() {
    let first = config(11);
    let mut book = LogConfigBook::new();
    assert_eq!(
        book.insert(first.clone()).expect("first insert"),
        ConfigInsertion::Inserted
    );
    assert_eq!(
        book.insert(first.clone()).expect("exact duplicate"),
        ConfigInsertion::Duplicate
    );
    assert_eq!(book.len(), 1);
    assert_eq!(book.get_by_log_id(&first.log_id()), Some(&first));
    assert_eq!(
        book.get_by_repo_kind_era(first.repo_log_id(), LogKind::Repo, AuthorityEra::GENESIS),
        Some(&first)
    );
    let iterated: Vec<_> = book.iter().cloned().collect();
    assert_eq!(iterated, vec![first]);
}

#[test]
fn at04_positive_core_uses_validated_repo_kind_era_binding_before_land() {
    let cfg = config(21);
    let repo = cfg.repo_log_id();
    let mut core = Core::new(CoreLimits::new(1024, 8, 50).expect("limits"));
    let mut effects = BoundedEffects::new(4).expect("effects");
    core.step(CoreEvent::ConfigureLog(cfg), &mut effects)
        .expect("configure valid log");

    let begin = LandBegin {
        operation: OperationId::new(1).expect("operation"),
        request_id: SignRequestId::from_u64(9),
        repo_log_id: repo,
        authority_era: AuthorityEra::GENESIS,
        entry_index: 0,
        entry_id: digest(31),
        envelope_hash: digest(32),
        entry_bytes: b"entry".to_vec(),
    };
    core.step(CoreEvent::BeginLand(begin), &mut effects)
        .expect("begin land");
    let emitted = effects.take();
    assert_eq!(emitted.len(), 2);
    assert!(matches!(
        emitted.first(),
        Some(Effect::Schedule {
            delay_ms: 50,
            kind: ScheduledTaskKind::OperationTimeout,
            ..
        })
    ));
    assert!(matches!(
        emitted.get(1),
        Some(Effect::StorageCreate { bytes, .. }) if bytes == b"entry"
    ));
}

#[test]
fn at04_mutant_same_log_id_with_domain_repo_kind_or_pin_conflict_is_rejected_before_dedup() {
    let cases = [
        (
            variant_config(90, 1, 1, 1, LogKind::Repo),
            RefusalReason::AuthorityDomainMismatch,
        ),
        (
            variant_config(1, 1, 91, 1, LogKind::Repo),
            RefusalReason::RepoLogMismatch,
        ),
        (
            variant_config(1, 1, 1, 1, LogKind::Identity),
            RefusalReason::LogKindMismatch,
        ),
        (
            variant_config(1, 1, 1, 92, LogKind::Repo),
            RefusalReason::GenesisPinMismatch,
        ),
    ];
    for (incoming, reason) in cases {
        let mut book = LogConfigBook::new();
        book.insert(config(1)).expect("first config");
        assert_eq!(
            book.insert(incoming)
                .expect_err("conflict must be rejected"),
            DomainError::refused(reason),
            "reason for conflict"
        );
        assert_eq!(book.len(), 1);
    }
}

#[test]
fn at04_mutant_same_repo_kind_era_with_different_log_id_is_rejected() {
    let incoming = variant_config(2, 77, 2, 2, LogKind::Repo);
    let mut book = LogConfigBook::new();
    book.insert(config(2)).expect("first config");
    assert_eq!(
        book.insert(incoming).expect_err("log id conflict"),
        DomainError::refused(RefusalReason::LogIdMismatch)
    );
}

#[test]
fn at04_mutant_profile_difference_is_conflict_not_silent_union_or_dedup() {
    let first = config(5);
    let incoming = LogConfig::new(
        first.authority_domain(),
        first.log_id(),
        first.repo_log_id(),
        first.genesis_pin(),
        ProfileSet::singleton(Profile::Strict),
        first.authority_era(),
        first.kind(),
    );
    let mut book = LogConfigBook::new();
    book.insert(first).expect("first config");
    assert_eq!(
        book.insert(incoming).expect_err("profile conflict"),
        DomainError::refused(RefusalReason::ProfileSetMismatch)
    );
}

#[test]
fn at04_mutant_prior_exact_dedup_does_not_hide_a_later_conflict() {
    let exact = config(6);
    let conflict = LogConfig::new(
        exact.authority_domain(),
        exact.log_id(),
        exact.repo_log_id(),
        GenesisPin::from_array([99; 48]),
        exact.profiles().clone(),
        exact.authority_era(),
        exact.kind(),
    );
    let result = LogConfigBook::from_configs(vec![exact.clone(), exact, conflict]);
    assert_eq!(
        result.expect_err("later conflict must survive exact dedup"),
        DomainError::refused(RefusalReason::GenesisPinMismatch)
    );
}

#[test]
fn at04_type_widths_are_enforced_at_the_boundary() {
    assert!(AuthorityDomainId::from_slice(&[1; 15]).is_err());
    assert!(AuthorityDomainId::from_slice(&[1; 16]).is_ok());
    assert!(LogId::from_slice(&[1; 47]).is_err());
    assert!(RepoLogId::from_slice(&[1; 49]).is_err());
}

#[test]
fn at04_ambiguous_unversioned_repo_lookup_is_not_imagined() {
    let first = config(7);
    let later = LogConfig::new(
        first.authority_domain(),
        LogId::from_array([70; 48]),
        first.repo_log_id(),
        first.genesis_pin(),
        first.profiles().clone(),
        AuthorityEra::new(1),
        first.kind(),
    );
    let book = LogConfigBook::from_configs(vec![first.clone(), later]).expect("two eras");
    assert!(book.get_repo_log(first.repo_log_id()).is_none());
    assert_eq!(
        book.get_by_repo_kind_era(first.repo_log_id(), LogKind::Repo, AuthorityEra::GENESIS),
        Some(&first)
    );
}

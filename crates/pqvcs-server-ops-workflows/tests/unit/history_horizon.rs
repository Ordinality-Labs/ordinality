use pqvcs_server_ops_workflows::unpublished_work::HARD_MAX_JOURNAL_EVENTS;

use pqvcs_server_ops_workflows::history_horizon::{
    qualify_history_horizon, HistoryHorizonError, HistoryHorizonExecution,
    HistoryHorizonIncomplete, HorizonCase, HorizonCaseFact, HorizonObservation,
    HorizonQualificationReport, ALARM_PROBE_EVENT_LIMIT, HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
    REQUIRED_HELD_BACKUP_BYTES, REQUIRED_MONITOR_TICKET_LIMIT, REQUIRED_NO_LAND_ROUNDS,
    SETTLEMENT_CONSUMED_BYTES, SETTLEMENT_CONSUMED_EVENTS, SETTLEMENT_DIRECT_BYTES,
    SETTLEMENT_DIRECT_EVENTS, SETTLEMENT_HEADROOM_BYTES, SETTLEMENT_HEADROOM_EVENTS,
};

fn fact(case: HorizonCase, observation: HorizonObservation) -> HorizonCaseFact {
    HorizonCaseFact { case, observation }
}

fn valid_facts() -> Vec<HorizonCaseFact> {
    vec![
        fact(
            HorizonCase::BoundedNoLandChurn,
            HorizonObservation::BoundedNoLandChurn {
                rounds: REQUIRED_NO_LAND_ROUNDS,
                ordinary_groups: 0,
                idle_pairs_committed: 8,
                monitor_tickets_committed: 8,
                committed_journal_events: 16,
                committed_cold_bundle_bytes: 448,
            },
        ),
        fact(
            HorizonCase::EmptyMonitorLog,
            HorizonObservation::EmptyMonitorLog {
                intake_tree_size: 0,
                outstanding_tickets: 0,
                response_includes_ticket: false,
                exact_retry_after_restart: true,
            },
        ),
        fact(
            HorizonCase::FullMonitorLog,
            HorizonObservation::FullMonitorLog {
                ticket_limit: REQUIRED_MONITOR_TICKET_LIMIT,
                outstanding_tickets: REQUIRED_MONITOR_TICKET_LIMIT,
                overflow_refusal_code: "ERR_STOP_OBSERVATION_RETENTION_EXHAUSTED".to_owned(),
                first_ticket_exact_after_refusal: true,
                mutation_free_refusal: true,
            },
        ),
        fact(
            HorizonCase::HoldAndBackup,
            HorizonObservation::HoldAndBackup {
                backup_bytes_reserved: REQUIRED_HELD_BACKUP_BYTES,
                held_across_restart: true,
                settled_after_recovery: true,
                exact_terminal_retry: true,
                backup_installed: true,
                backup_restored: true,
                hold_fence_refusal_code: "ERR_BACKUP_REDACTED_RESURRECTION".to_owned(),
            },
        ),
        fact(
            HorizonCase::ColdExport,
            HorizonObservation::ColdExport {
                byte_len: 1_024,
                bundle_digest: [7; 48],
                reread_bundle_digest: [7; 48],
                manifest_hash: [8; 48],
                reread_manifest_hash: [8; 48],
                strict_items: 1,
                complete: true,
            },
        ),
        fact(
            HorizonCase::AlarmBeforeIrreversibleCap,
            HorizonObservation::AlarmBeforeIrreversibleCap {
                event_limit: ALARM_PROBE_EVENT_LIMIT,
                warning_events: 15,
                warning_percent: 75,
                inhibit_events: 18,
                inhibit_percent: 90,
                inhibit_refusal_code: "ERR_UNPUBLISHED_ORDINARY_INHIBITED".to_owned(),
                refusal_mutated_storage: false,
                cap_reached_when_alarm_first_observed: false,
            },
        ),
        fact(
            HorizonCase::ReserveSettlement,
            HorizonObservation::ReserveSettlement {
                direct_journal_events: SETTLEMENT_DIRECT_EVENTS,
                direct_cold_bundle_bytes: SETTLEMENT_DIRECT_BYTES,
                reserved_headroom_events: SETTLEMENT_HEADROOM_EVENTS,
                reserved_headroom_bytes: SETTLEMENT_HEADROOM_BYTES,
                consumed_headroom_events: SETTLEMENT_CONSUMED_EVENTS,
                consumed_headroom_bytes: SETTLEMENT_CONSUMED_BYTES,
                committed_journal_events: 4,
                committed_cold_bundle_bytes: 400,
                projected_after_events: 4,
                projected_after_bytes: 400,
                unused_released_events: 1,
                unused_released_bytes: 100,
                exact_retry: true,
            },
        ),
        fact(
            HorizonCase::JournalOccurrence65537,
            HorizonObservation::JournalOccurrence65537 {
                accepted_journal_events: HARD_MAX_JOURNAL_EVENTS,
                attempted_occurrence: HARD_MAX_JOURNAL_EVENTS + 1,
                refusal_code: "ERR_HISTORY_HORIZON_REACHED".to_owned(),
                refusal_resource_journal_events: true,
                signing_gate_closed: true,
                storage_mutated: false,
            },
        ),
    ]
}

fn evidence(facts: &[HorizonCaseFact]) -> HistoryHorizonExecution<'_> {
    HistoryHorizonExecution {
        schema_version: HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
        facts,
    }
}

fn incomplete_details(
    result: Result<HorizonQualificationReport, HistoryHorizonError>,
) -> HistoryHorizonIncomplete {
    match result {
        Err(HistoryHorizonError::Incomplete(incomplete)) => *incomplete,
        Ok(report) => panic!("unexpected qualification success: {report:?}"),
    }
}

#[test]
fn positive_complete_history_horizon_evidence_passes() {
    let facts = valid_facts();
    let report = qualify_history_horizon(&evidence(&facts)).expect("valid evidence");
    assert_eq!(report.cases, 8);
    assert_eq!(report.no_land_rounds, REQUIRED_NO_LAND_ROUNDS);
    assert_eq!(report.monitor_ticket_limit, REQUIRED_MONITOR_TICKET_LIMIT);
    assert_eq!(report.backup_bytes, REQUIRED_HELD_BACKUP_BYTES);
    assert_eq!(report.cold_export_bytes, 1_024);
    assert_eq!(report.hard_journal_events, HARD_MAX_JOURNAL_EVENTS);
}

#[test]
fn wrong_schema_missing_duplicate_and_mismatched_cases_fail_closed() {
    let facts = valid_facts();
    let wrong = HistoryHorizonExecution {
        schema_version: "wrong",
        facts: &facts,
    };
    let incomplete = incomplete_details(qualify_history_horizon(&wrong));
    assert!(incomplete.wrong_schema_version);

    let missing = &facts[1..];
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(missing)));
    assert_eq!(incomplete.missing_cases, vec!["bounded-no-land-churn"]);

    let mut duplicated = facts.clone();
    duplicated.push(facts[0].clone());
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&duplicated)));
    assert_eq!(incomplete.duplicate_cases, vec!["bounded-no-land-churn"]);

    let mut mismatched = facts.clone();
    mismatched[0].observation = mismatched[1].observation.clone();
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&mismatched)));
    assert_eq!(
        incomplete.mismatched_observations,
        vec!["empty-monitor-log"]
    );
    assert!(incomplete.missing_cases.is_empty());
}

#[test]
fn no_land_churn_mutants_fail() {
    for mutate in [0u8, 1, 2, 3] {
        let mut facts = valid_facts();
        let HorizonObservation::BoundedNoLandChurn {
            rounds,
            ordinary_groups,
            idle_pairs_committed,
            committed_journal_events,
            ..
        } = &mut facts[0].observation
        else {
            panic!("fixture shape");
        };
        match mutate {
            0 => *rounds = 0,
            1 => *ordinary_groups = 1,
            2 => *idle_pairs_committed = 0,
            _ => *committed_journal_events = 0,
        }
        let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .iter()
            .any(|fact| fact.starts_with("bounded-no-land-churn:")));
    }
}

#[test]
fn monitor_log_mutants_fail() {
    let mut facts = valid_facts();
    let HorizonObservation::FullMonitorLog {
        overflow_refusal_code,
        ..
    } = &mut facts[2].observation
    else {
        panic!("fixture shape");
    };
    *overflow_refusal_code = "ERR_OTHER".to_owned();
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"full-monitor-log:overflowRefusalCode".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::EmptyMonitorLog {
        response_includes_ticket,
        ..
    } = &mut facts[1].observation
    else {
        panic!("fixture shape");
    };
    *response_includes_ticket = true;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"empty-monitor-log:responseIncludesTicket".to_owned()));
}

#[test]
fn hold_backup_and_cold_export_mutants_fail() {
    let mut facts = valid_facts();
    let HorizonObservation::HoldAndBackup {
        backup_restored, ..
    } = &mut facts[3].observation
    else {
        panic!("fixture shape");
    };
    *backup_restored = false;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"hold-and-backup:backupRestored".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::ColdExport {
        reread_bundle_digest,
        ..
    } = &mut facts[4].observation
    else {
        panic!("fixture shape");
    };
    reread_bundle_digest[0] ^= 1;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"cold-export:bundleDigest".to_owned()));
}

#[test]
fn alarm_settlement_and_boundary_mutants_fail_exactly() {
    let mut facts = valid_facts();
    let HorizonObservation::AlarmBeforeIrreversibleCap {
        cap_reached_when_alarm_first_observed,
        ..
    } = &mut facts[5].observation
    else {
        panic!("fixture shape");
    };
    *cap_reached_when_alarm_first_observed = true;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"alarm-before-irreversible-cap:capReachedBeforeAlarm".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::ReserveSettlement {
        unused_released_events,
        ..
    } = &mut facts[6].observation
    else {
        panic!("fixture shape");
    };
    *unused_released_events = 0;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"reserve-settlement:unusedReleasedEvents".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::JournalOccurrence65537 {
        attempted_occurrence,
        ..
    } = &mut facts[7].observation
    else {
        panic!("fixture shape");
    };
    *attempted_occurrence = HARD_MAX_JOURNAL_EVENTS;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"journal-occurrence-65537:attemptedOccurrence".to_owned()));
}

#[test]
fn settlement_comparison_is_overflow_free() {
    let mut facts = valid_facts();
    let HorizonObservation::ReserveSettlement {
        direct_journal_events,
        consumed_headroom_events,
        committed_journal_events,
        ..
    } = &mut facts[6].observation
    else {
        panic!("fixture shape");
    };
    *direct_journal_events = u64::MAX;
    *consumed_headroom_events = 1;
    *committed_journal_events = 0;
    let incomplete = incomplete_details(qualify_history_horizon(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .iter()
        .any(|fact| fact.starts_with("reserve-settlement:")));
}

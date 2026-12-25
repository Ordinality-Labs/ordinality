use pqvcs_server_identity::identity_v2::{RecoverySuffix, Replacement};

// Feature: m4-server-core, Evidence AT-15: recovery claim redemption is
// countered, generation-exact, complete and non-mutating on refusal.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_identity::identity_v2::{decode, Clear, IdentityPin, RecoveryRow, TAG};
use pqvcs_server_identity::recovery_claim::{
    encode_suffix, plan_redeem, ClaimEdge, ClaimError, InstalledState, LineageInfo, RedeemPlan,
};
use pqvcs_wire_test_support::wire as e;
use std::collections::{BTreeMap, BTreeSet};

const A: [u8; 16] = [0x0a; 16];
const B: [u8; 16] = [0x0b; 16];
const C: [u8; 16] = [0x0c; 16];
const D: [u8; 16] = [0x0d; 16];
const FRESH: [u8; 16] = [0x66; 16];
const KEY_A: [u8; 48] = [0x1a; 48];
const KEY_B: [u8; 48] = [0x1b; 48];

const AB: ClaimEdge = ClaimEdge {
    issuer: A,
    target: B,
};
const BA: ClaimEdge = ClaimEdge {
    issuer: B,
    target: A,
};
const CB: ClaimEdge = ClaimEdge {
    issuer: C,
    target: B,
};
const CD: ClaimEdge = ClaimEdge {
    issuer: C,
    target: D,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedState {
    counter: u64,
    lineages: BTreeMap<[u8; 16], LineageInfo>,
    stop_edges: BTreeMap<ClaimEdge, u64>,
    used_lineages: BTreeSet<[u8; 16]>,
    used_keys: BTreeSet<[u8; 48]>,
}

impl OwnedState {
    fn view(&self) -> InstalledState<'_> {
        InstalledState {
            counter: self.counter,
            lineages: &self.lineages,
            stop_edges: &self.stop_edges,
            used_lineages: &self.used_lineages,
            used_keys: &self.used_keys,
        }
    }
}

fn lineage(key: [u8; 48], stop_gen: u64) -> LineageInfo {
    LineageInfo {
        current_key: key,
        stop_gen,
        expired: false,
        removed: false,
        activated: true,
    }
}

fn positive_state() -> OwnedState {
    OwnedState {
        counter: 4,
        lineages: BTreeMap::from([(A, lineage(KEY_A, 1)), (B, lineage(KEY_B, 2))]),
        stop_edges: BTreeMap::from([(AB, 2), (BA, 1)]),
        used_lineages: BTreeSet::from([A, B]),
        used_keys: BTreeSet::from([KEY_A, KEY_B]),
    }
}

fn positive_suffix() -> RecoverySuffix {
    RecoverySuffix {
        counter: 4,
        current_recovery_policy: [0x77; 48],
        credential_owner: [0x78; 16],
        rows: vec![
            RecoveryRow {
                lineage: A,
                current_key: KEY_A,
                expected_stop_gen: 1,
                disposition: 1,
            },
            RecoveryRow {
                lineage: B,
                current_key: KEY_B,
                expected_stop_gen: 2,
                disposition: 2,
            },
        ],
        replacement: None,
        clears: vec![
            Clear {
                issuer: A,
                target: B,
                exact_generation: 2,
            },
            Clear {
                issuer: B,
                target: A,
                exact_generation: 1,
            },
        ],
        next_notice_pk: b"notice".to_vec(),
    }
}

fn replacement(fresh_lineage: [u8; 16]) -> Replacement {
    Replacement {
        fresh_lineage,
        typed_pk: b"typed-pk".to_vec(),
        principal: 1,
        purpose_mask: 1,
        not_before_ms: 10,
        not_after_ms: 20,
    }
}

fn suffix_with_replacement() -> RecoverySuffix {
    let mut suffix = positive_suffix();
    suffix.replacement = Some(replacement(FRESH));
    suffix
}

fn apply_plan(state: &mut OwnedState, plan: &RedeemPlan) {
    state.counter = plan.new_counter;
    for lineage in &plan.revoked_lineages {
        if let Some(info) = state.lineages.get_mut(lineage) {
            info.removed = true;
        }
    }
    for lineage in &plan.restored_lineages {
        if let Some(info) = state.lineages.get_mut(lineage) {
            info.removed = false;
        }
    }
    for edge in &plan.edges_to_delete {
        state.stop_edges.remove(edge);
    }
    if let Some(replacement) = &plan.replacement_to_install {
        state.used_lineages.insert(replacement.fresh_lineage);
    }
}

fn assert_refusal(state: &OwnedState, suffix: &RecoverySuffix, want: ClaimError) {
    let before = state.clone();
    let got = plan_redeem(&state.view(), suffix).expect_err("claim must be refused");
    assert_eq!(got, want);
    assert_eq!(state, &before, "refusal mutated the installed state");
}

fn pin() -> IdentityPin {
    IdentityPin {
        domain: [0xd0; 16],
        identity_log: [0x1d; 16],
        expected_generation: None,
    }
}

fn identity_prefix() -> Vec<u8> {
    let mut out = TAG.to_vec();
    out.extend_from_slice(&e::sh_strict(0x01));
    out.extend_from_slice(&e::d(0xd0));
    out.extend_from_slice(&e::d(0x1d));
    out.extend_from_slice(&e::d(0xac));
    out.extend_from_slice(&e::d(0x11));
    out.extend_from_slice(&e::u(1));
    out.extend_from_slice(&e::u(8));
    out.extend_from_slice(&e::u(2));
    out.extend_from_slice(&e::u(7));
    out.extend_from_slice(&e::k(0x22));
    out.extend_from_slice(&e::b(b""));
    out.extend_from_slice(&e::u(0));
    out.extend_from_slice(&e::u(0));
    out.extend_from_slice(&e::u(0));
    out.extend_from_slice(&e::b(b""));
    out.extend_from_slice(&e::b(b"recovery-pk"));
    out
}

fn identity_record(suffix_bytes: &[u8]) -> Vec<u8> {
    let mut out = identity_prefix();
    out.extend_from_slice(suffix_bytes);
    out.push(0);
    out
}

fn encode_err(suffix: &RecoverySuffix) -> WireError {
    encode_suffix(suffix).expect_err("suffix must be refused")
}

#[test]
fn positive_vector_redeems_once_and_later_stop_can_stop_b() {
    let mut state = positive_state();
    let suffix = positive_suffix();
    let before = state.clone();

    let plan = plan_redeem(&state.view(), &suffix).expect("positive claim");
    assert_eq!(state, before, "planning itself mutated state");
    assert_eq!(plan.new_counter, 5);
    assert_eq!(plan.revoked_lineages, vec![A]);
    assert_eq!(plan.restored_lineages, vec![B]);
    assert_eq!(plan.edges_to_delete, vec![AB, BA]);
    assert_eq!(plan.replacement_to_install, None);

    apply_plan(&mut state, &plan);
    assert_eq!(state.counter, 5);
    assert!(!state.stop_edges.contains_key(&AB));
    assert!(!state.stop_edges.contains_key(&BA));
    assert_eq!(state.lineages.get(&A).map(|info| info.removed), Some(true));

    state.stop_edges.insert(CB, 3);
    if let Some(info) = state.lineages.get_mut(&B) {
        info.stop_gen = 3;
    }
    assert_eq!(state.stop_edges.get(&CB), Some(&3));

    let replay = plan_redeem(&state.view(), &suffix).expect_err("replay must be refused");
    assert_eq!(
        replay,
        ClaimError::CounterMismatch {
            expected: 5,
            got: 4
        }
    );
}

#[test]
fn valid_replacement_is_included_in_plan() {
    let state = positive_state();
    let suffix = suffix_with_replacement();
    let before = state.clone();

    let plan = plan_redeem(&state.view(), &suffix).expect("replacement claim");
    assert_eq!(state, before);
    assert_eq!(plan.replacement_to_install, suffix.replacement);
}

#[test]
fn counter_errors_are_exact_and_non_mutating() {
    let state = positive_state();
    let mut mismatch = positive_suffix();
    mismatch.counter = 3;
    assert_refusal(
        &state,
        &mismatch,
        ClaimError::CounterMismatch {
            expected: 4,
            got: 3,
        },
    );

    let mut overflow_state = positive_state();
    overflow_state.counter = u64::MAX;
    let mut overflow = positive_suffix();
    overflow.counter = u64::MAX;
    assert_refusal(&overflow_state, &overflow, ClaimError::CounterOverflow);
}

#[test]
fn row_errors_are_exact_and_non_mutating() {
    let state = positive_state();

    let mut unknown = positive_suffix();
    unknown.rows.first_mut().expect("positive row").lineage = [0x7f; 16];
    assert_refusal(&state, &unknown, ClaimError::UnknownLineage);

    let mut stale_key = positive_suffix();
    stale_key
        .rows
        .first_mut()
        .expect("positive row")
        .current_key = [0xee; 48];
    assert_refusal(&state, &stale_key, ClaimError::StaleKey);

    let mut stale_stop = positive_suffix();
    stale_stop
        .rows
        .first_mut()
        .expect("positive row")
        .expected_stop_gen = 99;
    assert_refusal(&state, &stale_stop, ClaimError::StaleStopGeneration);

    let mut expired_state = positive_state();
    expired_state
        .lineages
        .get_mut(&B)
        .expect("B lineage")
        .expired = true;
    assert_refusal(
        &expired_state,
        &positive_suffix(),
        ClaimError::RestoreExpired,
    );

    let mut pending_state = positive_state();
    pending_state
        .lineages
        .get_mut(&B)
        .expect("B lineage")
        .activated = false;
    assert_refusal(
        &pending_state,
        &positive_suffix(),
        ClaimError::RestorePending,
    );
}

#[test]
fn replacement_errors_are_exact_and_non_mutating() {
    let state = positive_state();

    let mut used = positive_suffix();
    used.replacement = Some(replacement(A));
    assert_refusal(&state, &used, ClaimError::ReplacementLineageUsed);

    let removed_lineage = [0x7e; 16];
    let mut tombstoned = positive_state();
    tombstoned.lineages.insert(
        removed_lineage,
        LineageInfo {
            current_key: [0x1e; 48],
            stop_gen: 8,
            expired: false,
            removed: true,
            activated: true,
        },
    );
    tombstoned.used_lineages.insert(removed_lineage);
    let mut on_removed = positive_suffix();
    on_removed.replacement = Some(replacement(removed_lineage));
    assert_refusal(
        &tombstoned,
        &on_removed,
        ClaimError::ReplacementOnRemovedLineage,
    );
}

#[test]
fn clear_errors_are_exact_and_non_mutating() {
    let state = positive_state();

    let mut stale = positive_suffix();
    stale
        .clears
        .first_mut()
        .expect("positive clear")
        .exact_generation = 99;
    assert_refusal(&state, &stale, ClaimError::ClearStale { edge: AB });

    let mut unknown = positive_suffix();
    unknown.clears.first_mut().expect("positive clear").issuer = C;
    assert_refusal(&state, &unknown, ClaimError::ClearUnknownEdge);

    let mut incomplete = positive_suffix();
    incomplete.clears.pop().expect("second clear");
    assert_refusal(
        &state,
        &incomplete,
        ClaimError::ClearIncomplete { edge: BA },
    );

    let mut foreign_state = positive_state();
    foreign_state.stop_edges.insert(CD, 9);
    let mut foreign = positive_suffix();
    foreign.clears.push(Clear {
        issuer: C,
        target: D,
        exact_generation: 9,
    });
    assert_refusal(
        &foreign_state,
        &foreign,
        ClaimError::ClearForeign { edge: CD },
    );
}

#[test]
fn claim_error_codes_are_stable() {
    let cases = [
        (
            ClaimError::CounterMismatch {
                expected: 0,
                got: 1,
            },
            "ERR_RECOVERY_CLAIM_COUNTER_MISMATCH",
        ),
        (
            ClaimError::CounterOverflow,
            "ERR_RECOVERY_CLAIM_COUNTER_OVERFLOW",
        ),
        (
            ClaimError::UnknownLineage,
            "ERR_RECOVERY_CLAIM_UNKNOWN_LINEAGE",
        ),
        (ClaimError::StaleKey, "ERR_RECOVERY_CLAIM_STALE_KEY"),
        (
            ClaimError::StaleStopGeneration,
            "ERR_RECOVERY_CLAIM_STALE_STOP_GENERATION",
        ),
        (
            ClaimError::RestoreExpired,
            "ERR_RECOVERY_CLAIM_RESTORE_EXPIRED",
        ),
        (
            ClaimError::ReplacementLineageUsed,
            "ERR_RECOVERY_CLAIM_REPLACEMENT_LINEAGE_USED",
        ),
        (
            ClaimError::ReplacementOnRemovedLineage,
            "ERR_RECOVERY_CLAIM_REPLACEMENT_ON_REMOVED_LINEAGE",
        ),
        (
            ClaimError::ClearStale { edge: AB },
            "ERR_RECOVERY_CLAIM_CLEAR_STALE",
        ),
        (
            ClaimError::ClearUnknownEdge,
            "ERR_RECOVERY_CLAIM_CLEAR_UNKNOWN_EDGE",
        ),
        (
            ClaimError::ClearIncomplete { edge: AB },
            "ERR_RECOVERY_CLAIM_CLEAR_INCOMPLETE",
        ),
        (
            ClaimError::ClearForeign { edge: AB },
            "ERR_RECOVERY_CLAIM_CLEAR_FOREIGN",
        ),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code);
        assert_eq!(error.to_string(), code);
    }
}

#[test]
fn encode_round_trips_through_full_identity_decode() {
    let suffix = suffix_with_replacement();
    let encoded = encode_suffix(&suffix).expect("encode");
    let record = identity_record(&encoded);

    let decoded = decode(&record, &ProfileSet::all(), &pin()).expect("identity decode");
    let decoded_suffix = decoded.recovery.as_ref().expect("recovery suffix");
    assert_eq!(decoded_suffix, &suffix);
    assert_eq!(
        encode_suffix(decoded_suffix).expect("re-encode"),
        encoded,
        "encode(decode(x)) must reproduce x byte-for-byte"
    );
}

#[test]
fn encode_rejects_unsorted_duplicate_and_bad_rows_exactly() {
    const INVALID: WireErrorKind = WireErrorKind::InvalidValue;

    let mut unsorted = suffix_with_replacement();
    unsorted.rows.reverse();
    assert_eq!(
        encode_err(&unsorted),
        WireError {
            kind: INVALID,
            offset: 176,
            field: "recovery.rows",
        }
    );

    let mut duplicate = suffix_with_replacement();
    let first = duplicate.rows.first().expect("first row").clone();
    *duplicate.rows.get_mut(1).expect("second row") = first;
    assert_eq!(
        encode_err(&duplicate),
        WireError {
            kind: INVALID,
            offset: 176,
            field: "recovery.rows",
        }
    );

    let mut bad_disposition = suffix_with_replacement();
    bad_disposition
        .rows
        .first_mut()
        .expect("first row")
        .disposition = 3;
    assert_eq!(
        encode_err(&bad_disposition),
        WireError {
            kind: INVALID,
            offset: 171,
            field: "recovery.row.disposition",
        }
    );
}

#[test]
fn encode_rejects_replacement_nb_greater_or_equal_na_exactly() {
    let mut suffix = suffix_with_replacement();
    let replacement = suffix.replacement.as_mut().expect("replacement");
    replacement.not_before_ms = 20;
    replacement.not_after_ms = 20;

    assert_eq!(
        encode_err(&suffix),
        WireError {
            kind: WireErrorKind::InvalidValue,
            offset: 327,
            field: "replacement.na",
        }
    );
}

#[test]
fn truncated_encoded_list_is_wire_error_and_yields_no_plan() {
    let suffix = suffix_with_replacement();
    let encoded = encode_suffix(&suffix).expect("encode");
    let record = identity_record(&encoded);
    let cut = identity_prefix().len().saturating_add(340);
    let truncated = &record[..cut];

    let error = decode(truncated, &ProfileSet::all(), &pin()).expect_err("truncated list");
    assert_eq!(error.kind, WireErrorKind::Malformed);
    assert_eq!(error.field, "recovery.clears");

    let decoded_suffix = decode(truncated, &ProfileSet::all(), &pin())
        .ok()
        .and_then(|identity| identity.recovery);
    assert!(
        decoded_suffix.is_none(),
        "without a decoded suffix there is no input from which to build a plan"
    );
}

use pqvcs_server_error::error::RefusalReason;

use pqvcs_server_ops_workflows::reserved_hash::ReservedHashFamily;

// Feature: m4-server-core, Property AT-13/AT-C11: reserved hash families refuse exactly

#[test]
fn exact_spellings_parse_to_their_family() {
    assert_eq!(
        ReservedHashFamily::parse("hashtranslation/v1"),
        Ok(ReservedHashFamily::HashTranslationV1)
    );
    assert_eq!(
        ReservedHashFamily::parse("hashmigration/v1"),
        Ok(ReservedHashFamily::HashMigrationV1)
    );
}

#[test]
fn every_single_edit_of_a_valid_spelling_is_malformed() {
    for family in ReservedHashFamily::ALL {
        let good = family.tag();
        let mut mutants = vec![
            String::new(),
            good.to_uppercase(),
            format!(" {good}"),
            format!("{good} "),
            format!("{good}\n"),
            format!("{good}\0"),
            format!("{good}x"),
            good.replace("/v1", "/v2"),
            good.replace("/v1", "/V1"),
            good.replace("/v1", "v1"),
            good.replace('/', "-"),
            good.trim_end_matches("/v1").to_string(),
            good.chars().take(good.len().saturating_sub(1)).collect(),
        ];
        mutants.push(good.replacen('o', "0", 1));
        for bad in mutants {
            assert_eq!(
                ReservedHashFamily::parse(&bad),
                Err(RefusalReason::MalformedInput),
                "mutant {bad:?} of {good}"
            );
        }
    }
}

#[test]
fn neighbouring_reserved_tags_are_not_these_families() {
    for other in [
        "tag/v1",
        "coauthorattestation/v1",
        "deppointer/v1",
        "logfreeze/v1",
        "segmentgenesis/v1",
        "workspace/v1",
        "workattempt/v1",
        "workcheckpoint/v1",
        "localop/v2",
        "capsule/v1",
    ] {
        assert_eq!(
            ReservedHashFamily::parse(other),
            Err(RefusalReason::MalformedInput),
            "{other}"
        );
    }
}

#[test]
fn emission_and_admission_always_refuse() {
    for family in ReservedHashFamily::ALL {
        assert_eq!(family.emit(), Err(RefusalReason::CapabilityUnavailable));
        for payload in [&b""[..], b"\x00", family.tag().as_bytes()] {
            assert_eq!(
                family.admit(payload),
                Err(RefusalReason::CapabilityUnavailable)
            );
        }
    }
}

#[test]
fn tags_are_unique() {
    assert_ne!(
        ReservedHashFamily::HashTranslationV1.tag(),
        ReservedHashFamily::HashMigrationV1.tag()
    );
}

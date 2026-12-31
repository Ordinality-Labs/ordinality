//! Unit tests for blast-radius budget preference keys, profile fields, and validation.

use super::{parse_agent_budget_limit, AgentProfileField, BlastRadiusBudget};
use crate::prefs::{LayeredPreferences, PrefKey, Preferences};

#[test]
fn blast_radius_pref_keys_and_profile_fields_round_trip() {
    for raw in [
        "agent.default_max_files",
        "agent.default_max_lines",
        "agent.default_max_bytes",
        "agent.profile.ci.max_files",
        "agent.profile.ci.max_lines",
        "agent.profile.ci.max_bytes",
    ] {
        let key = PrefKey::parse(raw).expect(raw);
        assert_eq!(key.as_key_string(), raw);
        assert_eq!(key.builtin_default(), None);
    }

    let parsed = Preferences::parse(
        b"agent.default_max_files = 10\n\
          agent.default_max_lines = 500\n\
          agent.default_max_bytes = 65536\n\
          agent.profile.ci.max_files = 3\n\
          agent.profile.ci.max_lines = 120\n\
          agent.profile.ci.max_bytes = 4096\n",
    )
    .unwrap();
    assert_eq!(parsed.get(&PrefKey::AgentDefaultMaxFiles), Some("10"));
    assert_eq!(parsed.get(&PrefKey::AgentDefaultMaxLines), Some("500"));
    assert_eq!(parsed.get(&PrefKey::AgentDefaultMaxBytes), Some("65536"));
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::MaxFiles,
        }),
        Some("3")
    );
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::MaxLines,
        }),
        Some("120")
    );
    assert_eq!(
        parsed.get(&PrefKey::AgentProfile {
            name: "ci".to_owned(),
            field: AgentProfileField::MaxBytes,
        }),
        Some("4096")
    );

    let empty = LayeredPreferences::default();
    assert_eq!(empty.effective_get(&PrefKey::AgentDefaultMaxFiles), None);
    assert_eq!(empty.effective_get(&PrefKey::AgentDefaultMaxLines), None);
    assert_eq!(empty.effective_get(&PrefKey::AgentDefaultMaxBytes), None);
    assert!(BlastRadiusBudget::default().is_unbounded());
    assert!(!BlastRadiusBudget {
        max_files: Some(1),
        ..BlastRadiusBudget::default()
    }
    .is_unbounded());
}

#[test]
fn blast_radius_budget_limit_rejects_zero_negative_and_invalid_values() {
    assert_eq!(parse_agent_budget_limit("k", "1", "max_files").unwrap(), 1);
    assert_eq!(
        parse_agent_budget_limit("k", "18446744073709551615", "max_files").unwrap(),
        u64::MAX
    );

    for bad in [
        "",
        "0",
        "-1",
        "+5",
        " 5",
        "5 ",
        "10k",
        "abc",
        "18446744073709551616",
    ] {
        assert!(
            parse_agent_budget_limit("agent.default_max_files", bad, "max_files").is_err(),
            "expected error for {bad:?}"
        );
    }

    for bad_line in [
        "agent.default_max_files = 0\n",
        "agent.default_max_lines = -5\n",
        "agent.default_max_bytes = 10kb\n",
        "agent.profile.ci.max_files = 0\n",
        "agent.profile.ci.max_lines = nope\n",
        "agent.profile.ci.max_bytes = \n",
    ] {
        assert!(
            Preferences::parse(bad_line.as_bytes()).is_err(),
            "expected Preferences::parse to reject {bad_line:?}"
        );
    }
}

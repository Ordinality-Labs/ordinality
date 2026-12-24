use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::common::{
    array, unsupported_assertion, CaseExecution, ChannelObservation, PostgresObservation,
    BACKUP_CUSTODY_LOGICAL_ID,
};

pub(crate) fn extract_assertion_details(
    case: &Value,
    assertion_map: &BTreeMap<String, String>,
    suite: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let Some(detail) = assertion_map.get(id) else {
            return unsupported_assertion(suite, id);
        };
        details.insert(id.to_owned(), detail.clone());
    }
    Ok(details)
}

pub(crate) enum CustodySequenceMode {
    BackupCustodyJournalHead,
    WitnessOperatorChannels,
    Explicit(Vec<String>),
}

pub(crate) struct CaseExecutionInput<'a> {
    pub(crate) before_pg: &'a PostgresObservation,
    pub(crate) after_pg: &'a PostgresObservation,
    pub(crate) channels: &'a [ChannelObservation],
    pub(crate) durable_effect_count: u64,
    pub(crate) assertion_details: BTreeMap<String, String>,
    pub(crate) extra_digests: Option<(&'static str, &'a [String])>,
    pub(crate) include_postgres_tls_refs: bool,
    pub(crate) custody_sequences: CustodySequenceMode,
    pub(crate) faults_injected: Vec<String>,
}

pub(crate) fn build_unified_case_execution(input: CaseExecutionInput<'_>) -> CaseExecution {
    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": input.before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": input.after_pg.resolution_digest, "freshConnection": true}),
    ];
    let custody_sequences = match input.custody_sequences {
        CustodySequenceMode::BackupCustodyJournalHead => input
            .channels
            .iter()
            .filter(|channel| channel.logical_id == BACKUP_CUSTODY_LOGICAL_ID)
            .map(|channel| format!("journal-head-reread:{}", channel.response_digest))
            .collect(),
        CustodySequenceMode::WitnessOperatorChannels => input
            .channels
            .iter()
            .filter(|channel| channel.logical_id.starts_with("WITNESS-OP-"))
            .map(|channel| format!("{}:{}", channel.logical_id, channel.response_digest))
            .collect(),
        CustodySequenceMode::Explicit(sequences) => sequences,
    };
    for channel in input.channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
    }
    if let Some((kind, digests)) = input.extra_digests {
        for digest in digests {
            evidence_refs.push(json!({"kind": kind, "digest": digest}));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": input.before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": input.after_pg.resolution_digest}),
    );
    if input.include_postgres_tls_refs {
        evidence_refs.push(
            json!({"kind": "postgresql-tls-endpoint-record", "digest": input.before_pg.tls_endpoint_digest}),
        );
        evidence_refs.push(
            json!({"kind": "postgresql-tls-session-record", "digest": input.before_pg.tls_session_digest}),
        );
    }
    CaseExecution {
        before_state_digest: input.before_pg.state_digest.clone(),
        after_state_digest: input.after_pg.state_digest.clone(),
        durable_effect_count: input.durable_effect_count,
        assertion_details: input.assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", input.before_pg.resolution_digest),
            format!("postgres-after:{}", input.after_pg.resolution_digest),
            format!(
                "postgres-tls-session:{}",
                input.before_pg.tls_session_digest
            ),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", input.before_pg.state_digest),
            format!("after:{}", input.after_pg.state_digest),
        ],
        faults_injected: input.faults_injected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pg(prefix: &str) -> PostgresObservation {
        PostgresObservation {
            resolution_digest: format!("sha384:{prefix}-resolution"),
            state_digest: format!("sha384:{prefix}-state"),
            fresh_fact: format!("{prefix}-fresh"),
            tls_endpoint_digest: format!("sha384:{prefix}-tls-endpoint"),
            tls_session_digest: format!("sha384:{prefix}-tls-session"),
            tls_fact: format!("{prefix}-tls"),
        }
    }

    fn sample_channel(logical_id: &str, suffix: &str) -> ChannelObservation {
        ChannelObservation {
            logical_id: logical_id.to_owned(),
            outcome: "ok".to_owned(),
            response_digest: format!("sha384:{suffix}-resp"),
            endpoint_record_digest: format!("sha384:{suffix}-ep"),
            endpoint_fact: format!("{suffix}-fact"),
        }
    }

    #[test]
    fn unified_builder_standard_variant_preserves_order_and_tls_refs() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel(BACKUP_CUSTODY_LOGICAL_ID, "backup"),
        ];
        let extra = vec!["sha384:extra-1".to_owned(), "sha384:extra-2".to_owned()];
        let mut details = BTreeMap::new();
        details.insert("A-1".to_owned(), "verified".to_owned());

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 2,
            assertion_details: details.clone(),
            extra_digests: Some(("policy-activation-record", &extra)),
            include_postgres_tls_refs: true,
            custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
            faults_injected: vec!["fault-a".to_owned()],
        });

        assert_eq!(exec.before_state_digest, "sha384:before-state");
        assert_eq!(exec.after_state_digest, "sha384:after-state");
        assert_eq!(exec.durable_effect_count, 2);
        assert_eq!(exec.assertion_details, details);
        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:backup-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:backup-resp"}),
                json!({"kind": "policy-activation-record", "digest": "sha384:extra-1"}),
                json!({"kind": "policy-activation-record", "digest": "sha384:extra-2"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
                json!({"kind": "postgresql-tls-endpoint-record", "digest": "sha384:before-tls-endpoint"}),
                json!({"kind": "postgresql-tls-session-record", "digest": "sha384:before-tls-session"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:backup-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.database_sequences,
            vec![
                "postgres-before:sha384:before-resolution",
                "postgres-after:sha384:after-resolution",
                "postgres-tls-session:sha384:before-tls-session",
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec!["journal-head-reread:sha384:backup-resp"]
        );
        assert_eq!(
            exec.state_before_after,
            vec!["before:sha384:before-state", "after:sha384:after-state"]
        );
        assert_eq!(exec.faults_injected, vec!["fault-a"]);
    }

    #[test]
    fn unified_builder_protected_variant_omits_pg_tls_refs_and_uses_witness_channels() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel("WITNESS-OP-01", "wit1"),
            sample_channel("WITNESS-OP-02", "wit2"),
        ];

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 1,
            assertion_details: BTreeMap::new(),
            extra_digests: None,
            include_postgres_tls_refs: false,
            custody_sequences: CustodySequenceMode::WitnessOperatorChannels,
            faults_injected: Vec::new(),
        });

        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit1-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit1-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit2-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit2-resp"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit1-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit2-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec![
                "WITNESS-OP-01:sha384:wit1-resp",
                "WITNESS-OP-02:sha384:wit2-resp",
            ]
        );
    }

    #[test]
    fn unified_builder_witness_variant_omits_pg_tls_refs_and_uses_explicit_custody() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel("WITNESS-OP-01", "wit1"),
        ];

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 0,
            assertion_details: BTreeMap::new(),
            extra_digests: None,
            include_postgres_tls_refs: false,
            custody_sequences: CustodySequenceMode::Explicit(vec![
                "WITNESS-OP-01:sha384:status-digest".to_owned(),
            ]),
            faults_injected: Vec::new(),
        });

        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit1-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit1-resp"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit1-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec!["WITNESS-OP-01:sha384:status-digest"]
        );
    }

    #[test]
    fn extract_assertion_details_validates_present_missing_id_and_unregistered() {
        let mut map = BTreeMap::new();
        map.insert("A-1".to_owned(), "ok".to_owned());

        let valid_case = json!({"assertions": [{"id": "A-1"}]});
        let extracted =
            extract_assertion_details(&valid_case, &map, "protected").expect("valid assertion");
        assert_eq!(extracted.get("A-1").map(String::as_str), Some("ok"));

        let missing_id_case = json!({"assertions": [{}]});
        let err = extract_assertion_details(&missing_id_case, &map, "protected")
            .expect_err("missing id must fail");
        assert_eq!(err, "ERR_M8_ADAPTER_CASE: assertion id absent");

        let unknown_case = json!({"assertions": [{"id": "A-999"}]});
        let err = extract_assertion_details(&unknown_case, &map, "witness")
            .expect_err("unknown assertion must fail");
        assert_eq!(
            err,
            "ERR_M8_ADAPTER_UNSUPPORTED: no real witness execution is registered for assertion A-999"
        );
    }
}

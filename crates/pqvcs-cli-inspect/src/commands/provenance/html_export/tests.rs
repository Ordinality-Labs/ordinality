use std::collections::BTreeSet;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::log::ReadReport;

use super::super::super::verify::ObjectKindCounts;
use super::super::{
    AgentGroup, DelegatorTrust, HumanGroup, ProvenanceReport, RevisionInfo, VerifySummary,
    ADVISORY_NOTE,
};

fn test_key(byte: u8) -> KeyId {
    match KeyId::from_slice(&[byte; 48]) {
        Some(key) => key,
        None => unreachable!("48-byte array is always a valid KeyId"),
    }
}

fn sample_report() -> ProvenanceReport {
    ProvenanceReport {
        revset: "main..@\"<tag>".to_owned(),
        verification: VerifySummary {
            operations: 5,
            signers: Vec::new(),
            objects: 12,
            object_counts: ObjectKindCounts::default(),
            not_decoded: 0,
            report: ReadReport {
                unrecovered_tail_offset: 0,
                unrecovered_tail_bytes: 0,
            },
        },
        warnings: vec!["warning with <script>\"'\x07".to_owned()],
        human_signers: vec![HumanGroup {
            key_id: test_key(0x11),
            is_you: true,
            label: Some("alice</script>\"'\x1b[31m".to_owned()),
            trusted: true,
            revoked: false,
            revocation_reason: None,
            revisions: vec![RevisionInfo {
                op_position: 2,
                change_id_prefix: "abcdefgh".to_owned(),
                revision_prefix: "11223344".to_owned(),
                revision_id: "1122334455667788".to_owned(),
                description: b"fix <script>alert('x')</script>".to_vec(),
            }],
            changed_files: BTreeSet::from([b"src/<lib>\"'.rs".to_vec()]),
        }],
        agent_runs: vec![AgentGroup {
            run_id: vec![0xaa, 0xbb, 0xcc, 0xdd],
            key_id: test_key(0x22),
            workload: Some(b"local:coder\"<x>".to_vec()),
            delegator: DelegatorTrust {
                key_id: Some(test_key(0x33)),
                label: Some("bob".to_owned()),
                trusted: false,
                revoked: true,
                revocation_reason: Some("rotated <key>".to_owned()),
            },
            revisions: vec![RevisionInfo {
                op_position: 1,
                change_id_prefix: "mnopqrst".to_owned(),
                revision_prefix: "99887766".to_owned(),
                revision_id: "9988776655443322".to_owned(),
                description: b"agent change".to_vec(),
            }],
            changed_files: BTreeSet::from([b"src/agent.rs".to_vec()]),
        }],
    }
}

#[test]
fn provenance_html_includes_filters_advisory_note_and_escapes_untrusted_text() {
    let html = super::render_html(&sample_report());
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(html.contains("VERIFIED OFFLINE"));
    assert!(html.contains("data-trust=\"trusted\""));
    assert!(html.contains("data-trust=\"untrusted\""));
    assert!(html.contains("data-trust=\"revoked\""));
    assert!(html.contains("data-kind=\"human\""));
    assert!(html.contains("data-kind=\"agent\""));
    assert!(html.contains(&pqvcs_cli_core::html_viewer::escape_html(ADVISORY_NOTE)));
    assert!(!html.contains("<script>alert("));
    assert!(!html.contains("alice</script>"));
    assert!(html.contains("\\x1b[31m"));
    assert!(html.contains("\\x07"));
    assert!(html.contains("ord undo --run aabbccdd"));
}

use super::{render_styled, write_projection_json, ProofEnvelope, ProofRecord, RecordKind, Style};
use pqvcs_wire_proofs::change_proof::{PccField, PccValue};

fn record(kind: RecordKind, fields: &[(u64, PccValue)]) -> ProofRecord {
    ProofRecord {
        kind,
        fields: fields
            .iter()
            .map(|(id, value)| PccField {
                id: *id,
                value: value.clone(),
            })
            .collect(),
    }
}

fn sample() -> ProofEnvelope {
    ProofEnvelope {
        version: pqvcs_wire_proofs::change_proof::ProofVersion::V1,
        records: vec![
            record(
                RecordKind::Header,
                &[
                    (1, PccValue::Bytes(b"pqvcs/change-proof/v1".to_vec())),
                    (2, PccValue::Bytes(vec![0x11; 48])),
                ],
            ),
            record(
                RecordKind::Repository,
                &[(2, PccValue::Bytes(vec![0x22; 16]))],
            ),
            record(
                RecordKind::Proposal,
                &[
                    (1, PccValue::Bytes(vec![0x33; 48])),
                    (3, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                    (9, PccValue::Bytes(vec![0x44; 48])),
                ],
            ),
            record(
                RecordKind::Warrant,
                &[
                    (1, PccValue::Bool(true)),
                    (3, PccValue::Bytes(vec![0x55; 48])),
                    (13, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                ],
            ),
            record(
                RecordKind::Publication,
                &[
                    (1, PccValue::Bytes(b"git-colocation".to_vec())),
                    (2, PccValue::Bytes(b"refs/heads/main".to_vec())),
                    (9, PccValue::Bool(true)),
                    (10, PccValue::Bytes(b"published".to_vec())),
                ],
            ),
            record(
                RecordKind::Result,
                &[
                    (2, PccValue::Bytes(b"ERR_ACW_SCOPE".to_vec())),
                    (3, PccValue::Bytes(b"warrant.paths".to_vec())),
                    (5, PccValue::Bytes(b"producer-status-bytes".to_vec())),
                ],
            ),
        ],
        transport_digest: [0; 48],
    }
}

#[test]
fn proof_show_human_snapshot_is_diagnostic_and_includes_first_refusal() {
    let rendered = render_styled(&sample(), Style::plain());
    let id = |byte: u8, count: usize| hex::encode(vec![byte; count]);
    let proof_digest = hex::encode([0; 48]);
    let expected = format!(
        concat!(
            "diagnostic proof projection (not a verification result)\n",
            "Schema:                pqvcs/change-proof/v1\n",
            "Producer status claim: producer-status-bytes\n",
            "\n",
            "IDs:\n",
            "  bundle_id:       {bundle}\n",
            "  proof_digest:    {proof_digest}\n",
            "  repository_id:   {repository}\n",
            "  change_id:       {change}\n",
            "  proposal_digest: {proposal}\n",
            "  warrant_id:      {warrant}\n",
            "\n",
            "Evidence statuses (unverified):\n",
            "  repository      present_unverified\n",
            "  proposal        present_unverified\n",
            "  policy          present_unverified\n",
            "  warrant         present_unverified\n",
            "  authorization   present_unverified\n",
            "  integration     present_unverified\n",
            "  durability      present_unverified\n",
            "  publication     present_unverified\n",
            "\n",
            "Warrant scope:\n",
            "  present: true\n",
            "  paths:\n",
            "    - src/lib.rs\n",
            "\n",
            "Publication:\n",
            "  kind:             git-colocation\n",
            "  target_ref:       refs/heads/main\n",
            "  before_git_head:  (none)\n",
            "  after_git_commit: (none)\n",
            "  git_tree:         (none)\n",
            "  ordinal_head:     (none)\n",
            "  mapping_record:   (none)\n",
            "  receipt:          (none)\n",
            "  reread:           true\n",
            "  producer_status:  published\n",
            "\n",
            "First refusal:\n",
            "  source: producer_result_record\n",
            "  code:   ERR_ACW_SCOPE\n",
            "  field:  warrant.paths\n",
        ),
        bundle = id(0x11, 48),
        proof_digest = proof_digest,
        repository = id(0x22, 16),
        change = id(0x33, 48),
        proposal = id(0x44, 48),
        warrant = id(0x55, 48),
    );
    assert_eq!(rendered, expected);
    assert!(rendered.contains("ERR_ACW_SCOPE"));
    assert!(rendered.contains("src/lib.rs"));
    assert!(!rendered.contains("\"accepted\""));
    assert!(!rendered.contains('\x1b'));
}

#[test]
fn proof_show_render_styled_emits_ansi_and_preserves_plain_parity() {
    let env = sample();
    let plain = render_styled(&env, Style::plain());
    assert!(plain.contains("diagnostic proof projection (not a verification result)"));
    assert!(!plain.contains('\x1b'));

    let colored = render_styled(&env, Style::colored());
    assert!(colored.contains("\x1b[1;33mdiagnostic proof projection"));
    assert!(colored.contains("\x1b[1mIDs:\x1b[0m"));
    assert!(colored.contains("\x1b[1;33mpresent_unverified\x1b[0m"));
    assert!(colored.contains("\x1b[35msrc/lib.rs\x1b[0m"));
    assert!(colored.contains("\x1b[1;31mERR_ACW_SCOPE\x1b[0m"));
    assert!(colored.contains("\x1b[1;31mwarrant.paths\x1b[0m"));
}

fn render_projection_json(envelope: &ProofEnvelope) -> String {
    let mut w = crate::json::JsonWriter::with_capacity(512);
    w.object(|obj| write_projection_json(obj, envelope));
    w.into_string()
}

#[test]
fn proof_show_json_shape_never_exposes_acceptance_as_verified() {
    let json = render_projection_json(&sample());
    assert!(json.starts_with("{\"diagnostic_only\":true,"));
    for key in [
        "ids",
        "evidence_statuses",
        "producer_status_claim",
        "warrant_scope",
        "publication",
        "first_refusal",
    ] {
        assert!(json.contains(&format!("\"{key}\":")));
    }
    assert!(json.contains("producer_result_record"));
    assert!(!json.contains("\"accepted\""));
}

#[test]
fn proof_show_omits_an_ok_result_from_first_refusal() {
    let mut envelope = sample();
    let result = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        .unwrap();
    result.fields.retain(|field| field.id != 2 && field.id != 3);
    result.fields.push(PccField {
        id: 2,
        value: PccValue::Bytes(b"OK".to_vec()),
    });
    result.fields.push(PccField {
        id: 3,
        value: PccValue::Bytes(Vec::new()),
    });
    assert!(render_projection_json(&envelope).ends_with("\"first_refusal\":null}"));
}

#[test]
fn proof_show_html_is_strictly_diagnostic_and_escapes_untrusted_inputs() {
    use std::path::Path;

    let mut envelope = sample();
    if let Some(warrant) = envelope
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Warrant)
    {
        warrant.fields.retain(|f| f.id != 13);
        warrant.fields.push(PccField {
            id: 13,
            value: PccValue::BytesList(vec![b"src/</script><img src=x>\"'\x1b[31m.rs".to_vec()]),
        });
    }
    let html = super::html_export::render_html(&envelope, Path::new("dir/bundle\"<test>.ocp"));
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(html.contains("DIAGNOSTIC ONLY (UNVERIFIED)"));
    assert!(html.contains("diagnostic_only: true"));
    assert!(!html.contains("ACCEPTED (EXIT 0)"));
    assert!(!html.contains("class=\"badge badge-ok\""));
    assert!(html.contains("ord proof verify"));
    assert!(html.contains("refs/heads/main"));
    assert!(html.contains("ERR_ACW_SCOPE"));
    assert!(!html.contains("<img src=x>"));
    assert!(!html.contains("</script><img"));
    assert!(html.contains("\\x1b[31m"));
}

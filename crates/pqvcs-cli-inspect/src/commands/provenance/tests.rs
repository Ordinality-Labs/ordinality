use super::{render_text_styled, BTreeSet, KeyId, RevisionInfo, Style, ADVISORY_NOTE};
use pqvcs_kernel::log::ReadReport;

fn sample_report() -> super::ProvenanceReport {
    let human_key = KeyId::from_slice(&[0x11; 48]).unwrap();
    let agent_key = KeyId::from_slice(&[0x22; 48]).unwrap();
    let human_files = BTreeSet::from([b"src/main.rs".to_vec()]);
    let mut agent_files = BTreeSet::new();
    agent_files.insert(b"docs/[evil](http://x)_*`a`.md".to_vec());
    super::ProvenanceReport {
        revset: "main..@".to_owned(),
        verification: super::VerifySummary {
            operations: 4,
            signers: Vec::new(),
            objects: 12,
            object_counts: super::verify::ObjectKindCounts::default(),
            not_decoded: 0,
            report: ReadReport {
                unrecovered_tail_bytes: 0,
                unrecovered_tail_offset: 0,
            },
        },
        warnings: Vec::new(),
        human_signers: vec![super::HumanGroup {
            key_id: human_key,
            is_you: true,
            label: None,
            trusted: false,
            revoked: false,
            revocation_reason: None,
            revisions: vec![RevisionInfo {
                op_position: 1,
                change_id_prefix: "kmnopqrs".to_owned(),
                revision_prefix: "abcdef012345".to_owned(),
                revision_id: "sha384:abcdef012345".to_owned(),
                description: b"human edit\n<script>".to_vec(),
            }],
            changed_files: human_files,
        }],
        agent_runs: vec![super::AgentGroup {
            run_id: vec![0xaa; 16],
            key_id: agent_key,
            workload: Some(b"local:bot_*[1]".to_vec()),
            delegator: super::DelegatorTrust::default(),
            revisions: vec![RevisionInfo {
                op_position: 2,
                change_id_prefix: "tuvwxyzl".to_owned(),
                revision_prefix: "012345abcdef".to_owned(),
                revision_id: "sha384:012345abcdef".to_owned(),
                description: b"agent `edit`".to_vec(),
            }],
            changed_files: agent_files,
        }],
    }
}

#[test]
fn escape_markdown_escapes_control_bytes_and_markdown_metacharacters() {
    assert_eq!(
        super::escape_markdown(b"a_b*c`d[e](f)<g>|h\n\x1b"),
        "a\\_b\\*c\\`d\\[e\\](f)\\<g\\>\\|h\\x0a\\x1b"
    );
}

#[test]
fn render_text_markdown_and_json_include_all_sections_and_escaping() {
    let report = sample_report();

    let text = render_text_styled(&report, Style::plain());
    assert!(text.contains("Provenance for main..@ (2 revisions: 1 human, 1 agent)"));
    assert!(text.contains("Verification: verified offline (4 operations, 0 signers, 12 objects)"));
    assert!(text.contains(ADVISORY_NOTE));
    assert!(text.contains("you 111111111111"));
    assert!(text.contains("run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(text.contains("human edit\\x0a<script>"));
    assert!(text.contains("local:bot_*[1]"));

    let md = super::render_markdown(&report);
    assert!(md.contains("## Provenance Summary (main..@)"));
    assert!(md.contains("### Human Signers"));
    assert!(md.contains("### Agent Runs"));
    assert!(md.contains(ADVISORY_NOTE));
    assert!(md.contains("human edit\\x0a\\<script\\>"));
    assert!(md.contains("docs/\\[evil\\](http://x)\\_\\*\\`a\\`.md"));
    assert!(md.contains("local:bot\\_\\*\\[1\\]"));

    let envelope = super::json::success_stream("provenance", 1024, |w| {
        w.object(|obj| super::write_report_json(obj, &report));
    });
    assert!(envelope.starts_with(
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"provenance\",\"ok\":true,\"data\":{"
    ));
    assert!(envelope.contains("\"status\":\"verified\""));
    assert!(envelope.contains("\"human_revisions\":1"));
    assert!(envelope.contains("\"agent_revisions\":1"));
    assert!(envelope.contains("\"run_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""));
}

#[test]
fn render_text_styled_emits_ansi_when_colored_and_matches_plain_when_plain() {
    let report = sample_report();
    let plain = render_text_styled(&report, Style::plain());
    assert!(plain.contains("Provenance for main..@"));
    assert!(!plain.contains('\x1b'));

    let colored = render_text_styled(&report, Style::colored());
    assert!(colored.contains("\x1b[1mProvenance for\x1b[0m"));
    assert!(colored.contains("\x1b[1;36mmain..@\x1b[0m"));
    assert!(colored.contains("\x1b[1;32mverified offline\x1b[0m"));
    assert!(colored.contains("\x1b[32myou\x1b[0m"));
    assert!(colored.contains("\x1b[1;35mkmnopqrs\x1b[0m"));
    assert!(colored.contains("\x1b[35msrc/main.rs\x1b[0m"));
    assert!(colored.contains("\x1b[36maaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x1b[0m"));

    let md = super::render_markdown(&report);
    assert!(!md.contains('\x1b'));
}

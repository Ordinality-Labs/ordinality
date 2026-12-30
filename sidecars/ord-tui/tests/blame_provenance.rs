use std::path::PathBuf;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::model::{BlameData, BlameDelegator, BlameLine, BlameProvenance, FileListData};
use ord_tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

#[test]
fn blame_deserializes_legacy_and_provenance_payloads() {
    let legacy_json = r#"{
        "revision": "rev1",
        "path": "src/lib.rs",
        "lines": [
            {
                "line_number": 1,
                "change_id": "chg_11112222",
                "revision": "rev1",
                "timestamp": "2026-05-01T00:00:00Z",
                "signer": "alice",
                "content": "fn main() {}"
            }
        ]
    }"#;
    let legacy: BlameData = serde_json::from_str(legacy_json).expect("legacy blame JSON");
    assert_eq!(legacy.lines.len(), 1);
    assert_eq!(legacy.lines[0].provenance, None);
    assert_eq!(legacy.lines[0].signer, "alice");

    let enriched_json = r#"{
        "revision": "rev2",
        "path": "src/lib.rs",
        "lines": [
            {
                "line_number": 1,
                "change_id": "chg_aaaa1111",
                "revision": "rev2",
                "timestamp": "2026-05-02T00:00:00Z",
                "signer": "agent 42424242 ci-bot",
                "provenance": {
                    "signer_kind": "agent",
                    "key_id": "bbbb",
                    "key_id_prefix": "bbbb",
                    "is_local_device": false,
                    "label": null,
                    "trusted": true,
                    "revoked": false,
                    "revocation_reason": null,
                    "trust_status": "trusted",
                    "operation_tag": null,
                    "run_id": "4242",
                    "run_id_prefix": "4242",
                    "workload": "ci-bot",
                    "delegator": {
                        "key_id": "aaaa",
                        "key_id_prefix": "aaaa",
                        "label": "alice-laptop",
                        "trusted": true,
                        "revoked": false,
                        "revocation_reason": null,
                        "trust_status": "trusted"
                    }
                },
                "content": "let x = 1;"
            }
        ]
    }"#;
    let enriched: BlameData = serde_json::from_str(enriched_json).expect("enriched blame JSON");
    assert_eq!(enriched.lines.len(), 1);
    let prov = enriched.lines[0]
        .provenance
        .as_ref()
        .expect("expected provenance");
    assert_eq!(prov.signer_kind, "agent");
    assert_eq!(prov.trust_status, "trusted");
    assert_eq!(prov.workload.as_deref(), Some("ci-bot"));
    assert_eq!(
        prov.delegator,
        Some(BlameDelegator {
            key_id: Some("aaaa".to_owned()),
            key_id_prefix: Some("aaaa".to_owned()),
            label: Some("alice-laptop".to_owned()),
            trusted: true,
            revoked: false,
            revocation_reason: None,
            trust_status: "trusted".to_owned(),
        })
    );
}

#[test]
fn render_blame_displays_distinct_provenance_indicators() {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new(client, None);
    app.active_tab = Tab::Blame;
    app.files = FileListData {
        revision: "rev5".to_owned(),
        files: vec!["src/app.rs".to_owned()],
        conflicted: vec![],
    };
    app.blame = BlameData {
        revision: "rev5".to_owned(),
        path: "src/app.rs".to_owned(),
        lines: vec![
            BlameLine {
                line_number: 1,
                change_id: "chg_1111aaaa".to_owned(),
                revision: "rev1".to_owned(),
                timestamp: "2026-05-01T00:00:00Z".to_owned(),
                signer: "alice".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    trusted: true,
                    trust_status: "trusted".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human trusted".to_owned(),
            },
            BlameLine {
                line_number: 2,
                change_id: "chg_2222bbbb".to_owned(),
                revision: "rev2".to_owned(),
                timestamp: "2026-05-02T00:00:00Z".to_owned(),
                signer: "bob".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    trusted: false,
                    trust_status: "untrusted".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human untrusted".to_owned(),
            },
            BlameLine {
                line_number: 3,
                change_id: "chg_3333cccc".to_owned(),
                revision: "rev3".to_owned(),
                timestamp: "2026-05-03T00:00:00Z".to_owned(),
                signer: "charlie".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "human".to_owned(),
                    revoked: true,
                    revocation_reason: Some("lost-key".to_owned()),
                    trust_status: "revoked".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "human revoked".to_owned(),
            },
            BlameLine {
                line_number: 4,
                change_id: "chg_4444dddd".to_owned(),
                revision: "rev4".to_owned(),
                timestamp: "2026-05-04T00:00:00Z".to_owned(),
                signer: "agent ci-bot".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "agent".to_owned(),
                    trusted: true,
                    trust_status: "trusted".to_owned(),
                    workload: Some("ci-bot".to_owned()),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "agent trusted".to_owned(),
            },
            BlameLine {
                line_number: 5,
                change_id: "chg_5555eeee".to_owned(),
                revision: "rev5".to_owned(),
                timestamp: "2026-05-05T00:00:00Z".to_owned(),
                signer: "working copy".to_owned(),
                provenance: Some(BlameProvenance {
                    signer_kind: "working_copy".to_owned(),
                    trust_status: "unsaved".to_owned(),
                    ..BlameProvenance::default()
                }),
                origin_path: None,
                content: "unsaved line".to_owned(),
            },
            BlameLine {
                line_number: 6,
                change_id: "chg_6666ffff".to_owned(),
                revision: "rev6".to_owned(),
                timestamp: "2026-05-06T00:00:00Z".to_owned(),
                signer: "legacy".to_owned(),
                provenance: None,
                origin_path: None,
                content: "legacy line".to_owned(),
            },
        ],
    };

    let backend = TestBackend::new(140, 20);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| ui::draw(frame, &app)).unwrap();

    let buf = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            rendered.push_str(buf[(x, y)].symbol());
        }
        rendered.push('\n');
    }

    assert!(
        rendered.contains("[H:ok]"),
        "missing [H:ok] in:\n{rendered}"
    );
    assert!(rendered.contains("[H:?]"), "missing [H:?] in:\n{rendered}");
    assert!(rendered.contains("[H:!]"), "missing [H:!] in:\n{rendered}");
    assert!(
        rendered.contains("[A:ok]"),
        "missing [A:ok] in:\n{rendered}"
    );
    assert!(rendered.contains("[WC]"), "missing [WC] in:\n{rendered}");
    assert!(rendered.contains("[?:?]"), "missing [?:?] in:\n{rendered}");
}

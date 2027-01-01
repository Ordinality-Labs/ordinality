//! Unit tests for `render_context_text` covering status banners, rescues,
//! path issue lists, colocated git alerts, and list truncation caps.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;

use super::collect::{ContextPacket, IdentitySection};
use super::render::render_context_text;
use crate::commands::status::{
    rebase::RebaseStatus, GitObservation, PathReason, PortabilityItem, RescueItem, StatusReport,
    TooLargeItem,
};
use crate::term::Style;

fn empty_packet_with_status(status: StatusReport) -> ContextPacket {
    ContextPacket {
        identity: IdentitySection {
            repo_root: "/tmp/repo".to_owned(),
            workspace: "default".to_owned(),
            working_copy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            parent: None,
            parent_prefix: None,
            git_colocated: true,
        },
        paths: Vec::new(),
        agent: None,
        status: Some(status),
        diffstat: None,
        branches: None,
        log: None,
        workspaces: None,
    }
}

#[test]
fn render_context_text_surfaces_rebase_rescues_path_issues_git_alerts_and_warnings() {
    let status = StatusReport {
        working_copy: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        working_copy_prefix: "aaaaaaaa".to_owned(),
        parent: None,
        parent_prefix: None,
        git: Some((
            GitObservation::Unavailable("git not found"),
            View::new(
                ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc"),
                Vec::new(),
            )
            .unwrap(),
        )),
        bisect: None,
        rebase: Some(RebaseStatus {
            state: "paused",
            current_head: "sha384:1111111111111111".to_owned(),
            current_head_prefix: "sha384:11111111".to_owned(),
            original_view: "sha384:2222222222222222".to_owned(),
            original_view_prefix: "sha384:22222222".to_owned(),
            remaining_steps: 2,
        }),
        changes: Vec::new(),
        conflicts: Vec::new(),
        unmaterialized: vec![PathReason {
            path: b"locked/a.txt".to_vec(),
            reason: b"permission denied".to_vec(),
        }],
        pending: vec![PathReason {
            path: b"pending/b.txt".to_vec(),
            reason: b"busy".to_vec(),
        }],
        too_large: vec![TooLargeItem {
            path: b"assets/huge.bin".to_vec(),
            bytes: 20_000_000,
        }],
        submodules: Vec::new(),
        lfs_missing: Vec::new(),
        rescues: vec![RescueItem {
            change_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            change_id_prefix: "bbbbbbbb".to_owned(),
            files_count: 3,
            summary: "rescued".to_owned(),
        }],
        portability: vec![PortabilityItem {
            path: b"CON.txt".to_vec(),
            reason: "Windows reserved name",
        }],
        warnings: vec!["skipped nested repository at sub".to_owned()],
    };

    let packet = empty_packet_with_status(status);
    let rendered = render_context_text(&packet, Style::plain());

    assert!(
        rendered.contains("rebase: paused (head sha384:11111111, 2 remaining steps)"),
        "{rendered}"
    );
    assert!(
        rendered.contains("status: 0 change(s), 0 conflict(s), 1 rescue(s), 1 warning(s)"),
        "{rendered}"
    );
    assert!(
        rendered.contains("unmaterialized paths:")
            && rendered.contains("locked/a.txt: permission denied"),
        "{rendered}"
    );
    assert!(
        rendered.contains("pending paths:") && rendered.contains("pending/b.txt: busy"),
        "{rendered}"
    );
    assert!(
        rendered.contains("too large to add automatically:")
            && rendered.contains("assets/huge.bin (20000000 bytes)"),
        "{rendered}"
    );
    assert!(
        rendered.contains("rescues:") && rendered.contains("rescued 3 files into bbbbbbbb"),
        "{rendered}"
    );
    assert!(
        rendered.contains("portability warnings:")
            && rendered.contains("CON.txt: Windows reserved name"),
        "{rendered}"
    );
    assert!(
        rendered.contains("git:") && rendered.contains("bridge off: git not found"),
        "{rendered}"
    );
    assert!(
        rendered.contains("warnings:") && rendered.contains("skipped nested repository at sub"),
        "{rendered}"
    );
}

#[test]
fn render_context_text_caps_verbose_warnings_with_truncation_notice() {
    let warnings: Vec<String> = (0..25).map(|i| format!("warning {i:02}")).collect();
    let status = StatusReport {
        working_copy: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        working_copy_prefix: "aaaaaaaa".to_owned(),
        parent: None,
        parent_prefix: None,
        git: None,
        bisect: None,
        rebase: None,
        changes: Vec::new(),
        conflicts: Vec::new(),
        unmaterialized: Vec::new(),
        pending: Vec::new(),
        too_large: Vec::new(),
        submodules: Vec::new(),
        lfs_missing: Vec::new(),
        rescues: Vec::new(),
        portability: Vec::new(),
        warnings,
    };

    let packet = empty_packet_with_status(status);
    let rendered = render_context_text(&packet, Style::plain());
    assert!(rendered.contains("25 warning(s)"), "{rendered}");
    assert!(rendered.contains("warning 00"), "{rendered}");
    assert!(rendered.contains("warning 19"), "{rendered}");
    assert!(!rendered.contains("warning 20"), "{rendered}");
    assert!(rendered.contains("... and 5 more warning(s)"), "{rendered}");
}

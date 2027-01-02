//! Unit tests for `render_context_text` covering status banners, rescues,
//! path issue lists, colocated git alerts, and list truncation caps.

use pqvcs_cli_engine::blast_radius::{BlastRadiusHeadroom, BlastRadiusMeasurement};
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
        branch: None,
        working_copy: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        working_copy_prefix: "aaaaaaaa".to_owned(),
        working_copy_description: Vec::new(),
        parent: None,
        parent_prefix: None,
        parent_description: None,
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
        branch: None,
        working_copy: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        working_copy_prefix: "aaaaaaaa".to_owned(),
        working_copy_description: Vec::new(),
        parent: None,
        parent_prefix: None,
        parent_description: None,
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

fn default_sandbox_policy() -> pqvcs_cli_core::agent_policy::ResolvedSandboxPolicy {
    use pqvcs_cli_core::agent_policy::PolicySource;
    use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
    pqvcs_cli_core::agent_policy::ResolvedSandboxPolicy {
        sandbox: SandboxMode::Workspace,
        sandbox_source: PolicySource::Default,
        network: NetworkPolicy::Off,
        network_source: PolicySource::Default,
        network_allowlist: Vec::new(),
        network_allowlist_source: PolicySource::Default,
        allow_read: Vec::new(),
        allow_read_source: PolicySource::Default,
        allow_write: Vec::new(),
        allow_write_source: PolicySource::Default,
        allow_env: Vec::new(),
        allow_env_source: PolicySource::Default,
    }
}

fn default_agent_policy() -> super::collect::AgentPolicySummary {
    super::collect::AgentPolicySummary {
        profile: None,
        name: "default".to_owned(),
        ttl: "1h".to_owned(),
        ttl_ms: 3_600_000,
        timeout: None,
        timeout_ms: None,
        on_scope_violation: "fail",
        remote_actions: "deny",
        max_files: None,
        max_lines: Some(500),
        max_bytes: None,
        scope: vec!["src/**".to_owned()],
        deny_paths: vec![".env".to_owned()],
        sandbox_policy: default_sandbox_policy(),
        profiles: Vec::new(),
    }
}

fn sample_file_diff(
    path: &[u8],
    change: pqvcs_cli_engine::commands::diff_core::DiffChangeKind,
    binary: bool,
    insertions: Option<usize>,
    deletions: Option<usize>,
) -> pqvcs_cli_engine::commands::diff_core::FileDiff {
    pqvcs_cli_engine::commands::diff_core::FileDiff {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change,
        before_kind: None,
        after_kind: None,
        binary,
        insertions,
        deletions,
        patch: None,
    }
}

#[test]
fn render_context_text_styles_all_sections_and_preserves_strip_ansi_parity() {
    use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;

    use super::collect::{
        ActiveRunSummary, AgentSection, BranchesSection, DeadRunSummary, DiffstatSection,
        DiffstatSummary, LogSection, RecentRunSummary, RevisionSummary, WorkspaceSummary,
        WorkspacesSection,
    };
    use crate::commands::status::ConflictItem;
    use crate::term::strip_ansi;

    let mut diff_files = vec![
        sample_file_diff(
            b"src/new.rs",
            DiffChangeKind::Added,
            false,
            Some(12),
            Some(0),
        ),
        sample_file_diff(
            b"src/lib.rs",
            DiffChangeKind::Modified,
            false,
            Some(4),
            Some(2),
        ),
        sample_file_diff(
            b"src/old.rs",
            DiffChangeKind::Deleted,
            false,
            Some(0),
            Some(9),
        ),
        sample_file_diff(
            b"src/moved.rs",
            DiffChangeKind::Renamed,
            false,
            Some(1),
            Some(1),
        ),
        sample_file_diff(
            b"assets/logo.png",
            DiffChangeKind::Modified,
            true,
            None,
            None,
        ),
    ];
    for idx in 0..17 {
        diff_files.push(sample_file_diff(
            format!("src/extra_{idx:02}.rs").as_bytes(),
            DiffChangeKind::Modified,
            false,
            Some(1),
            Some(0),
        ));
    }

    let packet = ContextPacket {
        identity: IdentitySection {
            repo_root: "/tmp/repo".to_owned(),
            workspace: "default".to_owned(),
            working_copy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            parent: None,
            parent_prefix: None,
            git_colocated: false,
        },
        paths: vec!["src/".to_owned()],
        agent: Some(AgentSection {
            active_run: Some(ActiveRunSummary {
                run_id: "1234567890abcdef1234567890abcdef".to_owned(),
                run_id_prefix: "12345678".to_owned(),
                workload: Some("coder".to_owned()),
                scope: vec!["src/**".to_owned()],
                deny_paths: vec![".env".to_owned()],
                description: None,
                workspace: Some("default".to_owned()),
                active: true,
                remaining_ttl: None,
                remaining_ttl_ms: None,
                expired: None,
                max_files: None,
                max_lines: None,
                max_bytes: None,
                usage: BlastRadiusMeasurement::default(),
                headroom: BlastRadiusHeadroom::default(),
                exceeded: false,
            }),
            policy: default_agent_policy(),
            dead_runs: vec![DeadRunSummary {
                run_id: "deadbeef000000000000000000000000".to_owned(),
                run_id_prefix: "deadbeef".to_owned(),
                workspace: "worker-1".to_owned(),
                description: None,
                started_at: 0,
                recovery: "ord agent close deadbeef".to_owned(),
            }],
            recent_runs: vec![
                RecentRunSummary {
                    run_id: "cafe0001000000000000000000000000".to_owned(),
                    run_id_prefix: "cafe0001".to_owned(),
                    status: "ended",
                    workspace: "default".to_owned(),
                    description: Some("ran tests".to_owned()),
                    started_at: 0,
                    ended_at: Some(10),
                    exit_code: Some(0),
                    timed_out: false,
                    discarded: false,
                },
                RecentRunSummary {
                    run_id: "cafe0002000000000000000000000000".to_owned(),
                    run_id_prefix: "cafe0002".to_owned(),
                    status: "closed",
                    workspace: "worker-2".to_owned(),
                    description: None,
                    started_at: 0,
                    ended_at: Some(20),
                    exit_code: Some(1),
                    timed_out: true,
                    discarded: false,
                },
            ],
        }),
        status: Some(StatusReport {
            branch: None,
            working_copy: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            working_copy_description: Vec::new(),
            parent: None,
            parent_prefix: None,
            parent_description: None,
            git: None,
            bisect: None,
            rebase: None,
            changes: Vec::new(),
            conflicts: vec![ConflictItem {
                path: b"src/conflict.rs".to_vec(),
                kind: "content",
                origin: None,
                is_multi_sided: false,
                sides_count: 2,
                bases_count: 1,
                current_label: "current",
                base_label: "base",
                other_label: "other",
                current_kind: "file",
                base_kind: "file",
                other_kind: "file",
            }],
            unmaterialized: Vec::new(),
            pending: Vec::new(),
            too_large: Vec::new(),
            submodules: Vec::new(),
            lfs_missing: Vec::new(),
            rescues: vec![RescueItem {
                change_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                change_id_prefix: "bbbbbbbb".to_owned(),
                files_count: 2,
                summary: "rescued".to_owned(),
            }],
            portability: Vec::new(),
            warnings: vec!["watch out".to_owned()],
        }),
        diffstat: Some(DiffstatSection {
            summary: DiffstatSummary {
                files_changed: diff_files.len(),
                insertions: 34,
                deletions: 12,
                binary_files: 1,
            },
            files: diff_files,
        }),
        branches: Some(BranchesSection {
            head_state: "attached",
            active_branch: Some("feature/style".to_owned()),
            stack: Vec::new(),
            branches: Vec::new(),
        }),
        log: Some(LogSection {
            limit: 10,
            revisions: vec![
                RevisionSummary {
                    change_id: "aaaa1111111111111111111111111111".to_owned(),
                    change_id_prefix: "aaaa1111".to_owned(),
                    revision: "sha384:1111a00000000000".to_owned(),
                    revision_prefix: "sha384:1111a0000000".to_owned(),
                    time_ms: 0,
                    description: String::new(),
                    branches: Vec::new(),
                    is_working_copy: true,
                },
                RevisionSummary {
                    change_id: "aaaa2222222222222222222222222222".to_owned(),
                    change_id_prefix: "aaaa2222".to_owned(),
                    revision: "sha384:1111b00000000000".to_owned(),
                    revision_prefix: "sha384:1111b0000000".to_owned(),
                    time_ms: 0,
                    description: "initial commit".to_owned(),
                    branches: Vec::new(),
                    is_working_copy: false,
                },
            ],
        }),
        workspaces: Some(WorkspacesSection {
            current: "default".to_owned(),
            workspaces: vec![
                WorkspaceSummary {
                    name: "default".to_owned(),
                    current: true,
                    change_id: "aaaa1111111111111111111111111111".to_owned(),
                    change_id_prefix: "aaaa1111".to_owned(),
                    revision: "sha384:1111a00000000000".to_owned(),
                    revision_prefix: "sha384:1111a0000000".to_owned(),
                    description: String::new(),
                    path: None,
                    available: true,
                    active_runs: vec!["12345678".to_owned()],
                    has_conflict: false,
                    stale: true,
                },
                WorkspaceSummary {
                    name: "worker-2".to_owned(),
                    current: false,
                    change_id: "aaaa2222222222222222222222222222".to_owned(),
                    change_id_prefix: "aaaa2222".to_owned(),
                    revision: "sha384:1111b00000000000".to_owned(),
                    revision_prefix: "sha384:1111b0000000".to_owned(),
                    description: String::new(),
                    path: None,
                    available: false,
                    active_runs: Vec::new(),
                    has_conflict: true,
                    stale: false,
                },
            ],
        }),
    };

    let plain = render_context_text(&packet, Style::plain());
    let colored = render_context_text(&packet, Style::colored());
    let st = Style::colored();

    assert!(
        !plain.as_bytes().contains(&0x1b),
        "plain output must emit zero ESC bytes: {plain}"
    );
    assert_eq!(strip_ansi(&colored), plain);

    // Header
    assert!(colored.contains(&st.branch_badge("default")), "{colored}");
    assert!(
        colored.contains(&st.change_id_unique("aaaaaaaa")),
        "{colored}"
    );

    // Agent
    assert!(colored.contains(&st.ok("active")), "{colored}");
    assert!(
        colored.contains(&st.revision_id_unique("12345678")),
        "{colored}"
    );
    assert!(colored.contains(&st.warning("dead runs: 1")), "{colored}");
    assert!(
        colored.contains(&st.hint("ord agent close deadbeef")),
        "{colored}"
    );
    assert!(colored.contains(&st.ok("ended")), "{colored}");
    assert!(colored.contains(&st.warning("closed")), "{colored}");
    assert!(colored.contains(&st.warning("exit=1")), "{colored}");
    assert!(colored.contains(&st.warning("[timed out]")), "{colored}");

    // Status summary non-zero counts
    assert!(colored.contains(&st.conflict("1 conflict(s)")), "{colored}");
    assert!(colored.contains(&st.warning("1 rescue(s)")), "{colored}");
    assert!(colored.contains(&st.warning("1 warning(s)")), "{colored}");

    // Diffstat
    assert!(colored.contains(&st.added("+34")), "{colored}");
    assert!(colored.contains(&st.deleted("-12")), "{colored}");
    assert!(colored.contains(&st.added("A")), "{colored}");
    assert!(colored.contains(&st.modified("M")), "{colored}");
    assert!(colored.contains(&st.deleted("D")), "{colored}");
    assert!(colored.contains(&st.kind_changed("R")), "{colored}");
    assert!(colored.contains(&st.dim("Bin")), "{colored}");
    assert!(
        colored.contains(&st.dim("... and 2 more file(s)")),
        "{colored}"
    );

    // Branches
    assert!(
        colored.contains(&st.branch_badge("feature/style")),
        "{colored}"
    );

    // Log (colliding 4-char prefixes "aaaa" / "1111" => 5-char unique prefix)
    assert!(colored.contains(&st.working_copy("@")), "{colored}");
    assert!(colored.contains(&st.dim("o")), "{colored}");
    assert!(
        colored.contains(&st.format_unique_prefix("aaaa1111", 5, Style::change_id_unique)),
        "{colored}"
    );
    assert!(
        colored.contains(&format!(
            "sha384:{}",
            st.format_unique_prefix("1111a0000000", 5, Style::revision_id_unique)
        )),
        "{colored}"
    );
    assert!(colored.contains(&st.dim("(no description)")), "{colored}");

    // Workspaces
    assert!(colored.contains(&st.working_copy("*")), "{colored}");
    assert!(colored.contains(&st.warning("1 stale")), "{colored}");
    assert!(colored.contains(&st.warning("stale")), "{colored}");
    assert!(colored.contains(&st.conflict("unavailable")), "{colored}");
    assert!(colored.contains(&st.conflict("conflict")), "{colored}");
    assert!(colored.contains(&st.ok("1 active run")), "{colored}");
}

#[test]
fn render_context_text_styles_detached_head_and_unbounded_policy_limits() {
    use super::collect::{AgentSection, BranchesSection};
    use crate::term::strip_ansi;

    let packet = ContextPacket {
        identity: IdentitySection {
            repo_root: "/tmp/repo".to_owned(),
            workspace: "default".to_owned(),
            working_copy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            parent: None,
            parent_prefix: None,
            git_colocated: false,
        },
        paths: Vec::new(),
        agent: Some(AgentSection {
            active_run: None,
            policy: default_agent_policy(),
            dead_runs: Vec::new(),
            recent_runs: Vec::new(),
        }),
        status: None,
        diffstat: None,
        branches: Some(BranchesSection {
            head_state: "detached",
            active_branch: None,
            stack: Vec::new(),
            branches: Vec::new(),
        }),
        log: None,
        workspaces: None,
    };

    let plain = render_context_text(&packet, Style::plain());
    let colored = render_context_text(&packet, Style::colored());
    let st = Style::colored();

    assert!(!plain.as_bytes().contains(&0x1b), "{plain}");
    assert_eq!(strip_ansi(&colored), plain);
    assert!(colored.contains(&st.dim("unbounded")), "{colored}");
    assert!(colored.contains(&st.dim("detached")), "{colored}");
}

#[test]
fn render_context_text_escapes_untrusted_workspace_names_without_double_escaping() {
    use super::collect::{
        BranchesSection, LogSection, RevisionSummary, WorkspaceSummary, WorkspacesSection,
    };
    use crate::term::strip_ansi;

    let packet = ContextPacket {
        identity: IdentitySection {
            // Already escaped during collection.
            repo_root: "/tmp/repo\\x1b[31m".to_owned(),
            // Raw untrusted workspace name from collect.rs:295.
            workspace: "ws\x1b[31m\nspoof".to_owned(),
            working_copy_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            working_copy_prefix: "aaaaaaaa".to_owned(),
            parent: None,
            parent_prefix: None,
            git_colocated: false,
        },
        paths: Vec::new(),
        agent: None,
        status: None,
        diffstat: None,
        branches: Some(BranchesSection {
            head_state: "attached",
            // Already escaped during collection.
            active_branch: Some("feat\\x1b[32m".to_owned()),
            stack: Vec::new(),
            branches: Vec::new(),
        }),
        log: Some(LogSection {
            limit: 10,
            revisions: vec![RevisionSummary {
                change_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                change_id_prefix: "aaaaaaaa".to_owned(),
                revision: "sha384:1234567890abcdef".to_owned(),
                revision_prefix: "sha384:1234567890ab".to_owned(),
                time_ms: 0,
                // Already escaped during collection.
                description: "fix \\x1b escape".to_owned(),
                branches: Vec::new(),
                is_working_copy: true,
            }],
        }),
        workspaces: Some(WorkspacesSection {
            // Raw untrusted workspace names from collect_sections.rs:488-499.
            current: "ws\x1b[31m\nspoof".to_owned(),
            workspaces: vec![WorkspaceSummary {
                name: "bad\x1b[33m\rname".to_owned(),
                current: false,
                change_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                change_id_prefix: "aaaaaaaa".to_owned(),
                revision: "sha384:1234567890abcdef".to_owned(),
                revision_prefix: "sha384:1234567890ab".to_owned(),
                description: String::new(),
                path: None,
                available: true,
                active_runs: Vec::new(),
                has_conflict: false,
                stale: true,
            }],
        }),
    };

    let plain = render_context_text(&packet, Style::plain());
    let colored = render_context_text(&packet, Style::colored());
    let st = Style::colored();

    assert!(
        !plain.as_bytes().contains(&0x1b),
        "raw ESC in untrusted workspace names must be escaped before output: {plain}"
    );
    assert_eq!(strip_ansi(&colored), plain);

    // Untrusted workspace names are escaped before ANSI wrapping.
    assert!(
        plain.contains("workspace: ws\\x1b[31m\\x0aspoof"),
        "{plain}"
    );
    assert!(
        colored.contains(&st.branch_badge("ws\\x1b[31m\\x0aspoof")),
        "{colored}"
    );
    assert!(
        colored.contains(&st.branch_badge("bad\\x1b[33m\\x0dname")),
        "{colored}"
    );

    // Already-escaped fields are NOT double-escaped.
    assert!(plain.contains("/tmp/repo\\x1b[31m"), "{plain}");
    assert!(!plain.contains("\\\\x1b"), "{plain}");
    assert!(plain.contains("head=feat\\x1b[32m"), "{plain}");
    assert!(plain.contains("fix \\x1b escape"), "{plain}");
}

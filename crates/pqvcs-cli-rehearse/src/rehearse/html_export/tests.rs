//! Unit tests for the unified offline HTML rehearsal viewer.

use clap::Parser;

use super::super::pairs_types::{
    BasePin, CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use super::super::plan_types::{
    ConflictGraph, EdgeEvidence, ExcludedCandidate, GraphEdge, GraphEdgeKind, GraphNode,
    GroupBudget, GroupClass, GroupReport, GroupRow, OrderOutcome, WavePlacement, WavePlan, WaveRow,
    WaveSplit,
};
use super::super::types::{Source, State};
use super::{escape_html, escape_json_string, render_html};
use crate::commands::rehearse::{PairsFormat, PlanFormat, RehearseCommand};

#[derive(Debug)]
struct TestCli {
    #[allow(dead_code)]
    json: bool,
    cmd: RehearseCommand,
}

impl clap::CommandFactory for TestCli {
    fn command() -> clap::Command {
        <RehearseCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("ord").subcommand_required(true).arg(
                pqvcs_cli_runtime::cli_args::flag("json")
                    .long("json")
                    .global(true),
            ),
        )
    }

    fn command_for_update() -> clap::Command {
        Self::command()
    }
}

impl clap::FromArgMatches for TestCli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            json: pqvcs_cli_runtime::cli_args::take_flag(matches, "json"),
            cmd: <RehearseCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Parser for TestCli {}

fn sample_pairs_rehearsal() -> Rehearsal {
    Rehearsal {
        base: BasePin {
            head: "sha384:4f91a2c0deadbeef0000".to_owned(),
            tree: "sha384:99887766554433221100".to_owned(),
        },
        completion: Completion::Complete,
        cap_bytes: 64 << 20,
        candidates: vec![
            CandidateRow {
                source: Source::GithubPr,
                name: "pr-418".to_owned(),
                head: Some("9c4e1b7a1234".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "feat/auth-tokens".to_owned(),
                head: Some("e28d0f315678".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "fix/cache-ttl".to_owned(),
                head: Some("8f31c6b0abcd".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
        ],
        pairs: vec![
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::Conflict,
                shared_paths: vec!["Cargo.toml".to_owned()],
                conflicts: vec![
                    ConflictInfo {
                        path: "src/auth/session.rs".to_owned(),
                        kind: "content",
                    },
                    ConflictInfo {
                        path: "src/router/dispatch.rs".to_owned(),
                        kind: "modify-delete",
                    },
                ],
                error: None,
            },
            PairRow {
                a: 0,
                b: 2,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["Cargo.toml".to_owned()],
                conflicts: vec![],
                error: None,
            },
            PairRow {
                a: 1,
                b: 2,
                class: PairClass::CleanDisjoint,
                shared_paths: vec![],
                conflicts: vec![],
                error: None,
            },
        ],
        groups: None,
        graph: None,
        waves: None,
    }
}

fn sample_plan_rehearsal() -> Rehearsal {
    let mut base = sample_pairs_rehearsal();
    base.candidates.push(CandidateRow {
        source: Source::GitRef,
        name: "stale/base-conflict".to_owned(),
        head: Some("dead0001".to_owned()),
        availability: State::Available,
        state: CandidateState::ConflictsWithBase,
        reason: Some("conflicts with pinned base".to_owned()),
        conflicts: vec![ConflictInfo {
            path: "src/lib.rs".to_owned(),
            kind: "content",
        }],
    });
    base.groups = Some(GroupReport {
        budget: GroupBudget {
            group_size: 3,
            orders_limit: None,
            max_groups: 512,
        },
        simulated: vec![GroupRow {
            key: "gh:pr-418+git-ref:feat/auth-tokens+git-ref:fix/cache-ttl".to_owned(),
            members: vec![0, 1, 2],
            class: GroupClass::OrderDependentConflict,
            orders: vec![
                OrderOutcome {
                    order: vec![0, 2, 1],
                    order_keys: vec![
                        "gh:pr-418".to_owned(),
                        "git-ref:fix/cache-ttl".to_owned(),
                        "git-ref:feat/auth-tokens".to_owned(),
                    ],
                    outcome: "clean",
                    tree: Some("sha384:aaabbbccc111".to_owned()),
                    conflicts: vec![],
                    error: None,
                },
                OrderOutcome {
                    order: vec![1, 0, 2],
                    order_keys: vec![
                        "git-ref:feat/auth-tokens".to_owned(),
                        "gh:pr-418".to_owned(),
                        "git-ref:fix/cache-ttl".to_owned(),
                    ],
                    outcome: "conflict",
                    tree: None,
                    conflicts: vec![ConflictInfo {
                        path: "src/auth/session.rs".to_owned(),
                        kind: "content",
                    }],
                    error: None,
                },
            ],
            distinct_trees: vec!["sha384:aaabbbccc111".to_owned()],
            conflicts: vec![ConflictInfo {
                path: "src/auth/session.rs".to_owned(),
                kind: "content",
            }],
        }],
        skipped_groups: vec![],
    });
    base.graph = Some(ConflictGraph {
        nodes: vec![
            GraphNode {
                index: 0,
                state: CandidateState::Rehearsed,
            },
            GraphNode {
                index: 1,
                state: CandidateState::Rehearsed,
            },
            GraphNode {
                index: 2,
                state: CandidateState::Rehearsed,
            },
            GraphNode {
                index: 3,
                state: CandidateState::ConflictsWithBase,
            },
        ],
        edges: vec![
            GraphEdge {
                a: 0,
                b: 1,
                evidence: vec![EdgeEvidence {
                    kind: GraphEdgeKind::PairConflict,
                    paths: vec!["src/auth/session.rs".to_owned()],
                    group: None,
                    orders: vec![],
                }],
            },
            GraphEdge {
                a: 0,
                b: 2,
                evidence: vec![EdgeEvidence {
                    kind: GraphEdgeKind::OrderDependentConflict,
                    paths: vec!["src/auth/session.rs".to_owned()],
                    group: Some(
                        "gh:pr-418+git-ref:feat/auth-tokens+git-ref:fix/cache-ttl".to_owned(),
                    ),
                    orders: vec!["git-ref:feat/auth-tokens -> gh:pr-418".to_owned()],
                }],
            },
        ],
    });
    base.waves = Some(WavePlan {
        rule: "greedy first-fit in sorted candidate order",
        note: "deterministic, not guaranteed minimum wave count",
        real_conflict_waves: 2,
        file_overlap_waves: 3,
        waves: vec![
            WaveRow {
                wave: 1,
                members: vec![
                    WavePlacement {
                        index: 0,
                        explanation: "no conflicts with wave 1".to_owned(),
                    },
                    WavePlacement {
                        index: 2,
                        explanation: "clean overlap on Cargo.toml".to_owned(),
                    },
                ],
                verified: true,
                tree: Some("sha384:111122223333".to_owned()),
            },
            WaveRow {
                wave: 2,
                members: vec![WavePlacement {
                    index: 1,
                    explanation: "conflicts with gh:pr-418 in wave 1".to_owned(),
                }],
                verified: true,
                tree: Some("sha384:444455556666".to_owned()),
            },
        ],
        splits: vec![WaveSplit {
            original_wave: 1,
            moved_candidate: 1,
            into_wave: 2,
            reason: "aggregate merge conflict on src/auth/session.rs".to_owned(),
            conflicts: vec![ConflictInfo {
                path: "src/auth/session.rs".to_owned(),
                kind: "content",
            }],
        }],
        excluded: vec![ExcludedCandidate {
            index: 3,
            state: CandidateState::ConflictsWithBase,
            reason: Some("conflicts with pinned base".to_owned()),
        }],
    });
    base
}

#[test]
fn pairs_html_defaults_to_matrix_and_hides_waves() {
    let html = render_html(&sample_pairs_rehearsal());
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("\"stage\":\"pairs\""));
    assert!(html.contains("\"schema\":\"pqvcs/rehearsal/v1\""));
    assert!(html.contains("data-mode=\"matrix\" aria-selected=\"true\""));
    assert!(html.contains("data-mode=\"waves\" aria-selected=\"false\" hidden"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));
}

#[test]
fn plan_html_defaults_to_waves_and_embeds_full_plan() {
    let html = render_html(&sample_plan_rehearsal());
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("\"stage\":\"plan\""));
    assert!(html.contains("data-mode=\"waves\" aria-selected=\"true\""));
    assert!(!html.contains("data-mode=\"waves\" aria-selected=\"false\" hidden"));
    assert!(html.contains("\"order-dependent-conflict\""));
    assert!(html.contains("\"real_conflict_waves\":2"));
    assert!(html.contains("\"file_overlap_waves\":3"));
    assert!(html.contains("\"splits\":[{"));
    assert!(html.contains("\"excluded\":[{"));
    assert!(html.contains("ord rehearse package --candidate"));
}

#[test]
fn escapes_untrusted_names_paths_and_errors_for_html_and_script_json() {
    let mut r = sample_pairs_rehearsal();
    r.base.head = "sha384:abc<script>alert(1)</script>".to_owned();
    r.completion = Completion::Incomplete("cap <img src=x onerror=alert(1)>".to_owned());
    r.candidates[0].name = "feat/</script><svg onload=alert(1)>\"&'".to_owned();
    r.pairs[0].conflicts[0].path = "src/</script><!--boom-->&\"'.rs".to_owned();
    r.pairs[0].error = Some("err </script> & \"quote\"".to_owned());

    let html = render_html(&r);
    // The embedded JSON script block must never contain a raw closing </script>
    let script_start = html
        .find("<script type=\"application/json\" id=\"ord-rehearsal-data\">")
        .expect("payload script tag");
    let script_end = html[script_start..]
        .find("</script>")
        .expect("closing script tag");
    let json_slice = &html[script_start..script_start + script_end];
    assert!(!json_slice.contains("</script>"));
    assert!(!json_slice.contains("<!--"));
    assert!(json_slice.contains("\\u003c/script\\u003e"));
    assert!(!html.contains("<svg onload=alert(1)>"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert_eq!(escape_html("<a&\"'>"), "&lt;a&amp;&quot;&#39;&gt;");
    assert_eq!(
        escape_json_string("</script>&\u{2028}"),
        "\\u003c/script\\u003e\\u0026\\u2028"
    );
}

#[test]
fn render_html_is_deterministic_byte_identical() {
    let plan = sample_plan_rehearsal();
    let first = render_html(&plan);
    let second = render_html(&plan);
    assert_eq!(first, second);
}

#[test]
fn handles_empty_and_incomplete_rehearsals() {
    let empty = Rehearsal {
        base: BasePin {
            head: "sha384:0000".to_owned(),
            tree: "sha384:1111".to_owned(),
        },
        completion: Completion::Incomplete("overlay cap reached".to_owned()),
        cap_bytes: 1 << 20,
        candidates: vec![],
        pairs: vec![],
        groups: None,
        graph: None,
        waves: None,
    };
    let html = render_html(&empty);
    assert!(html.contains("0 candidates"));
    assert!(html.contains("Incomplete"));
    assert!(html.contains("overlay cap reached"));
    assert!(html.contains("\"complete\":false"));
}

#[test]
fn cli_parses_pairs_and_plan_html_format_and_rejects_json_conflict() {
    let parsed_pairs =
        TestCli::try_parse_from(["ord", "pairs", "--format", "html"]).expect("pairs --format html");
    match parsed_pairs.cmd {
        RehearseCommand::Pairs(args) => assert_eq!(args.format, PairsFormat::Html),
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed_plan =
        TestCli::try_parse_from(["ord", "plan", "--format", "html"]).expect("plan --format html");
    match parsed_plan.cmd {
        RehearseCommand::Plan(args) => assert_eq!(args.format, PlanFormat::Html),
        other => panic!("unexpected command: {other:?}"),
    }

    assert!(TestCli::try_parse_from(["ord", "pairs", "--format", "html", "--json"]).is_err());
    assert!(TestCli::try_parse_from(["ord", "plan", "--format", "html", "--json"]).is_err());
}

#[test]
fn html_includes_direct_manipulation_controls_and_print_rules() {
    let html = render_html(&sample_plan_rehearsal());
    assert!(html.contains("id=\"sidebar-splitter\""));
    assert!(html.contains("role=\"separator\""));
    assert!(html.contains("aria-orientation=\"vertical\""));
    assert!(html.contains("id=\"export-svg\""));
    assert!(html.contains("class=\"legend-btn\""));
    assert!(html.contains("class=\"neighbor-btn"));
    assert!(html.contains("data-filter-path="));
    assert!(html.contains("__ordZoomVirtualMatrix"));
    assert!(html.contains("__ordExportGraphSvg"));
    assert!(html.contains("__ordFocusCandidate"));
    assert!(html.contains("ord rehearse pairs --candidate "));
    assert!(html.contains("ord rehearse plan --group-size "));
    assert!(html.contains("ord rehearse inventory --candidate "));
    assert!(html.contains("@media (max-width: 960px)"));
    assert!(html.contains("@media print"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));
}

#[test]
fn html_enforces_flat_cobalt_tokens_a11y_and_keyboard_controls() {
    let html = render_html(&sample_plan_rehearsal());
    assert!(
        html.contains("id=\"shortcuts-toggle\""),
        "topbar must render #shortcuts-toggle"
    );
    assert!(
        html.contains("aria-pressed=\"true\""),
        "#shortcuts-toggle must initialize aria-pressed=true"
    );
    assert!(
        html.contains("if (!shortcutsEnabled) return;"),
        "single-key shortcuts must be gated behind shortcutsEnabled"
    );
    assert!(
        html.contains("<svg id=\"rehearsal-svg\" role=\"group\""),
        "#rehearsal-svg must use role=group so interactive children remain accessible"
    );
    assert!(
        !html.contains("<svg id=\"rehearsal-svg\" role=\"img\""),
        "#rehearsal-svg must not use role=img"
    );
    assert!(
        html.contains("activateNode(el)") && html.contains("activateEdge(el)"),
        "graph nodes and edges must share click and keydown activation helpers"
    );
    assert!(
        html.contains("ev.key === \"Enter\" || ev.key === \" \""),
        "graph nodes and edges must handle Enter and Space keydown"
    );
    assert!(
        html.contains("tabindex=\"0\" role=\"button\" aria-label="),
        "graph edges must be keyboard focusable buttons with aria-label"
    );
    assert!(
        html.contains("--accent: #2151da;") && html.contains("--target-size-min: 24px;"),
        "stylesheet must use Flat Cobalt #2151da and --target-size-min: 24px"
    );
    assert!(
        !html.contains("box-shadow"),
        "stylesheet must not contain box-shadow"
    );
    assert!(
        !html.contains("rgba("),
        "stylesheet must not contain rgba() values"
    );
    assert!(
        !html.contains("transition:"),
        "stylesheet must not contain CSS transitions"
    );
}

#[test]
fn html_syncs_rehearsal_state_with_url_hash_and_exposes_copy_link() {
    let plan = sample_plan_rehearsal();
    let html1 = render_html(&plan);
    let html2 = render_html(&plan);
    assert_eq!(
        html1, html2,
        "rehearsal HTML output must remain deterministic"
    );

    assert!(
        html1.contains(
            "id=\"copy-link-btn\" type=\"button\" class=\"ctrl-btn\" title=\"Copy shareable link to current view\" aria-label=\"Copy link to current view\">Link</button>"
        ),
        "topbar must render #copy-link-btn .ctrl-btn"
    );
    assert!(
        html1.contains(".copy-btn.copied, .ctrl-btn.copied"),
        "stylesheet must style .ctrl-btn.copied without transitions"
    );

    for needle in [
        "function readHashState(",
        "function writeHashState(",
        "new URLSearchParams(",
        "window.history.replaceState(",
        "window.addEventListener(\"hashchange\"",
        "isHydratingHash",
        "params.set(\"mode\"",
        "params.set(\"sort\"",
        "params.set(\"q\"",
        "params.set(\"conflicts\"",
        "params.set(\"overlaps\"",
        "params.set(\"cand\"",
        "params.set(\"pair\"",
        "params.set(\"edge\"",
        "params.set(\"group\"",
        "copyToClipboard(window.location.href, copyLinkBtn, \"Link copied to clipboard\")",
        "hydrateFromHash();",
    ] {
        assert!(
            html1.contains(needle),
            "missing rehearsal URL hash sync marker: {needle}"
        );
    }

    // Offline and flat-token invariants remain intact for pairs and plan exports.
    let pairs_html = render_html(&sample_pairs_rehearsal());
    for doc in [&html1, &pairs_html] {
        assert!(!doc.contains("rgba("));
        assert!(!doc.contains("box-shadow"));
        assert!(!doc.contains("transition:"));
        assert!(!doc.contains("<script src="));
        assert!(!doc.contains("https://"));
    }
}

#[test]
fn html_includes_svg_export_and_sidebar_candidate_jump_controls() {
    let html = render_html(&sample_plan_rehearsal());
    assert!(
        html.contains(
            "<button id=\"export-svg\" type=\"button\" class=\"ctrl-btn\" title=\"Download standalone SVG\" aria-label=\"Download standalone SVG\">SVG</button>"
        ),
        "topbar must render enabled #export-svg button"
    );
    assert!(
        html.contains("function buildStandaloneSvgCss(tok)")
            && html.contains("function exportStandaloneSvg()"),
        "script_views must define standalone SVG export helpers"
    );
    assert!(
        html.contains("ordinality-rehearsal-graph.svg"),
        "standalone SVG export must download ordinality-rehearsal-graph.svg"
    );
    assert!(
        html.contains("function selectCandidate(idx)")
            && html.contains("data-jump-cand=")
            && html.contains("cand-jump-btn")
            && html.contains("neighbor-jump-btn")
            && html.contains("e.target.closest(\"[data-jump-cand]\")"),
        "sidebar must render data-jump-cand buttons with delegated #detail-body navigation"
    );

    let empty = Rehearsal {
        base: BasePin {
            head: "sha384:0000".to_owned(),
            tree: "sha384:1111".to_owned(),
        },
        completion: Completion::Complete,
        cap_bytes: 1 << 20,
        candidates: vec![],
        pairs: vec![],
        groups: None,
        graph: None,
        waves: None,
    };
    let empty_html = render_html(&empty);
    assert!(
        empty_html.contains("id=\"export-svg\"")
            && empty_html.contains("Download standalone SVG\" disabled>SVG</button>"),
        "#export-svg must be disabled when no candidates exist"
    );
}

#[test]
fn html_includes_hotspot_strip_and_client_side_deferral_controls() {
    let plan = sample_plan_rehearsal();
    let html1 = render_html(&plan);
    let html2 = render_html(&plan);
    assert_eq!(
        html1, html2,
        "HTML output with hotspot strip and deferral controls must remain deterministic"
    );

    // Hotspot strip markup and client-side hotspot indexing/sorting
    for needle in [
        "id=\"hotspot-strip\" class=\"hotspot-strip\" role=\"region\" aria-label=\"Conflict hotspots\" hidden",
        "id=\"hotspot-list\" class=\"hotspot-list\"",
        "function recomputeActiveMetrics()",
        "function renderHotspotStrip()",
        "function togglePathFilter(path)",
        "data-hotspot-path=",
        "aria-pressed=",
    ] {
        assert!(
            html1.contains(needle),
            "missing hotspot strip marker: {needle}"
        );
    }

    // Topbar deferred pill, sidebar defer controls, preview honesty, and reduced CLI builder
    for needle in [
        "id=\"conflict-chip-label\"",
        "id=\"overlap-chip-label\"",
        "id=\"deferred-pill\" class=\"deferred-pill\" hidden",
        "id=\"clear-deferred-btn\"",
        "id=\"cli-preview-badge\"",
        "Client-side preview",
        "id=\"cli-preview-note\"",
        "Client-side conflict preview only; run this command to verify merges.",
        "function deferButtonHtml(candIdx, showName)",
        "data-defer-cand=",
        "function toggleDeferCandidate(idx)",
        "function clearDeferred()",
        "deferred: new Set()",
        "params.get(\"defer\")",
        "params.set(\"defer\"",
        "\"ord rehearse \" + sub + \" \" + activeArgs",
    ] {
        assert!(
            html1.contains(needle),
            "missing deferral/preview marker: {needle}"
        );
    }

    // Verify pairs stage also includes hotspot strip, deferral controls, and unchanged v1 schema
    let pairs_html = render_html(&sample_pairs_rehearsal());
    for doc in [&html1, &pairs_html] {
        assert!(doc.contains("\"schema\":\"pqvcs/rehearsal/v1\""));
        assert!(!doc.contains("rgba("));
        assert!(!doc.contains("linear-gradient("));
        assert!(!doc.contains("radial-gradient("));
        assert!(!doc.contains("box-shadow"));
        assert!(!doc.contains("transition:"));
        assert!(!doc.contains("<script src="));
        assert!(!doc.contains("https://"));
        assert!(!doc.contains("http://"));
    }
}

#[test]
fn html_enforces_24px_button_targets_1240px_topbar_and_flat_token_parity() {
    let html = render_html(&sample_plan_rehearsal());

    // Light-mode tokens.css palette and flat 2px/4px radii parity.
    for token in [
        "--bg: #f8fafc;",
        "--surface-subtle: #f2f4f6;",
        "--text: #0f172a;",
        "--radius-sm: 2px;",
        "--radius-md: 4px;",
        "--radius-lg: 4px;",
        "--target-size-min: 24px;",
    ] {
        assert!(
            html.contains(token),
            "stylesheet missing tokens.css parity declaration: {token}"
        );
    }
    assert!(
        !html.contains("--bg: #f8f9ff;")
            && !html.contains("--surface-subtle: #eff4ff;")
            && !html.contains("--text: #0b1c30;")
            && !html.contains("border-radius: 999px;")
            && !html.contains("border-radius: 3px;"),
        "stylesheet must not drift back to legacy colors or rounded/3px/999px radii"
    );

    // 24px minimum target sizing on .deferred-clear-btn and .copy-btn.
    let deferred_clear_start = html
        .find(".deferred-clear-btn {")
        .expect(".deferred-clear-btn rule");
    let deferred_clear_end = html[deferred_clear_start..]
        .find('}')
        .expect("closing brace for .deferred-clear-btn");
    let deferred_clear_block =
        &html[deferred_clear_start..deferred_clear_start + deferred_clear_end];
    assert!(
        deferred_clear_block.contains("min-height: var(--target-size-min);")
            && deferred_clear_block.contains("min-width: var(--target-size-min);"),
        ".deferred-clear-btn must enforce 24px min-height and min-width via --target-size-min"
    );
    assert!(
        !deferred_clear_block.contains("min-height: 20px;"),
        ".deferred-clear-btn must not hardcode min-height: 20px"
    );

    let copy_btn_start = html.find(".copy-btn {").expect(".copy-btn rule");
    let copy_btn_end = html[copy_btn_start..]
        .find('}')
        .expect("closing brace for .copy-btn");
    let copy_btn_block = &html[copy_btn_start..copy_btn_start + copy_btn_end];
    assert!(
        copy_btn_block.contains("min-height: var(--target-size-min);")
            && copy_btn_block.contains("min-width: var(--target-size-min);")
            && copy_btn_block.contains("display: inline-flex;"),
        ".copy-btn must enforce 24px min-height/min-width and inline-flex centering"
    );

    // Single-row topbar activates at min-width: 1240px (not 1400px).
    assert!(
        html.contains("@media (min-width: 1240px)"),
        "stylesheet must activate single-row topbar at @media (min-width: 1240px)"
    );
    assert!(
        !html.contains("@media (min-width: 1400px)"),
        "stylesheet must not gate single-row topbar behind 1400px"
    );
}

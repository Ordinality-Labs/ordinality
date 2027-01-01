//! Mock-adapter unit tests for layer-by-layer stack merge orchestration:
//! squash restacking + push, queue/auto-merge polling, `--no-wait`, `--skip-checks`,
//! rebase conflict & CI failure halts, and timeout/close/dequeue aborts.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqvcs_cli_runtime::RemoteActionApproval;

use super::orchestrate::{
    orchestrate_stack_merge, poll_until_merged, OrchestrateConfig, StackRestacker,
};
use super::StackMergeNode;
use crate::commands::pr::stack::StackLink;
use crate::commands::pr::sync::LayerRestackOutcome;
use crate::error::CliError;
use crate::forge::capabilities::ForgeCapabilities;
use crate::forge::{
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeAdapter, ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters,
    MergeMethod, MergeOutcome, MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest,
    ReopenChangeRequest, ResolveThreadRequest, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

fn sample_view(number: u64, state: &str, is_draft: bool) -> ChangeRequestView {
    ChangeRequestView {
        number,
        title: format!("PR #{number}"),
        state: state.to_owned(),
        author: "alice".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: format!("feat/{number}"),
        head_oid: "abcd1234".to_owned(),
        url: format!("https://github.com/acme/widgets/pull/{number}"),
        body: String::new(),
        is_draft,
    }
}

fn check(name: &str, bucket: &str) -> CheckStatus {
    CheckStatus {
        name: name.to_owned(),
        state: bucket.to_uppercase(),
        bucket: bucket.to_owned(),
        url: String::new(),
        job_id: None,
        run_id: None,
        required: Some(true),
    }
}

#[derive(Debug, Default)]
struct MockForgeState {
    events: Vec<String>,
    view_states: BTreeMap<u64, VecDeque<String>>,
    check_sequences: BTreeMap<u64, VecDeque<Vec<CheckStatus>>>,
    retargeted_to_trunk: BTreeMap<u64, String>,
    rebased_branches: BTreeMap<String, usize>,
    require_rebased_before_merge: bool,
    trunk_generation: usize,
}

#[derive(Debug)]
struct MockStackForge {
    state: Arc<Mutex<MockForgeState>>,
}

impl MockStackForge {
    fn new(state: Arc<Mutex<MockForgeState>>) -> Self {
        Self { state }
    }
}

impl ForgeAdapter for MockStackForge {
    fn capabilities(&self, _target: &ForgeTarget) -> ForgeCapabilities {
        ForgeCapabilities::full()
    }
    fn list(
        &self,
        _: &ForgeTarget,
        _: &str,
        _: usize,
        _: &ListChangeRequestFilters,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        Ok(Vec::new())
    }
    fn find_by_head(
        &self,
        _: &ForgeTarget,
        _: &str,
        _: &str,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        Ok(Vec::new())
    }
    fn diff(&self, _: &ForgeTarget, _: u64) -> Result<String, CliError> {
        Ok(String::new())
    }
    fn checkout(
        &self,
        _: &ForgeTarget,
        _: u64,
        _: Option<&std::path::Path>,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn create(
        &self,
        _: &ForgeTarget,
        _: &CreateChangeRequest,
        _: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        Err(CliError::Forge("unused".to_owned()))
    }
    fn close(
        &self,
        _: &ForgeTarget,
        _: &CloseChangeRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn reopen(
        &self,
        _: &ForgeTarget,
        _: &ReopenChangeRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn ready(
        &self,
        _: &ForgeTarget,
        _: &ReadyChangeRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn status(&self, _: &ForgeTarget, _: Option<&str>) -> Result<ForgeStatus, CliError> {
        Ok(ForgeStatus::default())
    }
    fn review(
        &self,
        _: &ForgeTarget,
        _: &ReviewRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn reviews(&self, _: &ForgeTarget, _: u64) -> Result<ReviewFeedback, CliError> {
        Ok(ReviewFeedback::default())
    }
    fn reply_thread(
        &self,
        _: &ForgeTarget,
        _: &ThreadReplyRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn set_thread_resolved(
        &self,
        _: &ForgeTarget,
        _: &ResolveThreadRequest,
        _: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        Ok(())
    }
    fn check_logs(&self, _: &ForgeTarget, _: &CheckStatus) -> Result<String, CliError> {
        Ok(String::new())
    }
    fn plan_command(
        &self,
        _: &ForgeTarget,
        _: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }

    fn view(&self, _target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        let mut st = self.state.lock().unwrap();
        let next_state = st
            .view_states
            .get_mut(&number)
            .and_then(|q| {
                if q.len() > 1 {
                    q.pop_front()
                } else {
                    q.front().cloned()
                }
            })
            .unwrap_or_else(|| "MERGED".to_owned());
        st.events.push(format!("view:{number}:{next_state}"));
        let mut view = sample_view(number, &next_state, false);
        if let Some(base) = st.retargeted_to_trunk.get(&number) {
            view.base_ref = base.clone();
        }
        Ok(view)
    }

    fn checks(
        &self,
        _target: &ForgeTarget,
        number: u64,
        _required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        let mut st = self.state.lock().unwrap();
        let checks = st
            .check_sequences
            .get_mut(&number)
            .and_then(|q| {
                if q.len() > 1 {
                    q.pop_front()
                } else {
                    q.front().cloned()
                }
            })
            .unwrap_or_else(|| vec![check("ci/test", "pass")]);
        st.events.push(format!("checks:{number}"));
        Ok(checks)
    }

    fn edit(
        &self,
        _target: &ForgeTarget,
        request: &EditChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        let mut st = self.state.lock().unwrap();
        let base_label = request.base_ref.as_deref().unwrap_or("-");
        st.events
            .push(format!("edit:{}:{base_label}", request.number));
        if let Some(base) = &request.base_ref {
            st.retargeted_to_trunk.insert(request.number, base.clone());
        }
        Ok(sample_view(request.number, "OPEN", false))
    }

    fn merge(
        &self,
        _target: &ForgeTarget,
        options: &MergeRequestOptions,
        _approval: &RemoteActionApproval,
    ) -> Result<MergeOutcome, CliError> {
        let mut st = self.state.lock().unwrap();
        let head_ref = format!("feat/{}", options.number);
        if st.require_rebased_before_merge && st.trunk_generation > 0 {
            let branch_gen = st.rebased_branches.get(&head_ref).copied().unwrap_or(0);
            if branch_gen < st.trunk_generation {
                return Err(CliError::Forge(format!(
                    "branch {head_ref} is out of date with trunk (gen {branch_gen} < {})",
                    st.trunk_generation
                )));
            }
            if st
                .retargeted_to_trunk
                .get(&options.number)
                .map(String::as_str)
                != Some("main")
            {
                return Err(CliError::Forge(format!(
                    "PR #{} must be retargeted to main before merging",
                    options.number
                )));
            }
        }
        st.events.push(format!("merge:{}", options.number));
        st.trunk_generation = st.trunk_generation.saturating_add(1);
        if options.queue {
            Ok(MergeOutcome::Queued)
        } else if options.auto {
            Ok(MergeOutcome::AutoMergeScheduled)
        } else {
            Ok(MergeOutcome::Merged)
        }
    }
}

struct MockRestacker {
    state: Arc<Mutex<MockForgeState>>,
    conflict_on_merged_head: Option<(String, Vec<String>)>,
}

impl StackRestacker for MockRestacker {
    fn restack_after_merge(
        &mut self,
        stack_pairs: &[(String, String)],
        merged_head: &str,
        _approval: &RemoteActionApproval,
    ) -> Result<LayerRestackOutcome, CliError> {
        let mut st = self.state.lock().unwrap();
        st.events.push(format!("restack:{merged_head}"));
        if let Some((trigger, conflicts)) = &self.conflict_on_merged_head
            && trigger == merged_head
        {
            return Ok(LayerRestackOutcome {
                pruned: vec![merged_head.to_owned()],
                rebased: Vec::new(),
                pushed: Vec::new(),
                conflicts: conflicts.clone(),
                warnings: Vec::new(),
            });
        }
        let trunk_gen = st.trunk_generation;
        let remaining: Vec<String> = stack_pairs
            .iter()
            .filter(|(h, _)| h != merged_head)
            .map(|(h, _)| h.clone())
            .collect();
        for branch in &remaining {
            st.rebased_branches.insert(branch.clone(), trunk_gen);
        }
        Ok(LayerRestackOutcome {
            pruned: vec![merged_head.to_owned()],
            rebased: remaining.clone(),
            pushed: remaining,
            conflicts: Vec::new(),
            warnings: Vec::new(),
        })
    }
}

fn test_approval() -> RemoteActionApproval {
    pqvcs_cli_runtime::RunContext::without_directory(crate::term::Presentation::plain())
        .without_agent_credentials()
        .authorize_remote_action(None, "ord pr merge --stack", "unit test")
        .unwrap()
}

fn three_layer_nodes() -> Vec<StackMergeNode> {
    let mut v10 = sample_view(10, "OPEN", false);
    v10.base_ref = "main".to_owned();
    let mut v11 = sample_view(11, "OPEN", false);
    v11.base_ref = "feat/10".to_owned();
    let mut v12 = sample_view(12, "OPEN", false);
    v12.base_ref = "feat/11".to_owned();
    v12.body = "Body 12\n\n<!-- ord-stack:begin -->\nold\n<!-- ord-stack:end -->".to_owned();
    vec![
        StackMergeNode {
            head_ref: "feat/10".to_owned(),
            base_ref: "main".to_owned(),
            pr: Some(v10),
            checks: vec![check("ci/test", "pass")],
            reviews: None,
        },
        StackMergeNode {
            head_ref: "feat/11".to_owned(),
            base_ref: "feat/10".to_owned(),
            pr: Some(v11),
            checks: vec![check("ci/test", "pass")],
            reviews: None,
        },
        StackMergeNode {
            head_ref: "feat/12".to_owned(),
            base_ref: "feat/11".to_owned(),
            pr: Some(v12),
            checks: vec![check("ci/test", "pass")],
            reviews: None,
        },
    ]
}

fn test_target() -> ForgeTarget {
    ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/widgets".to_owned(),
    }
}

fn base_config() -> OrchestrateConfig {
    OrchestrateConfig {
        trunk: "main".to_owned(),
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: false,
        queue: false,
        no_wait: false,
        skip_checks: false,
        poll_interval: Duration::from_secs(1),
        timeout: Duration::from_secs(30),
    }
}

#[test]
fn orchestrate_squash_stack_rebases_pushes_retargets_and_checks_each_layer() {
    let state = Arc::new(Mutex::new(MockForgeState {
        require_rebased_before_merge: true,
        ..MockForgeState::default()
    }));
    let forge = MockStackForge::new(Arc::clone(&state));
    let mut restacker = MockRestacker {
        state: Arc::clone(&state),
        conflict_on_merged_head: None,
    };
    let nodes = three_layer_nodes();
    let approval = test_approval();
    let clock = Cell::new(Duration::ZERO);

    let exec = orchestrate_stack_merge(
        &forge,
        &test_target(),
        &nodes,
        3,
        &[],
        &base_config(),
        &approval,
        &mut restacker,
        |d| clock.set(clock.get() + d),
        || clock.get(),
    )
    .expect("3-layer squash stack should land cleanly");

    assert_eq!(exec.status, MergeOutcome::Merged);
    assert_eq!(exec.merged.len(), 3);
    assert_eq!(exec.retargeted.len(), 2);
    assert_eq!(exec.rebased, vec!["feat/11", "feat/12"]);
    assert_eq!(exec.pushed, vec!["feat/11", "feat/12"]);

    let events = state.lock().unwrap().events.clone();
    assert_eq!(
        events,
        vec![
            "merge:10",
            "view:10:MERGED",
            "restack:feat/10",
            "edit:11:main",
            "checks:11",
            "merge:11",
            "view:11:MERGED",
            "restack:feat/11",
            "edit:12:main",
            "checks:12",
            "merge:12",
            "view:12:MERGED",
            "restack:feat/12",
        ]
    );
}

#[test]
fn orchestrate_skip_checks_omits_post_push_ci_polling() {
    let state = Arc::new(Mutex::new(MockForgeState {
        require_rebased_before_merge: true,
        ..MockForgeState::default()
    }));
    let forge = MockStackForge::new(Arc::clone(&state));
    let mut restacker = MockRestacker {
        state: Arc::clone(&state),
        conflict_on_merged_head: None,
    };
    let nodes = three_layer_nodes();
    let mut cfg = base_config();
    cfg.skip_checks = true;
    let approval = test_approval();

    let exec = orchestrate_stack_merge(
        &forge,
        &test_target(),
        &nodes,
        2,
        &[],
        &cfg,
        &approval,
        &mut restacker,
        |_| {},
        || Duration::ZERO,
    )
    .expect("--skip-checks should land without polling CI");

    assert_eq!(exec.merged.len(), 2);
    let events = state.lock().unwrap().events.clone();
    assert!(
        !events.iter().any(|e| e.starts_with("checks:")),
        "{events:?}"
    );
}

#[test]
fn orchestrate_queue_and_auto_poll_until_merged_before_retargeting_child() {
    for (queue, auto) in [(true, false), (false, true)] {
        let mut init = MockForgeState {
            require_rebased_before_merge: true,
            ..MockForgeState::default()
        };
        init.view_states.insert(
            10,
            VecDeque::from(["OPEN".to_owned(), "OPEN".to_owned(), "MERGED".to_owned()]),
        );
        init.view_states
            .insert(11, VecDeque::from(["OPEN".to_owned(), "MERGED".to_owned()]));
        let state = Arc::new(Mutex::new(init));
        let forge = MockStackForge::new(Arc::clone(&state));
        let mut restacker = MockRestacker {
            state: Arc::clone(&state),
            conflict_on_merged_head: None,
        };
        let nodes = three_layer_nodes();
        let surviving_links = vec![StackLink {
            number: 12,
            head_ref: "feat/12".to_owned(),
            base_ref: "main".to_owned(),
            url: "https://github.com/acme/widgets/pull/12".to_owned(),
        }];
        let mut cfg = base_config();
        cfg.queue = queue;
        cfg.auto = auto;
        let approval = test_approval();
        let clock = Cell::new(Duration::ZERO);

        let exec = orchestrate_stack_merge(
            &forge,
            &test_target(),
            &nodes,
            2,
            &surviving_links,
            &cfg,
            &approval,
            &mut restacker,
            |d| clock.set(clock.get() + d),
            || clock.get(),
        )
        .expect("queued/auto stack should poll until MERGED");

        assert_eq!(exec.status, MergeOutcome::Merged);
        assert_eq!(exec.merged.len(), 2);
        assert_eq!(exec.retargeted.len(), 2);
        assert_eq!(exec.refreshed.len(), 1);

        let events = state.lock().unwrap().events.clone();
        let pos_merged_10 = events.iter().position(|e| e == "view:10:MERGED").unwrap();
        let pos_edit_11 = events.iter().position(|e| e == "edit:11:main").unwrap();
        let pos_merged_11 = events.iter().position(|e| e == "view:11:MERGED").unwrap();
        let pos_restack_11 = events.iter().position(|e| e == "restack:feat/11").unwrap();
        let pos_edit_12 = events.iter().position(|e| e == "edit:12:main").unwrap();
        assert!(pos_merged_10 < pos_edit_11, "{events:?}");
        assert!(
            pos_merged_11 < pos_restack_11 && pos_restack_11 < pos_edit_12,
            "{events:?}"
        );
    }
}

#[test]
fn orchestrate_no_wait_submits_only_bottom_pr_without_retargeting_children() {
    for (queue, auto, expected) in [
        (true, false, MergeOutcome::Queued),
        (false, true, MergeOutcome::AutoMergeScheduled),
    ] {
        let state = Arc::new(Mutex::new(MockForgeState::default()));
        let forge = MockStackForge::new(Arc::clone(&state));
        let mut restacker = MockRestacker {
            state: Arc::clone(&state),
            conflict_on_merged_head: None,
        };
        let nodes = three_layer_nodes();
        let mut cfg = base_config();
        cfg.queue = queue;
        cfg.auto = auto;
        cfg.no_wait = true;
        let approval = test_approval();

        let exec = orchestrate_stack_merge(
            &forge,
            &test_target(),
            &nodes,
            1,
            &[],
            &cfg,
            &approval,
            &mut restacker,
            |_| {},
            || Duration::ZERO,
        )
        .expect("--no-wait should succeed cleanly");

        assert_eq!(exec.status, expected);
        assert!(exec.merged.is_empty());
        assert_eq!(exec.queued.len(), 1);
        assert_eq!(exec.queued[0].number, 10);
        assert_eq!(exec.queued[0].outcome, expected);
        assert!(exec.retargeted.is_empty());
        assert!(exec.rebased.is_empty());
        assert_eq!(state.lock().unwrap().events, vec!["merge:10"]);
    }
}

#[test]
fn orchestrate_halts_on_rebase_conflict_and_post_push_ci_failure() {
    let state = Arc::new(Mutex::new(MockForgeState::default()));
    let forge = MockStackForge::new(Arc::clone(&state));
    let mut restacker = MockRestacker {
        state: Arc::clone(&state),
        conflict_on_merged_head: Some(("feat/10".to_owned(), vec!["feat/11".to_owned()])),
    };
    let nodes = three_layer_nodes();
    let approval = test_approval();

    let err = orchestrate_stack_merge(
        &forge,
        &test_target(),
        &nodes,
        3,
        &[],
        &base_config(),
        &approval,
        &mut restacker,
        |_| {},
        || Duration::ZERO,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("PR #11 (feat/11)"), "{err}");
    assert!(err.contains("already merged: PR #10 (feat/10)"), "{err}");
    assert!(err.contains("conflicted: feat/11"), "{err}");
    assert!(
        err.contains("remaining: PR #11 (feat/11), PR #12 (feat/12)"),
        "{err}"
    );
    assert!(err.contains("ord pr sync"), "{err}");
    let events = state.lock().unwrap().events.clone();
    assert!(
        !events
            .iter()
            .any(|e| e == "merge:11" || e == "edit:11:main"),
        "{events:?}"
    );

    let mut ci_state_init = MockForgeState::default();
    ci_state_init.check_sequences.insert(
        11,
        VecDeque::from([
            vec![check("ci/unit", "pending")],
            vec![check("ci/unit", "fail")],
        ]),
    );
    let ci_state = Arc::new(Mutex::new(ci_state_init));
    let ci_forge = MockStackForge::new(Arc::clone(&ci_state));
    let mut ci_restacker = MockRestacker {
        state: Arc::clone(&ci_state),
        conflict_on_merged_head: None,
    };
    let clock = Cell::new(Duration::ZERO);
    let ci_err = orchestrate_stack_merge(
        &ci_forge,
        &test_target(),
        &nodes,
        3,
        &[],
        &base_config(),
        &approval,
        &mut ci_restacker,
        |d| clock.set(clock.get() + d),
        || clock.get(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        ci_err.contains("CI checks failed after restack (ci/unit)"),
        "{ci_err}"
    );
    assert!(
        ci_err.contains("already merged: PR #10 (feat/10)"),
        "{ci_err}"
    );
    assert!(
        ci_err.contains("remaining: PR #11 (feat/11), PR #12 (feat/12)"),
        "{ci_err}"
    );
    assert!(!ci_state
        .lock()
        .unwrap()
        .events
        .iter()
        .any(|e| e == "merge:11"));
}

#[test]
fn poll_until_merged_aborts_on_timeout_closed_and_dequeued() {
    let mut st_timeout = MockForgeState::default();
    st_timeout
        .view_states
        .insert(10, VecDeque::from(["OPEN".to_owned()]));
    let forge = MockStackForge::new(Arc::new(Mutex::new(st_timeout)));
    let clock = Cell::new(Duration::ZERO);
    let err = poll_until_merged(
        &forge,
        &test_target(),
        10,
        Duration::from_secs(5),
        Duration::from_secs(10),
        |d| clock.set(clock.get() + d),
        || clock.get(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("timed out after 10s"), "{err}");

    let mut st_closed = MockForgeState::default();
    st_closed
        .view_states
        .insert(10, VecDeque::from(["CLOSED".to_owned()]));
    let forge_closed = MockStackForge::new(Arc::new(Mutex::new(st_closed)));
    let err_closed = poll_until_merged(
        &forge_closed,
        &test_target(),
        10,
        Duration::from_secs(1),
        Duration::from_secs(10),
        |_| {},
        || Duration::ZERO,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err_closed.contains("was closed before merging"),
        "{err_closed}"
    );

    let mut st_dequeued = MockForgeState::default();
    st_dequeued
        .view_states
        .insert(10, VecDeque::from(["DEQUEUED".to_owned()]));
    let forge_dequeued = MockStackForge::new(Arc::new(Mutex::new(st_dequeued)));
    let err_dequeued = poll_until_merged(
        &forge_dequeued,
        &test_target(),
        10,
        Duration::from_secs(1),
        Duration::from_secs(10),
        |_| {},
        || Duration::ZERO,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err_dequeued.contains("left the merge queue"),
        "{err_dequeued}"
    );
}

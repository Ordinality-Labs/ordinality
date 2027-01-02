//! `ord agent` and `ord workspace` lifecycle subprocess methods for [`OrdClient`].

use std::sync::Arc;

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::model::DiffData;
use crate::model_diff::AgentDiffData;
use crate::model_lifecycle::{
    AgentCheckpointData, AgentCloseData, AgentCompareData, AgentPromoteData, AgentRollbackData,
    WorkspaceAddData, WorkspaceForgetData, WorkspacePruneData, WorkspaceRemoveData,
    WorkspaceRenameData, WorkspaceUpdateStaleData,
};

pub fn build_agent_diff_args(run_id: &str) -> Vec<String> {
    vec!["agent".to_owned(), "diff".to_owned(), run_id.to_owned()]
}

pub fn build_agent_close_args(run_id: Option<&str>, all: bool, snapshot: bool) -> Vec<String> {
    let mut args = vec!["agent".to_owned(), "close".to_owned()];
    if all {
        args.push("--all".to_owned());
    }
    if snapshot {
        args.push("--snapshot".to_owned());
    }
    if let Some(id) = run_id {
        args.push(id.to_owned());
    }
    args
}

pub fn build_agent_checkpoint_args(name: &str, message: Option<&str>) -> Vec<String> {
    let mut args = vec!["agent".to_owned(), "checkpoint".to_owned(), name.to_owned()];
    if let Some(msg) = message.filter(|m| !m.trim().is_empty()) {
        args.push("-m".to_owned());
        args.push(msg.to_owned());
    }
    args
}

pub fn build_agent_rollback_args(
    run_id: &str,
    checkpoint: Option<&str>,
    to_start: bool,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["agent".to_owned(), "rollback".to_owned()];
    if to_start {
        args.push("--to-start".to_owned());
    } else if let Some(name) = checkpoint {
        args.push(name.to_owned());
    }
    args.push("--run".to_owned());
    args.push(run_id.to_owned());
    if dry_run {
        args.push("--dry-run".to_owned());
    } else {
        args.push("--yes".to_owned());
    }
    args
}

pub fn build_agent_compare_args(run_a: &str, run_b: &str) -> Vec<String> {
    vec![
        "agent".to_owned(),
        "compare".to_owned(),
        "--stat".to_owned(),
        run_a.to_owned(),
        run_b.to_owned(),
    ]
}

pub fn build_agent_promote_args(
    run_id: &str,
    save: bool,
    message: Option<&str>,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["agent".to_owned(), "promote".to_owned(), run_id.to_owned()];
    if save {
        args.push("--save".to_owned());
    }
    if let Some(msg) = message.filter(|m| !m.trim().is_empty()) {
        args.push("-m".to_owned());
        args.push(msg.to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub fn build_workspace_add_args(
    path: &str,
    name: Option<&str>,
    revision: Option<&str>,
) -> Vec<String> {
    let mut args = vec!["workspace".to_owned(), "add".to_owned(), path.to_owned()];
    if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
        args.push("--name".to_owned());
        args.push(n.to_owned());
    }
    if let Some(r) = revision.filter(|s| !s.trim().is_empty()) {
        args.push("-r".to_owned());
        args.push(r.to_owned());
    }
    args
}

pub fn build_workspace_rename_args(old_name: &str, new_name: &str) -> Vec<String> {
    vec![
        "workspace".to_owned(),
        "rename".to_owned(),
        old_name.to_owned(),
        new_name.to_owned(),
    ]
}

pub fn build_workspace_remove_args(name: &str, force: bool) -> Vec<String> {
    let mut args = vec!["workspace".to_owned(), "remove".to_owned(), name.to_owned()];
    if force {
        args.push("--force".to_owned());
    }
    args
}

pub fn build_workspace_forget_args(name: &str) -> Vec<String> {
    vec!["workspace".to_owned(), "forget".to_owned(), name.to_owned()]
}

pub fn build_workspace_prune_args(dry_run: bool) -> Vec<String> {
    let mut args = vec!["workspace".to_owned(), "prune".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub fn build_workspace_update_stale_args() -> Vec<String> {
    vec!["workspace".to_owned(), "update-stale".to_owned()]
}

impl OrdClient {
    fn call_owned_args_cancellable<T: serde::de::DeserializeOwned>(
        &self,
        args: &[String],
        handle: &Arc<ProcessHandle>,
    ) -> Result<T, ClientError> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    pub(crate) fn agent_diff_cancellable(
        &self,
        run_id: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<DiffData, ClientError> {
        let args = build_agent_diff_args(run_id);
        self.call_owned_args_cancellable::<AgentDiffData>(&args, handle)
            .map(AgentDiffData::into_diff_data)
    }

    pub(crate) fn agent_close_cancellable(
        &self,
        run_id: Option<&str>,
        all: bool,
        snapshot: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentCloseData, ClientError> {
        let args = build_agent_close_args(run_id, all, snapshot);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn agent_checkpoint_cancellable(
        &self,
        name: &str,
        message: Option<&str>,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentCheckpointData, ClientError> {
        let args = build_agent_checkpoint_args(name, message);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn agent_rollback_cancellable(
        &self,
        run_id: &str,
        checkpoint: Option<&str>,
        to_start: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentRollbackData, ClientError> {
        let args = build_agent_rollback_args(run_id, checkpoint, to_start, dry_run);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn agent_compare_cancellable(
        &self,
        run_a: &str,
        run_b: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentCompareData, ClientError> {
        let args = build_agent_compare_args(run_a, run_b);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn agent_promote_cancellable(
        &self,
        run_id: &str,
        save: bool,
        message: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<AgentPromoteData, ClientError> {
        let args = build_agent_promote_args(run_id, save, message, dry_run);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_add_cancellable(
        &self,
        path: &str,
        name: Option<&str>,
        revision: Option<&str>,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspaceAddData, ClientError> {
        let args = build_workspace_add_args(path, name, revision);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_rename_cancellable(
        &self,
        old_name: &str,
        new_name: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspaceRenameData, ClientError> {
        let args = build_workspace_rename_args(old_name, new_name);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_remove_cancellable(
        &self,
        name: &str,
        force: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspaceRemoveData, ClientError> {
        let args = build_workspace_remove_args(name, force);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_forget_cancellable(
        &self,
        name: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspaceForgetData, ClientError> {
        let args = build_workspace_forget_args(name);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_prune_cancellable(
        &self,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspacePruneData, ClientError> {
        let args = build_workspace_prune_args(dry_run);
        self.call_owned_args_cancellable(&args, handle)
    }

    pub(crate) fn workspace_update_stale_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<WorkspaceUpdateStaleData, ClientError> {
        let args = build_workspace_update_stale_args();
        self.call_owned_args_cancellable(&args, handle)
    }
}

//! Compatibility re-exports for remote action approval helpers now hosted in
//! [`pqvcs_cli_runtime::remote_gate`].

pub use pqvcs_cli_runtime::remote_gate::{
    require_remote_action_approval, require_remote_action_approval_with_io,
    resolve_remote_actions_policy, RemoteActionApproval,
};

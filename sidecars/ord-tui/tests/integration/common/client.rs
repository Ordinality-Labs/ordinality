//! Test-only [`OrdClient`] query helpers built on public [`OrdClient::call_json`].

use ord_tui::client::{ClientError, OrdClient};
use ord_tui::model::{BranchListData, OpLogData};
use ord_tui::model_ext::StashListData;

pub fn branch_list(client: &OrdClient) -> Result<BranchListData, ClientError> {
    client.call_json(&["branch", "list"])
}

pub fn op_log(client: &OrdClient, limit: usize) -> Result<OpLogData, ClientError> {
    let limit_str = limit.to_string();
    client.call_json(&["op", "log", "-n", &limit_str])
}

pub fn stash_list(client: &OrdClient) -> Result<StashListData, ClientError> {
    client.call_json(&["stash", "list"])
}

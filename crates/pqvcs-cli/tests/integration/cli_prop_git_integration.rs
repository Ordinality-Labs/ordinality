//! Git bridge property-based integration tests for `pqvcs-cli`.

use common::git as git_common;
use pqvcs_cli_test_support as common;
mod prop_git_agent;
mod prop_git_clean;
mod prop_git_drift;
mod prop_git_export;
mod prop_git_ignore;
mod prop_git_import;
mod prop_git_index;
mod prop_git_no_panic;
mod prop_git_objects;
mod prop_git_smudge;
mod prop_git_undo;
mod prop_git_verify;
mod prop_git_wc;
#[allow(dead_code)]
mod reference;

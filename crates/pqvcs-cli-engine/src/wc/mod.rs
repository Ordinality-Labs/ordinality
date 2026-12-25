//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout and conflict files (Requirements 8, 9, 10).

pub mod scan;

pub use pqvcs_cli_wc::wc::{
    build_tree, checkout, conflict, file_kind, ignore, merge, myers, overlay, portable, state,
    tree, tree_merge, GitWcRules, MAX_EXCLUDE_FILE_BYTES, MAX_GIT_CONFIG_BYTES, RESCUE_DESCRIPTION,
};

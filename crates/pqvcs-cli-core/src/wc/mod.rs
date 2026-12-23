//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout and conflict files (Requirements 8, 9, 10).

pub mod checkout;
pub mod conflict;
pub mod file_kind;
pub mod ignore;
pub mod merge;
pub mod overlay;
pub mod portable;
pub mod scan;
pub mod state;
/// Cached Merkle tree flattening, diffing, and splicing helpers.
pub mod tree;
pub mod tree_merge;

/// Builds a hierarchical [`Tree`](pqvcs_kernel::history::Tree) from a flat
/// path map.
pub use tree::build_tree;

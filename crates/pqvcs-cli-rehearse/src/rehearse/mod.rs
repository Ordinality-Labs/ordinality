//! M9a integration rehearsal. This module holds the first stage, the
//! read-only candidate inventory (`docs/m9/design.md` section 2.1). Later
//! stages add rehearsal over an in-memory overlay store.
//!
//! Nothing here writes to the working copy, the ord repository directory, the
//! Git directory, any ref or any remote. The only lock taken is the shared
//! read lock of `Repo::open(.., LockMode::Read)`.

pub(crate) mod candidate_tree;
pub(crate) mod capped;
#[doc(hidden)]
pub mod git_probe;
#[doc(hidden)]
pub mod github;
#[doc(hidden)]
pub mod graph;
#[doc(hidden)]
pub mod groups;
pub(crate) mod inventory;
pub(crate) mod package;
pub(crate) mod package_render;
pub(crate) mod pairs;
#[doc(hidden)]
pub mod pairs_export;
#[doc(hidden)]
pub mod pairs_matrix;
#[doc(hidden)]
pub mod pairs_render;
#[doc(hidden)]
pub mod pairs_types;
pub(crate) mod paths;
pub(crate) mod plan;
pub(crate) mod plan_render;
#[doc(hidden)]
pub mod plan_types;
#[doc(hidden)]
pub mod render;
#[doc(hidden)]
pub mod types;
#[doc(hidden)]
pub mod waves;

pub use self::capped::DEFAULT_CAP_BYTES;
pub use self::pairs::rehearse_branch_against;
pub use self::pairs_types::{BranchRehearsalReport, CandidateState, Completion, PairClass};

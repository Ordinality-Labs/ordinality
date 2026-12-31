//! M9a integration rehearsal. This module holds the first stage, the
//! read-only candidate inventory (`docs/m9/design.md` section 2.1). Later
//! stages add rehearsal over an in-memory overlay store.
//!
//! Nothing here writes to the working copy, the ord repository directory, the
//! Git directory, any ref or any remote. The only lock taken is the shared
//! read lock of `Repo::open(.., LockMode::Read)`.

pub(crate) mod candidate_tree;
pub(crate) mod capped;
pub(crate) mod git_probe;
pub(crate) mod github;
pub(crate) mod graph;
pub(crate) mod groups;
pub(crate) mod html_export;
pub(crate) mod inventory;
pub(crate) mod package;
pub(crate) mod package_render;
pub(crate) mod pairs;
pub(crate) mod pairs_export;
pub(crate) mod pairs_matrix;
pub(crate) mod pairs_render;
#[cfg(test)]
mod pairs_tests;
pub(crate) mod pairs_types;
pub(crate) mod paths;
pub(crate) mod plan;
pub(crate) mod plan_render;
pub(crate) mod plan_types;
pub(crate) mod render;
pub(crate) mod saved;
pub(crate) mod saved_parse;
#[cfg(test)]
mod saved_tests;
pub(crate) mod types;
pub(crate) mod waves;

pub use self::capped::DEFAULT_CAP_BYTES;
pub use self::pairs::rehearse_branch_against;
pub use self::pairs_types::{BranchRehearsalReport, CandidateState, Completion, PairClass};
pub use self::saved::{load_and_verify_rehearsal_wave, VerifiedRehearsalWave};

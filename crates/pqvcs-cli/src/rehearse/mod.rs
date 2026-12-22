//! M9a integration rehearsal. This module holds the first stage, the
//! read-only candidate inventory (`docs/m9/design.md` section 2.1). Later
//! stages add rehearsal over an in-memory overlay store.
//!
//! Nothing here writes to the working copy, the ord repository directory, the
//! Git directory, any ref or any remote. The only lock taken is the shared
//! read lock of `Repo::open(.., LockMode::Read)`.

pub(crate) mod git_probe;
pub(crate) mod github;
pub(crate) mod inventory;
pub(crate) mod render;
pub(crate) mod types;

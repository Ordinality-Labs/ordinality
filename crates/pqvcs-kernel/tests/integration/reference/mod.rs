//! Independent reference models for the property tests.
//!
//! Nothing in this module calls `pqvcs_kernel`. Each model is written directly
//! from the rules in requirements.md and design.md, so a property that compares
//! the kernel with a model checks the kernel against the spec, not against itself.

pub mod artifact;
pub mod encoding;
pub mod git;
pub mod hash;
pub mod history;
pub mod identity;
pub mod keys;
pub mod merkle;

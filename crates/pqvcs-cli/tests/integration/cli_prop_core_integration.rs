//! Core (non-Git) property-based integration tests for `pqvcs-cli`.

#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;
mod prop_display;
mod prop_ignore;
mod prop_no_escape;
mod prop_portable;
mod prop_roundtrip;
mod prop_undo;
mod prop_undo_run;
mod prop_unmaterialized;
mod prop_verify;
#[allow(dead_code)]
#[path = "../reference/mod.rs"]
mod reference;

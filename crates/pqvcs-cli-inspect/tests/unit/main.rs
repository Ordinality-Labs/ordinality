#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod bisect;
mod bisect_render;
mod bugreport;
mod doctor;
mod evolog;
mod file;
mod gc;
mod gc_render;
mod key_manifest_format;
mod log;
mod log_export;
mod log_export_html;
mod op;
mod orphan_locks;
mod provenance;
mod range_diff;
mod rev_order;
mod status;
mod verify;
mod verify_repair;

//! Consolidated unit and integration tests for `pqvcs-kernel-store`.

mod cases;
mod golden;
mod reference;
mod test_dir;
mod vector_file;

mod batch_contains_and_pack_stage;
mod chunk_fs;
mod golden_loose;
mod golden_pack;
mod prop_store;
mod store;
mod store_fs;
mod store_pack;
mod store_pack_cache;
mod store_pack_cache_cold_start;
mod store_pack_cache_miss_probes;
mod store_pack_delta;
mod store_prefix_probe;

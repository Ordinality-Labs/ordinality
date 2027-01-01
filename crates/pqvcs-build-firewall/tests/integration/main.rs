//! Consolidated integration tests for `pqvcs-build-firewall`.

mod at_c20_lock_qualification_mutants;
mod at_c20_positive;
#[cfg(feature = "provenance")]
mod at_c20_provenance;
mod at_c20_release_boundary;
mod bounded_regular_file_reads;
mod compare_builds_checksums;
mod metadata_path;
mod repro_targets;

//! Consolidated unit tests relocated from `src/`.

mod appliance;
mod appliance_admin_client;
mod appliance_admin_scim;
mod appliance_error_sanitization;
mod appliance_jwks_rotation;
mod appliance_jwks_security;
mod appliance_keepalive;
mod appliance_oidc_concurrency;
mod appliance_oidc_offlock;
mod appliance_oidc_pruning;
mod appliance_oidc_verified_email;
mod appliance_saml_sp;
mod appliance_saml_sp_request_id;
mod appliance_scim_directory;
mod appliance_scim_directory_perf;
mod appliance_siem_forwarder;
mod appliance_siem_forwarder_perf;
mod control_plane_proof_delta;
mod control_plane_proof_delta_fixture;
mod daemon_backup;
mod daemon_config;
mod daemon_telemetry;
mod daemon_witness;
mod jsonl_audit;
mod lib_tests;
mod lifecycle_journal;

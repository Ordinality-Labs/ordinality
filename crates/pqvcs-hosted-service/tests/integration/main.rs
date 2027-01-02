//! Consolidated integration tests for `pqvcs-hosted-service`.

mod support;

mod daemon_backup_restore_verify;
mod daemon_concurrency;
mod exit_drill;
mod lifecycle;
mod m7_control_plane;
mod m7_protected_journey;
mod m8_admission;
mod m8_audit_cursor_reload;
mod m8_billing_gcs;
mod m8_billing_hardening;
mod m8_billing_http_concurrency;
mod m8_billing_http_pool;
mod m8_billing_journal;
mod m8_billing_portal_auth;
mod m8_collaboration;
mod m8_daemon_tls;
mod m8_functional_acceptance;
mod m8_ingress;
mod m8_ingress_nonce;
mod m8_license;
mod m8_license_hot_reload;
mod m8_lifecycle;
mod m8_local_evaluation;
mod m8_operations;
mod m8_operator_fanout;
mod m8_operators;
mod m8_recovery;
mod m8_self_serve_billing;
mod m8_transactional_control_plane;
mod operator_process;
mod retain_single_decode;
mod retain_v2_borrowed;
mod rollout_drill;
mod unit;

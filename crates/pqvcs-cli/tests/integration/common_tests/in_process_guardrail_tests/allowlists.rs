/// Explicit allowlist of `cli_core_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const CORE_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_auto_pack_counter.rs",
        "`ord agent -- ...` child run for bulk save `preserve_loose` warrant verification",
    ),
    (
        "cli_daily_vcs.rs",
        "`ord agent -- ...` child runs (calls process::exit / inherits child stdio)",
    ),
    (
        "cli_doctor_lock.rs",
        "cross-process OS flock contention test (`doctor --fix` against held lock)",
    ),
    (
        "cli_ergonomics.rs",
        "single end-to-end binary smoke test (`ord completions bash`)",
    ),
    (
        "cli_hooks.rs",
        "inherited hook stdout/stderr capture and `ord agent -- ...` child runs",
    ),
    (
        "cli_hosted.rs",
        "piped child process with kill timeout for FIFO/symlink non-hanging check",
    ),
    (
        "cli_json_early_errors.rs",
        "binary vs in-process parity checks for early `--json` error envelopes",
    ),
    (
        "cli_lock_timeout.rs",
        "cross-process OS flock contention test (`--lock-timeout`)",
    ),
    (
        "cli_preferences.rs",
        "`ord agent -- ...` child runs for policy, scope, and deny-path enforcement",
    ),
    (
        "cli_presentation.rs",
        "OS BrokenPipe (SIGPIPE) and pager subprocess handling",
    ),
    (
        "cli_save.rs",
        "interactive `$VISUAL` editor subprocess running `ord status` while lock is released",
    ),
    (
        "cli_workspace.rs",
        "concurrent `ord agent -- ...` child processes across separate workspaces",
    ),
];

/// Explicit allowlist of `cli_workflow_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const WORKFLOW_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_agent_inspect.rs",
        "`ord agent -- ...` child runs for run inspection and metadata",
    ),
    (
        "cli_agent_sandbox.rs",
        "real-OS `ord agent -- ...` sandbox enforcement checks",
    ),
    (
        "cli_apply.rs",
        "`ord agent -- ...` delegation scope and `--no-verify` refusal checks",
    ),
    (
        "cli_apply_scoping.rs",
        "`ord agent -- ...` delegation scope enforcement with `--exclude` filtering",
    ),
    (
        "cli_evolog_op_presentation.rs",
        "PTY pager subprocess test spawning `ord` with `ORD_PAGER`",
    ),
    (
        "cli_integrate.rs",
        "interactive merge `$EDITOR` subprocess running `ord status` while lock is released",
    ),
    (
        "cli_interactive_workflows.rs",
        "`ord rebase -i` `$EDITOR` child invocations and dynamic completion binary checks",
    ),
    (
        "cli_pr.rs",
        "PR suite subprocess checks (pending dedicated PR-suite migration)",
    ),
    (
        "cli_rebase_resume_and_guards.rs",
        "`ord rebase -i` `$EDITOR` child invocations (5 calls)",
    ),
    (
        "cli_rehearse.rs",
        "single binary `--help` smoke check (`ord rehearse --help`)",
    ),
    (
        "cli_rehearse_workspace_merge.rs",
        "workspace rehearsal merge `$EDITOR` subprocess checks",
    ),
    (
        "cli_reshape.rs",
        "`ord agent -- ...` delegation scope enforcement checks",
    ),
    (
        "cli_resolve.rs",
        "external merge `--tool` subprocess invocation checks",
    ),
    (
        "cli_switch_coalesce.rs",
        "Linux `strace` syncfs barrier count check spawning `ord` binary",
    ),
];

/// Explicit allowlist of `cli_verify_prop_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const VERIFY_PROP_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_verify.rs",
        "subdirectory `ord verify` binary smoke check",
    ),
    (
        "proof_verify.rs",
        "binary `ord` proof verification and subprocess checks",
    ),
    (
        "proof_verify_contract.rs",
        "`ord agent -- ...` child run for warrant refusal checks",
    ),
    (
        "proof_verify_crypto.rs",
        "`ord agent -- ...` child run for tampered warrant signature checks",
    ),
    (
        "wc_windows.rs",
        "Windows-only working-copy subprocess suite",
    ),
];

/// Explicit allowlist of `cli_git_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const GIT_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_git_colocate.rs",
        "symlinked parent working-directory `ord_command` cwd checks",
    ),
    (
        "cli_git_export.rs",
        "cross-process lock contention and paused export subprocess checks",
    ),
    (
        "git_commands.rs",
        "cross-process `ord` fetch/push/lock subprocess checks",
    ),
    (
        "git_common/agent_helpers.rs",
        "shared `ord agent -- ...` helper builder for colocated Git agent tests",
    ),
    (
        "git_windows.rs",
        "Windows-only colocated Git subprocess suite",
    ),
    (
        "prop_git_agent.rs",
        "`ord agent -- ...` child runs and CLI smoke checks",
    ),
    (
        "prop_git_no_panic.rs",
        "CLI crash-resistance subprocess checks",
    ),
    ("prop_git_smudge.rs", "CLI subprocess smudge smoke check"),
    ("prop_git_undo.rs", "CLI subprocess undo smoke check"),
];

/// Explicit allowlist of `backend_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const BACKEND_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "backend_agent.rs",
        "backend agent subprocess suite (pending dedicated backend-agent migration)",
    ),
    (
        "backend_agent_sandbox_helpers.rs",
        "shared `ord agent -- ...` sandbox helper builders for backend agent tests",
    ),
    (
        "backend_agent_scope.rs",
        "backend agent scope subprocess suite (pending dedicated backend-agent migration)",
    ),
    (
        "backend_agent_timeout_revert.rs",
        "backend agent timeout/revert subprocess suite (pending dedicated backend-agent migration)",
    ),
    (
        "backend_agent_watch_and_gates.rs",
        "backend agent watch/gates subprocess suite (pending dedicated backend-agent migration)",
    ),
    (
        "backend_multi_workspace_supervision.rs",
        "backend multi-workspace supervision subprocess suite (pending dedicated backend-agent migration)",
    ),
    (
        "cli_backend_smoke.rs",
        "backend CLI smoke subprocess suite (pending dedicated backend-agent migration)",
    ),
];

/// Explicit allowlist of `fault_integration` module files permitted to
/// spawn the `ord` binary as a subprocess, with a one-line reason for each.
pub(super) const FAULT_SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
    (
        "backend_prop_git_crash.rs",
        "post-crash `ord verify` subprocess verification",
    ),
    (
        "export_fault_env.rs",
        "process-fault injection checks using `ORD_TEST_FAULT`",
    ),
];

/// Explicit allowlist of `cli_core_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
pub(super) const CORE_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_bundle.rs",
        "tests cross-device bundle trust/untrusted verification with independent device keystores",
    ),
    (
        "cli_bundle_v2.rs",
        "tests cross-device bundle v2 trust, tag signer revocation, and multi-ref import with independent device keystores",
    ),
    (
        "cli_doctor_keystore.rs",
        "mutates/corrupts device keystore directory to verify `doctor` checks",
    ),
    (
        "cli_governance_json.rs",
        "mutates device keystore during `ord key rotate --json` and tests cross-device `ord key import --json`",
    ),
    (
        "cli_init.rs",
        "verifies `ord init` device key creation, strict key generation, and keystore-inside-wc guardrails",
    ),
    (
        "cli_key.rs",
        "mutates device/trust keystores during key export, trust, rotate, and revoke tests",
    ),
    (
        "cli_key_manifest.rs",
        "mutates device/trust keystores during manifest export, import --check/--prune, and verify --fail-on-revoked tests",
    ),
    (
        "cli_key_prefix.rs",
        "mutates device/trust keystores during key prefix label, trust, untrust, and revoke tests",
    ),
    (
        "cli_recovery_bugreport.rs",
        "verifies `ORD_KEY_DIR` redaction in bugreport output",
    ),
    (
        "cli_usage.rs",
        "verifies no-repo commands leave fresh device-keys and sign-keys directories empty",
    ),
];

/// Explicit allowlist of `cli_workflow_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
pub(super) const WORKFLOW_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_agent_sandbox.rs",
        "writes a sentinel file into an isolated device keystore to verify OS sandbox read denial",
    ),
    (
        "cli_pr_trust.rs",
        "tests `ord pr check` signer trust-gating with an isolated device keystore",
    ),
];

/// Explicit allowlist of `cli_git_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
pub(super) const GIT_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[(
    "git_common.rs",
    "verifies `ord init` / `ord git` device key creation count and keystore-inside-wc refusal",
)];

/// Explicit allowlist of `cli_verify_prop_integration` module files permitted
/// to allocate unshared key directories via `OrdHarness::new`.
pub(super) const VERIFY_PROP_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "cli_provenance.rs",
        "mutates trust/revocation stores during signer label and trust-gating provenance tests",
    ),
    (
        "m8_protected.rs",
        "generates an independent signer anchor set distinct from the shared device key",
    ),
    (
        "proof_trust_unified.rs",
        "exercises signer revocation and creates a distinct revoked signer for the mixed trust manifest",
    ),
    (
        "proof_verify_crypto.rs",
        "creates an independent untrusted signer key to verify proof signer rejection",
    ),
];

/// Explicit allowlist of `backend_integration` module files permitted to
/// allocate unshared key directories via `OrdHarness::new`.
pub(super) const BACKEND_ORD_HARNESS_NEW_ALLOWLIST: &[(&str, &str)] = &[
    (
        "backend_agent.rs",
        "verifies invalid `--hours` exits before creating any files in `ord.key_dir()`",
    ),
    (
        "cli_backend_smoke.rs",
        "verifies `ord init` creates a device key in a fresh keystore directory",
    ),
];

/// Explicit allowlist of `cli_core_integration` module files permitted to
/// construct process-local `RepoTemplate` instances.
pub(super) const CORE_REPO_TEMPLATE_ALLOWLIST: &[(&str, &str)] = &[];

/// Explicit allowlist of `cli_workflow_integration` module files permitted to
/// construct process-local `RepoTemplate` instances.
pub(super) const WORKFLOW_REPO_TEMPLATE_ALLOWLIST: &[(&str, &str)] = &[];

/// Explicit allowlist of `cli_git_integration` module files permitted to
/// construct process-local `RepoTemplate` instances.
pub(super) const GIT_REPO_TEMPLATE_ALLOWLIST: &[(&str, &str)] = &[(
    "git_common.rs",
    "unit tests exercising `RepoTemplate::sharing_keys` config-cache rebasing directly",
)];

/// Explicit allowlist of `cli_verify_prop_integration` module files permitted
/// to construct process-local `RepoTemplate` instances.
pub(super) const VERIFY_PROP_REPO_TEMPLATE_ALLOWLIST: &[(&str, &str)] = &[];

/// Explicit allowlist of `backend_integration` module files permitted to
/// construct process-local `RepoTemplate` instances.
pub(super) const BACKEND_REPO_TEMPLATE_ALLOWLIST: &[(&str, &str)] = &[];

/// Explicit allowlist of module files permitted to spawn `python3` directly
/// (empty: PTY tests must use `unix_pty::run_ord_in_pty*`).
pub(super) const PYTHON3_ALLOWLIST: &[(&str, &str)] = &[];

use std::path::Path;

use super::{CliError, Duration, InvalidPathReason, PathBuf, ScopeViolationDisposition};

#[test]
fn repository_exists_hint_does_not_interpolate_path_into_rmdir() {
    let err = CliError::RepositoryExists(PathBuf::from("/home/alex/My Project/.ord"));
    let shown = err.to_string();
    assert!(
        shown.contains("'rmdir .ord' in /home/alex/My Project"),
        "{shown}"
    );
    assert!(!shown.contains("rmdir /"), "{shown}");
}

#[test]
fn git_error_escapes_command_and_stderr() {
    let error = CliError::Git {
        command: "update-ref\n".to_owned(),
        status: Some(1),
        stderr: "ref locked\x1b[31m\n".to_owned(),
    };
    let shown = error.to_string();
    assert!(shown.contains(r"update-ref\x0a"), "{shown}");
    assert!(shown.contains("exit status 1"), "{shown}");
    assert!(shown.contains(r"ref locked\x1b[31m\x0a"), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
}

#[test]
fn io_error_paths_are_escaped() {
    let err = CliError::Io {
        path: PathBuf::from("repo\x1b[31m\n"),
        source: std::io::Error::from(std::io::ErrorKind::NotFound),
    };
    let shown = err.to_string();
    assert!(shown.starts_with("repo\\x1b[31m\\x0a: "), "{shown}");
    assert!(!shown.contains('\x1b'));
}

#[test]
fn path_not_found_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::PathNotFound(b"line\nfeed\x1b[31m".to_vec());
    let shown = err.to_string();
    assert_eq!(shown, "path not found: line\\x0afeed\\x1b[31m");
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "path_not_found");
}

#[test]
fn not_colocated_guides_user_and_has_stable_kind() {
    let err = CliError::NotColocated;
    let shown = err.to_string();
    assert!(shown.contains("ord git colocate"), "{shown}");
    assert_eq!(err.stable_kind(), "not_colocated");
}

#[test]
fn agent_scope_violation_lists_paths_patterns_and_restore_hint() {
    let err = CliError::AgentScopeViolation {
        paths: vec!["Cargo.toml".to_owned()],
        allow_patterns: vec!["docs/**".to_owned()],
        deny_patterns: vec!["docs/secret/**".to_owned()],
        disposition: ScopeViolationDisposition::Kept,
    };
    let shown = err.to_string();
    assert!(shown.contains("Cargo.toml"), "{shown}");
    assert!(shown.contains("allowed: docs/**"), "{shown}");
    assert!(shown.contains("denied: docs/secret/**"), "{shown}");
    assert!(shown.contains("ord restore Cargo.toml"), "{shown}");
    assert_eq!(err.stable_kind(), "agent_scope_violation");
    let kept_hint = err.diagnostic().hint.unwrap_or_default();
    assert!(kept_hint.contains("kept on disk"), "{kept_hint}");
    assert!(kept_hint.contains("ord restore Cargo.toml"), "{kept_hint}");

    let pending = CliError::AgentScopeViolation {
        paths: vec!["Cargo.toml".to_owned()],
        allow_patterns: vec!["docs/**".to_owned()],
        deny_patterns: vec!["docs/secret/**".to_owned()],
        disposition: ScopeViolationDisposition::PendingRevert,
    };
    let pending_shown = pending.to_string();
    assert!(
        pending_shown.contains("ord agent will automatically revert"),
        "{pending_shown}"
    );
    assert!(!pending_shown.contains("kept on disk"), "{pending_shown}");
    assert!(!pending_shown.contains("ord restore"), "{pending_shown}");
    let pending_hint = pending.diagnostic().hint.unwrap_or_default();
    assert!(
        pending_hint.contains("ord agent will automatically revert"),
        "{pending_hint}"
    );
    assert!(
        pending_hint.contains("--on-scope-violation keep"),
        "{pending_hint}"
    );
    assert!(!pending_hint.contains("kept on disk"), "{pending_hint}");
    assert!(!pending_hint.contains("ord restore"), "{pending_hint}");

    let rev = CliError::AgentScopeViolation {
        paths: vec!["Cargo.toml".to_owned()],
        allow_patterns: vec!["docs/**".to_owned()],
        deny_patterns: Vec::new(),
        disposition: ScopeViolationDisposition::Reverted,
    };
    let rev_hint = rev.diagnostic().hint.unwrap_or_default();
    assert!(rev_hint.contains("automatically reverted"), "{rev_hint}");
    assert!(rev_hint.contains("--on-scope-violation keep"), "{rev_hint}");
    assert!(!rev_hint.contains("ord restore"), "{rev_hint}");

    let timeout = CliError::AgentTimeout {
        limit: "2s".to_owned(),
        reason: "timeout",
        forced_kill: true,
    };
    assert_eq!(timeout.stable_kind(), "agent_timeout");
    assert!(timeout.to_string().contains("timed out after 2s"));
    assert!(timeout.to_string().contains("SIGKILL"));
}

#[test]
fn path_conflicted_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::PathConflicted(b"src/app\x1b[31m\n.rs".to_vec());
    let shown = err.to_string();
    assert!(shown.contains("src/app\\x1b[31m\\x0a.rs"), "{shown}");
    assert!(shown.contains("ord resolve --list"), "{shown}");
    assert!(
        shown.contains("ord resolve --extract <dest> --side <side> 'src/app\\x1b[31m\\x0a.rs'"),
        "{shown}"
    );
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "path_conflicted");

    let spaced = CliError::PathConflicted(b"dir/my file.txt".to_vec()).to_string();
    assert!(
        spaced.contains("ord resolve --extract <dest> --side <side> 'dir/my file.txt'"),
        "{spaced}"
    );

    let plain = CliError::PathConflicted(b"conflict.txt".to_vec()).to_string();
    assert!(
        plain.contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{plain}"
    );
}

#[test]
fn binary_file_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::BinaryFile(b"assets/logo\x1b[31m\n.png".to_vec());
    let shown = err.to_string();
    assert!(shown.contains("assets/logo\\x1b[31m\\x0a.png"), "{shown}");
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "binary_file");
}

#[test]
fn io_constructor_stores_path_and_source_escapes_display_and_has_stable_kind() {
    let from_str = CliError::io(
        "repo\x1b[31m\n",
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
    );
    match &from_str {
        CliError::Io { path, source } => {
            assert_eq!(path, Path::new("repo\x1b[31m\n"));
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(source.to_string(), "denied");
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
    let shown = from_str.to_string();
    assert!(shown.starts_with("repo\\x1b[31m\\x0a: "), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
    assert_eq!(from_str.stable_kind(), "io");

    let from_path = CliError::io(
        Path::new("dir/file"),
        std::io::Error::from(std::io::ErrorKind::NotFound),
    );
    assert!(matches!(from_path, CliError::Io { ref path, .. } if path == Path::new("dir/file")));
    assert_eq!(from_path.stable_kind(), "io");

    let from_path_buf = CliError::io(
        PathBuf::from("owned/path"),
        std::io::Error::from(std::io::ErrorKind::Other),
    );
    assert!(
        matches!(from_path_buf, CliError::Io { ref path, .. } if path == Path::new("owned/path"))
    );
    assert_eq!(from_path_buf.stable_kind(), "io");
}

#[test]
fn restore_from_working_copy_hints_parent_and_has_stable_kind() {
    let err = CliError::RestoreFromWorkingCopy;
    let shown = err.to_string();
    assert!(shown.contains("--from @-"), "{shown}");
    assert!(shown.contains("omit '--from'"), "{shown}");
    assert_eq!(err.stable_kind(), "restore_from_working_copy");
}

#[test]
fn locked_formats_wait_and_escapes_holder_command_with_stable_kind() {
    let bare = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: None,
        holder_command: None,
        holder_timestamp: None,
    };
    assert_eq!(
        bare.to_string(),
        "the repository is locked by another ord process (waited 250ms)"
    );
    assert_eq!(bare.stable_kind(), "locked");

    let rich = CliError::Locked {
        waited: Duration::from_millis(1500),
        holder_pid: Some(4242),
        holder_command: Some("save\x1b[31m\n--evil".to_owned()),
        holder_timestamp: Some(1_735_030_000),
    };
    let shown = rich.to_string();
    assert!(shown.contains("waited 1.5s"), "{shown}");
    assert!(shown.contains("pid 4242"), "{shown}");
    assert!(
        shown.contains("command 'save\\x1b[31m\\x0a--evil'"),
        "{shown}"
    );
    assert!(shown.contains("since unix 1735030000"), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
    assert_eq!(rich.stable_kind(), "locked");
}

#[test]
fn verify_error_includes_actionable_recovery_hint() {
    let err = CliError::Verify {
        position: 3,
        reason: "the operation log frame is damaged or holds no operation".to_owned(),
    };
    let shown = err.to_string();
    assert!(
        shown.starts_with(
            "verification failed at operation 3: the operation log frame is damaged or holds no operation"
        ),
        "{shown}"
    );
    assert!(shown.contains("keep .ord intact"), "{shown}");
    assert!(shown.contains("ord verify --repair --dry-run"), "{shown}");
    assert!(shown.contains("ord bugreport"), "{shown}");
    assert_eq!(err.stable_kind(), "verification_failed");
}

#[test]
fn verify_unrepairable_error_omits_circular_dry_run_hint() {
    let err = CliError::VerifyUnrepairable {
        position: 0,
        reason: "cannot safely repair: missing object (.ord was not modified)".to_owned(),
    };
    let shown = err.to_string();
    assert!(
        shown.starts_with(
            "verification failed at operation 0: cannot safely repair: missing object (.ord was not modified)"
        ),
        "{shown}"
    );
    assert!(shown.contains("keep .ord intact"), "{shown}");
    assert!(shown.contains("restore from a backup"), "{shown}");
    assert!(shown.contains("ord bugreport"), "{shown}");
    assert!(
        !shown.contains("ord verify --repair --dry-run"),
        "unrepairable error must not emit circular dry-run hint: {shown}"
    );
    assert_eq!(err.stable_kind(), "verification_failed");

    let diag = err.diagnostic();
    let hint = diag.hint.expect("expected recovery hint");
    assert!(hint.contains("keep .ord intact"), "{hint}");
    assert!(hint.contains("ord bugreport"), "{hint}");
    assert!(
        !hint.contains("ord verify --repair --dry-run"),
        "unrepairable diagnostic hint must not repeat dry-run: {hint}"
    );
}

#[test]
fn typed_user_input_errors_escape_controls_and_have_non_kernel_stable_kinds() {
    let usage = CliError::InvalidUsage("bad flag\x1b[31m\n".to_owned());
    assert_eq!(usage.stable_kind(), "invalid_usage");
    assert!(!usage.to_string().contains(['\x1b', '\n']));

    let invalid_path =
        CliError::invalid_path("../out\x1b[31m\n.txt", InvalidPathReason::OutsideRepository);
    assert_eq!(invalid_path.stable_kind(), "invalid_path");
    assert!(invalid_path
        .to_string()
        .contains("../out\\x1b[31m\\x0a.txt"));
    assert!(!invalid_path.to_string().contains(['\x1b', '\n']));

    let ambiguous_path = CliError::AmbiguousPath(b"dir/read\x1b[31m\n.md".to_vec());
    assert_eq!(ambiguous_path.stable_kind(), "ambiguous_path");
    assert!(ambiguous_path
        .to_string()
        .contains("dir/read\\x1b[31m\\x0a.md"));
    assert!(!ambiguous_path.to_string().contains(['\x1b', '\n']));

    let unknown_op = CliError::UnknownOperation("dead\x1b[31m\nbeef".to_owned());
    assert_eq!(unknown_op.stable_kind(), "unknown_operation");
    assert!(unknown_op.to_string().contains("dead\\x1b[31m\\x0abeef"));
    assert!(!unknown_op.to_string().contains(['\x1b', '\n']));

    let ambiguous_op = CliError::AmbiguousOperation {
        prefix: "abc\x1b[31m\n".to_owned(),
        candidates: vec!["sha384:abc111".to_owned(), "sha384:abc222".to_owned()],
    };
    assert_eq!(ambiguous_op.stable_kind(), "ambiguous_operation");
    assert!(ambiguous_op
        .to_string()
        .contains("sha384:abc111, sha384:abc222"));
    assert!(!ambiguous_op.to_string().contains(['\x1b', '\n']));

    let not_a_file = CliError::NotAFile(b"sub\x1b[31m\ndir".to_vec());
    assert_eq!(not_a_file.stable_kind(), "not_a_file");
    assert!(not_a_file.to_string().contains("sub\\x1b[31m\\x0adir"));
    assert!(!not_a_file.to_string().contains(['\x1b', '\n']));

    for err in [
        usage,
        invalid_path,
        ambiguous_path,
        unknown_op,
        ambiguous_op,
        not_a_file,
    ] {
        let diag = err.diagnostic();
        let hint = diag
            .hint
            .as_deref()
            .expect("user-input error must have hint");
        assert!(
            !hint.contains("please report a bug"),
            "user-input error emitted bug-report hint: {hint}"
        );
        assert_ne!(err.stable_kind(), "kernel_error");
    }
}

#[test]
fn diff_tool_diagnostic_hints_tool_and_env_without_resolve_list() {
    let err = CliError::DiffTool("unknown diff tool 'bogus'".to_owned());
    assert_eq!(err.stable_kind(), "diff_tool_error");
    let diag = err.diagnostic();
    assert_eq!(diag.summary, "unknown diff tool 'bogus'");
    let hint = diag
        .hint
        .as_deref()
        .expect("DiffTool error should have hint");
    assert!(hint.contains("--tool"), "{hint}");
    assert!(hint.contains("ORD_DIFFTOOL"), "{hint}");
    assert!(
        !hint.contains("ord resolve --list"),
        "DiffTool error hint must not mention 'ord resolve --list': {hint}"
    );
    let rendered = diag.render_terminal();
    assert!(!rendered.contains("ord resolve --list"), "{rendered}");
}

#[test]
fn invalid_path_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::invalid_path("../evil\x1b[31m\n.rs", InvalidPathReason::OutsideRepository);
    let shown = err.to_string();
    assert_eq!(
        shown,
        "../evil\\x1b[31m\\x0a.rs: path is outside the repository"
    );
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "invalid_path");
}

#[test]
fn agent_blast_radius_violation_reports_exceeded_limits_and_dispositions() {
    let reverted = CliError::AgentBlastRadiusViolation {
        changed_files: 5,
        max_files: Some(3),
        changed_lines: 120,
        max_lines: Some(200),
        diff_bytes: 8_192,
        max_bytes: Some(4_096),
        disposition: ScopeViolationDisposition::Reverted,
    };
    assert_eq!(reverted.stable_kind(), "agent_blast_radius_violation");
    let shown = reverted.to_string();
    assert!(shown.contains("files 5 > max_files 3"), "{shown}");
    assert!(shown.contains("bytes 8192 > max_bytes 4096"), "{shown}");
    assert!(!shown.contains("max_lines 200"), "{shown}");
    let rev_diag = reverted.diagnostic();
    let rev_hint = rev_diag.hint.as_deref().unwrap_or_default();
    assert!(rev_hint.contains("automatically reverted"), "{rev_hint}");
    assert!(rev_hint.contains("--max-files"), "{rev_hint}");
    assert!(rev_hint.contains("--on-scope-violation keep"), "{rev_hint}");

    let kept = CliError::AgentBlastRadiusViolation {
        changed_files: 2,
        max_files: Some(5),
        changed_lines: 350,
        max_lines: Some(100),
        diff_bytes: 1_000,
        max_bytes: None,
        disposition: ScopeViolationDisposition::Kept,
    };
    let kept_shown = kept.to_string();
    assert!(
        kept_shown.contains("lines 350 > max_lines 100"),
        "{kept_shown}"
    );
    assert!(
        kept_shown.contains("kept unrecorded on disk"),
        "{kept_shown}"
    );
    assert!(kept_shown.contains("ord restore ."), "{kept_shown}");
    let kept_hint = kept.diagnostic().hint.unwrap_or_default();
    assert!(kept_hint.contains("kept unrecorded on disk"), "{kept_hint}");
    assert!(kept_hint.contains("ord restore ."), "{kept_hint}");

    let pending = CliError::AgentBlastRadiusViolation {
        changed_files: 4,
        max_files: Some(2),
        changed_lines: 10,
        max_lines: None,
        diff_bytes: 200,
        max_bytes: None,
        disposition: ScopeViolationDisposition::PendingRevert,
    };
    let pending_hint = pending.diagnostic().hint.unwrap_or_default();
    assert!(
        pending_hint.contains("ord agent will automatically revert"),
        "{pending_hint}"
    );
}

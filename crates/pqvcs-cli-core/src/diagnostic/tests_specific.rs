use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::time::Duration;

use pqvcs_kernel::error::KernelError;
use pqvcs_keystore::KeyStoreError;

use super::tests::assert_plain_user_diagnostic;
use crate::error::CliError;

#[test]
fn path_conflicted_diagnostic_shell_quotes_escaped_path_in_hint() {
    let plain = CliError::PathConflicted(b"conflict.txt".to_vec()).diagnostic();
    assert_eq!(plain.summary, "path is conflicted: conflict.txt");
    assert_eq!(
        plain.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> conflict.txt` to inspect conflict sides"
        )
    );

    let spaced = CliError::PathConflicted(b"dir/my file.txt".to_vec()).diagnostic();
    assert_eq!(spaced.summary, "path is conflicted: dir/my file.txt");
    assert_eq!(
        spaced.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'dir/my file.txt'` to inspect conflict sides"
        )
    );

    let hostile = CliError::PathConflicted(b"src/app\x1b[31m\n.rs".to_vec()).diagnostic();
    assert_eq!(
        hostile.summary,
        "path is conflicted: src/app\\x1b[31m\\x0a.rs"
    );
    assert_eq!(
        hostile.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'src/app\\x1b[31m\\x0a.rs'` to inspect conflict sides"
        )
    );
    assert!(!hostile.render_terminal().contains('\x1b'));
}

#[test]
fn locked_diagnostic_explains_automatic_os_lock_release_and_never_suggests_stale_lock() {
    let with_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: Some(4242),
        holder_command: Some("save".to_owned()),
        holder_timestamp: Some(1_735_030_000),
    }
    .diagnostic();
    let hint = with_holder.hint.as_deref().expect("locked hint");
    assert!(
        hint.contains("OS file locks release automatically"),
        "{hint}"
    );
    assert!(hint.contains("do not delete '.ord/lock'"), "{hint}");
    assert!(hint.contains("pid 4242"), "{hint}");
    assert!(hint.contains("--lock-timeout"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("stale"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("remove"), "{hint}");

    let without_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: None,
        holder_command: None,
        holder_timestamp: None,
    }
    .diagnostic();
    let bare_hint = without_holder.hint.as_deref().expect("locked hint");
    assert!(
        bare_hint.contains("OS file locks release automatically"),
        "{bare_hint}"
    );
    assert!(
        bare_hint.contains("do not delete '.ord/lock'"),
        "{bare_hint}"
    );
    assert!(bare_hint.contains("--lock-timeout"), "{bare_hint}");
    assert!(
        !bare_hint.to_ascii_lowercase().contains("stale"),
        "{bare_hint}"
    );
    assert!(
        !bare_hint.to_ascii_lowercase().contains("remove"),
        "{bare_hint}"
    );
}

#[test]
fn config_error_diagnostic_does_not_recommend_config_list() {
    let diag = CliError::Config {
        key: "profile".to_owned(),
        value: "corrupt".to_owned(),
    }
    .diagnostic();
    let hint = diag.hint.as_deref().expect("Config error should have hint");
    assert!(
        !hint.contains("ord config list"),
        "Config error hint must not suggest failing 'ord config list': {hint}"
    );
    assert!(
        hint.contains(".ord/config"),
        "Config error hint should mention '.ord/config': {hint}"
    );
    assert!(
        hint.contains("ord config path"),
        "Config error hint should mention 'ord config path': {hint}"
    );
}

#[test]
fn config_unknown_key_suggests_closest_pref_and_storage_keys() {
    for (typo, expected) in [
        ("user.nmae", "user.name"),
        ("ui.colr", "ui.color"),
        ("diff.contxt", "diff.context"),
        ("agent.default_timout", "agent.default_timeout"),
        ("mergetol", "mergetool"),
        ("lock_timout_ms", "lock_timeout_ms"),
    ] {
        let diag = CliError::ConfigUnknownKey(typo.to_owned()).diagnostic();
        assert_eq!(diag.summary, format!("unknown config key '{typo}'"));
        assert_eq!(
            diag.hint.as_deref(),
            Some(
                format!(
                    "did you mean '{expected}'? Run 'ord config list' to see supported configuration keys"
                )
                .as_str()
            )
        );
        let rendered = diag.render_terminal();
        assert!(!rendered.as_bytes().contains(&0x1b));
    }

    for distant in ["completely.unknown.key", "agent.profile.dev.badfield", ""] {
        let diag = CliError::ConfigUnknownKey(distant.to_owned()).diagnostic();
        assert_eq!(
            diag.hint.as_deref(),
            Some("run 'ord config list' to see supported configuration keys")
        );
    }

    for hostile in ["user.name\x1b", "bad\x1b[31m\r\nkey"] {
        let diag = CliError::ConfigUnknownKey(hostile.to_owned()).diagnostic();
        super::tests::assert_plain_user_diagnostic("hostile ConfigUnknownKey", &diag, true);
        assert!(!diag.render_terminal().as_bytes().contains(&0x1b));
    }
}

#[test]
fn corrupt_local_metadata_workspace_root_emits_tailored_hint() {
    let ws_root_path = std::path::PathBuf::from("/tmp/repo/.ord/workspaces/ws2/root");
    let diag = CliError::corrupt_local_metadata(
        ws_root_path,
        "workspace root metadata is not valid UTF-8",
    )
    .diagnostic();
    let hint = diag.hint.as_deref().expect("workspace root hint");
    assert!(hint.contains("ord doctor"), "{hint}");
    assert!(hint.contains("ord verify --repair"), "{hint}");
    assert!(hint.contains("ord workspace forget ws2"), "{hint}");
    assert!(hint.contains("ord workspace remove --force ws2"), "{hint}");

    let generic_diag =
        CliError::corrupt_local_metadata(std::path::PathBuf::from("/tmp/repo/.ord/head"), "bad")
            .diagnostic();
    let generic_hint = generic_diag.hint.as_deref().expect("generic hint");
    assert!(
        !generic_hint.contains("ord workspace forget"),
        "{generic_hint}"
    );
}

#[test]
fn corrupt_shelf_diagnostics_point_to_doctor_repair_and_force_drop() {
    let manifest_err = CliError::corrupt_local_metadata(
        std::path::PathBuf::from("/repo/.ord/shelves/broken.json"),
        "unexpected EOF",
    );
    let manifest_hint = manifest_err.diagnostic().hint.expect("hint");
    assert!(manifest_hint.contains("ord doctor"), "{manifest_hint}");
    assert!(
        manifest_hint.contains("ord verify --repair"),
        "{manifest_hint}"
    );
    assert!(
        manifest_hint.contains("ord stash drop broken --force"),
        "{manifest_hint}"
    );
    assert!(
        !manifest_hint.contains("ord shelve list"),
        "{manifest_hint}"
    );

    let stray_err = CliError::corrupt_local_metadata(
        std::path::PathBuf::from("/repo/.ord/shelves/Thumbs.db"),
        "expected a '<name>.json' manifest file",
    );
    let stray_hint = stray_err.diagnostic().hint.expect("hint");
    assert!(stray_hint.contains("ord doctor"), "{stray_hint}");
    assert!(stray_hint.contains("ord verify --repair"), "{stray_hint}");
    assert!(!stray_hint.contains("ord stash drop"), "{stray_hint}");

    let shelve_corrupt = CliError::Shelve(
        "damaged shelf manifest .ord/shelves/broken.json: unexpected EOF".to_owned(),
    );
    let shelve_hint = shelve_corrupt.diagnostic().hint.expect("hint");
    assert!(shelve_hint.contains("ord doctor"), "{shelve_hint}");
    assert!(shelve_hint.contains("ord verify --repair"), "{shelve_hint}");
    assert!(
        shelve_hint.contains("ord stash drop <name> --force"),
        "{shelve_hint}"
    );
    assert!(!shelve_hint.contains("ord shelve list"), "{shelve_hint}");
}

#[test]
fn every_keystore_error_variant_maps_to_plain_language_and_ord_key_dir() {
    let errors: Vec<(&str, KeyStoreError, bool)> = vec![
        ("NoLocation", KeyStoreError::NoLocation, true),
        (
            "Unreadable",
            KeyStoreError::Unreadable {
                entry: "device-key-default".to_owned(),
                source: io::Error::from(ErrorKind::PermissionDenied),
            },
            true,
        ),
        (
            "Damaged",
            KeyStoreError::Damaged {
                entry: "device-key-default".to_owned(),
            },
            false,
        ),
        (
            "Permissions",
            KeyStoreError::Permissions {
                path: PathBuf::from("/tmp/keys\x1b[31m\n/device-key"),
            },
            false,
        ),
        (
            "WrongOwner",
            KeyStoreError::WrongOwner {
                path: PathBuf::from("/tmp/keys/device-key"),
            },
            true,
        ),
        (
            "Kernel",
            KeyStoreError::Kernel(KernelError::ContextUnavailable),
            false,
        ),
        (
            "Io",
            KeyStoreError::Io {
                path: PathBuf::from("/tmp/keys"),
                source: io::Error::from(ErrorKind::NotFound),
            },
            true,
        ),
        (
            "NoAtomicCreate",
            KeyStoreError::NoAtomicCreate {
                entry: "device-key-default".to_owned(),
                dir: PathBuf::from("/mnt/fat"),
                source: io::Error::other("unsupported"),
            },
            true,
        ),
        (
            "PublicationUncertain",
            KeyStoreError::PublicationUncertain {
                entry: "device-key-default".to_owned(),
                dir: PathBuf::from("/tmp/keys"),
                source: io::Error::other("fsync error"),
            },
            true,
        ),
        (
            "Backend",
            KeyStoreError::Backend {
                backend: "pkcs11",
                reason: "token locked\x1b[31m\nretry".to_owned(),
            },
            false,
        ),
    ];

    for (label, err, expects_ord_key_dir) in errors {
        let cli_err = CliError::KeyStore(err);
        let diag = cli_err.diagnostic();
        assert_plain_user_diagnostic(label, &diag, true);
        if expects_ord_key_dir {
            assert!(
                diag.hint.as_deref().unwrap_or("").contains("ORD_KEY_DIR"),
                "{label} hint should mention ORD_KEY_DIR: {:?}",
                diag.hint
            );
        }
    }
}

#[test]
fn entity_not_found_diagnostics_include_suggestion_and_escape_controls() {
    use crate::error::EntityKind;

    let branch_hit = CliError::entity_not_found(
        EntityKind::Branch,
        b"mian",
        [b"main".as_slice(), b"dev".as_slice()],
    );
    assert_eq!(branch_hit.stable_kind(), "branch_error");
    let diag = branch_hit.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound::Branch hit", &diag, true);
    assert_eq!(diag.summary, "branch 'mian' does not exist");
    assert_eq!(
        diag.hint.as_deref(),
        Some("did you mean 'main'? Run 'ord branch list' to inspect existing local branches")
    );

    let switch_hit =
        CliError::entity_not_found(EntityKind::SwitchBranch, b"mian", [b"main".as_slice()]);
    assert_eq!(switch_hit.stable_kind(), "switch_error");
    let diag = switch_hit.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound::SwitchBranch hit", &diag, true);
    assert_eq!(diag.summary, "branch 'mian' does not exist");
    let switch_hint = diag.hint.as_deref().unwrap_or("");
    assert!(
        switch_hint.starts_with("did you mean 'main'?"),
        "{switch_hint}"
    );
    assert!(
        switch_hint.contains("pass --create (-c) to create it or --detach to switch to a revision"),
        "{switch_hint}"
    );
    assert!(switch_hint.contains("ord branch list"), "{switch_hint}");

    let switch_miss = CliError::entity_not_found(
        EntityKind::SwitchBranch,
        b"unrelated-branch",
        [b"main".as_slice()],
    );
    let diag = switch_miss.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound::SwitchBranch miss", &diag, true);
    let miss_hint = diag.hint.as_deref().unwrap_or("");
    assert!(!miss_hint.contains("did you mean"), "{miss_hint}");
    assert!(
        miss_hint.contains("pass --create (-c) to create it or --detach to switch to a revision"),
        "{miss_hint}"
    );

    let tag_hit = CliError::entity_not_found(EntityKind::Tag, b"v1.0", [b"v1.0.0".as_slice()]);
    assert_eq!(tag_hit.stable_kind(), "tag_error");
    let diag = tag_hit.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound::Tag hit", &diag, true);
    assert_eq!(diag.summary, "tag 'v1.0' does not exist");
    assert_eq!(
        diag.hint.as_deref(),
        Some("did you mean 'v1.0.0'? Run 'ord tag list' to inspect existing tags")
    );

    let ws_hit = CliError::entity_not_found(EntityKind::Workspace, b"wkr", [b"work".as_slice()]);
    assert_eq!(ws_hit.stable_kind(), "workspace_error");
    let diag = ws_hit.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound::Workspace hit", &diag, true);
    assert_eq!(diag.summary, "workspace 'wkr' does not exist");
    assert_eq!(
        diag.hint.as_deref(),
        Some("did you mean 'work'? Run 'ord workspace list' to inspect workspaces tracked in this repository")
    );

    let hostile = CliError::entity_not_found(
        EntityKind::Workspace,
        "bad\x1b[31m\n\u{202e}".as_bytes(),
        ["bad\x1b[32m\n\u{202e}".as_bytes()],
    );
    let diag = hostile.diagnostic();
    assert_plain_user_diagnostic("EntityNotFound hostile", &diag, true);
    assert!(
        diag.summary.contains("\\x1b[31m\\x0a\\xe2\\x80\\xae"),
        "{}",
        diag.summary
    );
    assert!(
        diag.hint
            .as_deref()
            .unwrap_or("")
            .contains("did you mean 'bad\\x1b[32m\\x0a\\xe2\\x80\\xae'?"),
        "{:?}",
        diag.hint
    );
    assert!(!diag.render_terminal().contains('\x1b'));
    assert!(!diag.render_terminal().contains('\u{202e}'));
}

#[test]
fn suggest_entity_name_breaks_ties_deterministically_and_escapes_bytes() {
    use crate::diag::suggest_entity_name;

    assert_eq!(
        suggest_entity_name(b"mian", [b"dev".as_slice(), b"main".as_slice()]),
        Some("main".to_owned())
    );
    assert_eq!(
        suggest_entity_name(
            b"fob",
            [b"foz".as_slice(), b"foa".as_slice(), b"fom".as_slice()]
        ),
        Some("foa".to_owned())
    );
    assert_eq!(
        suggest_entity_name(b"completely-different", [b"main".as_slice()]),
        None
    );
    let escaped = suggest_entity_name(b"bad\x1b[31m", [b"bad\x1b[32m".as_slice()]);
    assert_eq!(escaped.as_deref(), Some("bad\\x1b[32m"));
    assert!(!escaped.unwrap_or_default().contains('\x1b'));
    let long_name = vec![b'a'; 200];
    let long_cand = vec![b'a'; 199];
    assert_eq!(
        suggest_entity_name(&long_name, [long_cand.as_slice()]),
        None
    );
}

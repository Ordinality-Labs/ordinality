use pqvcs_hosted_net::HostedScope;
#[cfg(unix)]
use std::fs;

#[cfg(unix)]
use pqvcs_hosted_service::daemon_config::{
    create_private_dir_all, write_immutable, write_private, write_private_atomic,
};
use pqvcs_hosted_service::daemon_config::{
    hex_array, hex_encode, parse_peer_scope, DaemonIndependence, TextConfig, DAEMON_CONFIG_SCHEMA,
};

#[test]
fn text_config_accepts_repeated_lists_and_rejects_malformed_lines() {
    let parsed = TextConfig::parse(
        "schema = pqvcs/m8-daemon-config/v1\nlist = one\nlist = two\n# comment\n",
    )
    .expect("config parses");
    assert_eq!(parsed.one("schema").unwrap(), DAEMON_CONFIG_SCHEMA);
    assert_eq!(parsed.repeated("list"), vec!["one", "two"]);
    assert!(TextConfig::parse("not-a-pair").is_err());
    assert!(parsed.one("list").is_err());
}

#[test]
fn hex_fixed_arrays_are_strict() {
    assert_eq!(hex_array::<2>("00ff", "test").unwrap(), [0, 255]);
    assert_eq!(hex_array::<2>("00FF", "test").unwrap(), [0, 255]);
    assert!(hex_array::<2>("00f", "test").is_err());
    assert!(hex_array::<2>("00ff00", "test").is_err());
    assert!(hex_array::<2>("00gg", "test").is_err());
}

#[test]
fn independence_requires_distinct_nonproduction_domains() {
    let text =
        "logical_id=TELEMETRY-01\nadministration=a\naccess=b\nfailure_domain=c\nkey_custody=c\n";
    let parsed = TextConfig::parse(text).unwrap();
    assert!(DaemonIndependence::parse(&parsed).is_err());
}

#[test]
fn peer_scope_parser_accepts_canonical_format_and_rejects_malformed() {
    let team = hex_encode(&[1; 16]);
    let repo = hex_encode(&[2; 16]);
    let authority = hex_encode(&[3; 16]);
    let log = hex_encode(&[4; 16]);
    let raw = format!("{team}:{repo}:{authority}:{log}:refs/heads/main");
    let parsed = parse_peer_scope(&raw).expect("valid peer scope");
    assert_eq!(
        parsed,
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").unwrap()
    );
    // Targets containing colons are preserved intact.
    let colon_target = format!("{team}:{repo}:{authority}:{log}:ns:target");
    assert_eq!(parse_peer_scope(&colon_target).unwrap().target, "ns:target");
    // Missing fields, short hex, or empty target are refused.
    assert!(parse_peer_scope(&format!("{team}:{repo}:{authority}:{log}:")).is_err());
    assert!(parse_peer_scope(&format!("{team}:{repo}:{authority}")).is_err());
    assert!(parse_peer_scope("00:00:00:00:target").is_err());
}

#[cfg(unix)]
#[test]
fn private_dir_and_file_helpers_enforce_owner_only_modes_and_refuse_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let mut suffix = [0u8; 8];
    aws_lc_rs::rand::fill(&mut suffix).expect("random test suffix");
    let root = std::env::temp_dir().join(format!(
        "pqvcs-daemon-perms-{}-{}",
        std::process::id(),
        hex_encode(&suffix)
    ));
    let _ = fs::remove_dir_all(&root);

    // 1. Nested private directory creation uses mode 0700.
    let nested_dir = root.join("storage").join("nested");
    create_private_dir_all(&nested_dir).expect("create private dir");
    assert_eq!(
        fs::symlink_metadata(&nested_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(root.join("storage"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // 2. Existing overly permissive directory is tightened to 0700.
    let loose_dir = root.join("loose");
    fs::create_dir_all(&loose_dir).unwrap();
    fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
    create_private_dir_all(&loose_dir).expect("tighten loose dir");
    assert_eq!(
        fs::symlink_metadata(&loose_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // 3. Symlinked directory path is refused.
    let dir_link = root.join("dir-link");
    symlink(&loose_dir, &dir_link).unwrap();
    assert!(create_private_dir_all(&dir_link).is_err());

    // 4. write_immutable(private = true) creates parent at 0700 and file at 0600,
    //    preserves Ok(false) idempotency for existing regular files, and refuses symlinks.
    let imm_path = root.join("keys").join("scope").join("0001.key");
    assert!(write_immutable(&imm_path, b"secret-key-bytes", true).unwrap());
    assert_eq!(
        fs::symlink_metadata(imm_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&imm_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!write_immutable(&imm_path, b"different-bytes", true).unwrap());
    assert_eq!(fs::read(&imm_path).unwrap(), b"secret-key-bytes");

    let imm_link = root.join("keys").join("scope").join("symlink.key");
    symlink(&imm_path, &imm_link).unwrap();
    assert!(write_immutable(&imm_link, b"overwrite", true).is_err());

    // 5. write_private creates file at 0600, refuses existing files and symlinks.
    let priv_path = root.join("private").join("secret.bin");
    write_private(&priv_path, b"private-data").unwrap();
    assert_eq!(
        fs::symlink_metadata(priv_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&priv_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(write_private(&priv_path, b"second").is_err());

    let priv_link = root.join("private").join("dangling.bin");
    symlink(root.join("nonexistent-target"), &priv_link).unwrap();
    assert!(write_private(&priv_link, b"via-symlink").is_err());
    assert!(!root.join("nonexistent-target").exists());

    // 6. write_private_atomic creates 0700 parent and 0600 target, updates atomically,
    //    and leaves no orphaned temp files on success or rename error.
    let atomic_dir = root.join("atomic");
    let atomic_path = atomic_dir.join("operator-state.bin");
    write_private_atomic(&atomic_path, b"state-v1").unwrap();
    assert_eq!(
        fs::symlink_metadata(&atomic_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&atomic_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(fs::read(&atomic_path).unwrap(), b"state-v1");
    write_private_atomic(&atomic_path, b"state-v2").unwrap();
    assert_eq!(fs::read(&atomic_path).unwrap(), b"state-v2");
    assert_eq!(
        fs::symlink_metadata(&atomic_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Trigger rename failure by targeting an existing directory; temp file must be cleaned up.
    let dir_target = atomic_dir.join("is-a-dir");
    create_private_dir_all(&dir_target).unwrap();
    assert!(write_private_atomic(&dir_target, b"cannot-replace-dir").is_err());

    let leftovers: Vec<_> = fs::read_dir(&atomic_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "orphaned temp files: {leftovers:?}");

    let _ = fs::remove_dir_all(&root);
}

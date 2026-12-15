use super::*;

const RUN: [u8; 16] = [0x42; 16];

fn key_text() -> Vec<u8> {
    let mut key = AGENT_KEY_PREFIX.to_vec();
    key.extend_from_slice(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    key
}

fn material() -> AgentRunMaterial {
    AgentRunMaterial::new(RUN, key_text(), 1_000, 2_000, 1_500)
}

fn run_hex() -> String {
    String::from_utf8(hex_lower(&RUN)).expect("hex is utf-8")
}

fn posix_essentials() -> LaunchEssentials {
    LaunchEssentials {
        executable_path: vec![b"/opt/ord/bin".to_vec(), b"/usr/local/bin".to_vec()],
        repository_root: b"/work/ordinality".to_vec(),
        run_root: format!("/var/tmp/ord-runs/{}", run_hex()).into_bytes(),
        locale: b"C.UTF-8".to_vec(),
        windows_system_dir: None,
    }
}

fn windows_essentials() -> LaunchEssentials {
    LaunchEssentials {
        executable_path: vec![b"D:\\Tools\\Ord".to_vec()],
        repository_root: b"D:\\Work\\Ordinality".to_vec(),
        run_root: format!("D:\\OrdRuns\\{}", run_hex()).into_bytes(),
        locale: b"C.UTF-8".to_vec(),
        windows_system_dir: Some(b"C:\\Windows\\System32".to_vec()),
    }
}

fn verbatim_windows(path: &[u8]) -> Vec<u8> {
    let mut verbatim = b"\\\\?\\".to_vec();
    verbatim.extend_from_slice(path);
    verbatim
}

fn request<'a>(platform: Platform, essentials: LaunchEssentials) -> LaunchRequest<'a> {
    LaunchRequest {
        platform,
        mode: LaunchMode::LocalProcess,
        essentials,
        requested_pass_through: Vec::new(),
    }
}

fn construct(request: &LaunchRequest<'_>) -> Result<AgentEnvironment, EnvironmentError> {
    construct_agent_environment(request, &material())
}

fn entries(environment: &AgentEnvironment) -> Vec<(String, Vec<u8>, bool)> {
    environment
        .iter()
        .map(|entry| (entry.name.to_string(), entry.value().to_vec(), entry.secret))
        .collect()
}

#[test]
fn posix_environment_contains_only_run_material_and_fixed_essentials() {
    let environment = construct(&request(Platform::Posix, posix_essentials())).unwrap();
    let root = format!("/var/tmp/ord-runs/{}", run_hex());
    assert_eq!(
        entries(&environment),
        vec![
            (
                ENV_GIT_CONFIG_GLOBAL.to_string(),
                format!("{root}/git/config").into_bytes(),
                false
            ),
            (ENV_GIT_CONFIG_NOSYSTEM.to_string(), b"1".to_vec(), false),
            (
                ENV_HOME.to_string(),
                format!("{root}/home").into_bytes(),
                false
            ),
            (ENV_LANG.to_string(), b"C.UTF-8".to_vec(), false),
            (AGENT_KEY_VAR.to_string(), key_text(), true),
            (AGENT_RUN_VAR.to_string(), run_hex().into_bytes(), false),
            (
                ENV_PATH.to_string(),
                b"/opt/ord/bin:/usr/local/bin".to_vec(),
                false
            ),
            (
                ENV_TMPDIR.to_string(),
                format!("{root}/tmp").into_bytes(),
                false
            ),
        ]
    );
    assert_eq!(environment.len(), 8);
    assert!(!environment.is_empty());
    assert_eq!(environment.assurance(), ENVIRONMENT_ASSURANCE_CODE);
    for forbidden in [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "SSH_AUTH_SOCK",
        "AWS_SECRET_ACCESS_KEY",
        "PQVCS_KEY_DIR",
        "PQVCS_SIGN_KEY_DIR",
    ] {
        assert_eq!(environment.get(forbidden), None, "{forbidden}");
    }
}

#[test]
fn windows_environment_uses_trusted_system_directory_and_run_dirs() {
    let environment = construct(&request(Platform::Windows, windows_essentials())).unwrap();
    let root = format!("D:\\OrdRuns\\{}", run_hex());
    let home = format!("{root}\\home");
    let local_app_data = format!("{home}\\AppData\\Local");
    let temp = format!("{root}\\tmp");
    let git_config = format!("{root}\\git\\config");
    let run = run_hex();
    let key = key_text();
    assert_eq!(
        environment.get(ENV_PATH),
        Some(b"D:\\Tools\\Ord;C:\\Windows\\System32".as_slice())
    );
    assert_eq!(environment.get(ENV_USERPROFILE), Some(home.as_bytes()));
    assert_eq!(
        environment.get(ENV_LOCALAPPDATA),
        Some(local_app_data.as_bytes())
    );
    assert_eq!(environment.get(ENV_TEMP), Some(temp.as_bytes()));
    assert_eq!(environment.get(ENV_TMP), Some(temp.as_bytes()));
    assert_eq!(
        environment.get(ENV_SYSTEMROOT),
        Some(b"C:\\Windows".as_slice())
    );
    assert_eq!(environment.get(ENV_PATHEXT), Some(WINDOWS_PATHEXT));
    assert_eq!(
        environment.get(ENV_GIT_CONFIG_GLOBAL),
        Some(git_config.as_bytes())
    );
    assert_eq!(
        environment.get(ENV_GIT_CONFIG_NOSYSTEM),
        Some(b"1".as_slice())
    );
    assert_eq!(environment.get(AGENT_RUN_VAR), Some(run.as_bytes()));
    assert_eq!(environment.get(AGENT_KEY_VAR), Some(key.as_slice()));
    assert_eq!(environment.len(), 12);
}

#[test]
fn short_lived_grant_window_is_enforced() {
    for (not_before, expiry, launch, kind, position) in [
        (
            1_000,
            1_000,
            1_000,
            EnvironmentErrorKind::InvalidGrantWindow,
            0,
        ),
        (
            1_000,
            604_801_001,
            1_000,
            EnvironmentErrorKind::InvalidGrantWindow,
            0,
        ),
        (
            1_000,
            2_000,
            999,
            EnvironmentErrorKind::GrantNotValidAtLaunch,
            0,
        ),
        (
            1_000,
            2_000,
            2_000,
            EnvironmentErrorKind::GrantNotValidAtLaunch,
            1,
        ),
    ] {
        let material = AgentRunMaterial::new(RUN, key_text(), not_before, expiry, launch);
        let error =
            construct_agent_environment(&request(Platform::Posix, posix_essentials()), &material)
                .unwrap_err();
        assert_eq!(error.kind, kind);
        assert_eq!(error.position, position);
    }
}

#[test]
fn agent_key_must_be_expected_secret_key_text() {
    for (key, position) in [
        (Vec::new(), 0),
        (b"not-a-key".to_vec(), 0),
        (AGENT_KEY_PREFIX.to_vec(), AGENT_KEY_PREFIX.len()),
    ] {
        let material = AgentRunMaterial::new(RUN, key, 1_000, 2_000, 1_500);
        let error =
            construct_agent_environment(&request(Platform::Posix, posix_essentials()), &material)
                .unwrap_err();
        assert_eq!(error.kind, EnvironmentErrorKind::InvalidAgentKey);
        assert_eq!(error.position, position);
    }

    let mut uppercase = AGENT_KEY_PREFIX.to_vec();
    uppercase.extend_from_slice(b"AA");
    let material = AgentRunMaterial::new(RUN, uppercase, 1_000, 2_000, 1_500);
    let error =
        construct_agent_environment(&request(Platform::Posix, posix_essentials()), &material)
            .unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::InvalidAgentKey);
    assert_eq!(error.position, AGENT_KEY_PREFIX.len());
}

#[test]
fn third_party_snapshot_dispatch_is_refused_before_construction() {
    let mut request = request(Platform::Posix, posix_essentials());
    request.mode = LaunchMode::ThirdPartySnapshotDispatch;
    let error = construct(&request).unwrap_err();
    assert_eq!(
        error,
        EnvironmentError::new(EnvironmentErrorKind::ThirdPartySnapshotDispatch, "mode", 0)
    );
    assert_eq!(
        error.to_string(),
        "ERR_AGENT_ENV_THIRD_PARTY_SNAPSHOT_DISPATCH in mode at position 0"
    );
}

#[test]
fn human_signing_and_key_store_endpoints_are_never_passed_through() {
    for name in [
        b"PQVCS_KEY_DIR".as_slice(),
        b"PQVCS_SIGN_KEY_DIR".as_slice(),
        b"PQVCS_SIGNING_KEY".as_slice(),
        b"SSH_AUTH_SOCK".as_slice(),
        b"GPG_AGENT_INFO".as_slice(),
    ] {
        let mut request = request(Platform::Posix, posix_essentials());
        request.requested_pass_through = vec![PassThroughRequest::new(name)];
        let error = construct(&request).unwrap_err();
        assert_eq!(
            error.kind,
            EnvironmentErrorKind::HumanSigningEndpointPassThrough
        );
        assert_eq!(error.position, 0);
    }
}

#[test]
fn loader_credential_broker_path_and_unknown_pass_throughs_are_refused() {
    for (name, kind) in [
        (
            b"LD_PRELOAD".as_slice(),
            EnvironmentErrorKind::LoaderOverridePassThrough,
        ),
        (
            b"DYLD_INSERT_LIBRARIES".as_slice(),
            EnvironmentErrorKind::LoaderOverridePassThrough,
        ),
        (
            b"AWS_SECRET_ACCESS_KEY".as_slice(),
            EnvironmentErrorKind::CredentialOrBrokerPassThrough,
        ),
        (
            b"GITHUB_TOKEN".as_slice(),
            EnvironmentErrorKind::CredentialOrBrokerPassThrough,
        ),
        (
            b"PATH".as_slice(),
            EnvironmentErrorKind::ArbitraryPathPassThrough,
        ),
        (
            b"HOME".as_slice(),
            EnvironmentErrorKind::ArbitraryPathPassThrough,
        ),
        (
            b"LOCALAPPDATA".as_slice(),
            EnvironmentErrorKind::ArbitraryPathPassThrough,
        ),
        (
            b"ORD_AGENT_KEY".as_slice(),
            EnvironmentErrorKind::ReservedAgentVariable,
        ),
        (
            b"ORD_AGENT_RUN".as_slice(),
            EnvironmentErrorKind::ReservedAgentVariable,
        ),
        (b"TERM".as_slice(), EnvironmentErrorKind::UnknownPassThrough),
    ] {
        let mut request = request(Platform::Posix, posix_essentials());
        request.requested_pass_through = vec![PassThroughRequest::new(name)];
        let error = construct(&request).unwrap_err();
        assert_eq!(error.kind, kind, "{}", String::from_utf8_lossy(name));
        assert_eq!(error.position, 0);
    }
}

#[test]
fn malformed_and_lowercase_pass_through_names_are_refused() {
    for name in [b"".as_slice(), b"path".as_slice(), b"BAD=NAME".as_slice()] {
        let mut request = request(Platform::Posix, posix_essentials());
        request.requested_pass_through = vec![PassThroughRequest::new(name)];
        let error = construct(&request).unwrap_err();
        assert_eq!(error.kind, EnvironmentErrorKind::MalformedPassThroughName);
        assert_eq!(error.position, 0);
    }
}

#[test]
fn every_pass_through_name_is_validated_before_the_first_refusal() {
    let mut request = request(Platform::Posix, posix_essentials());
    request.requested_pass_through = vec![
        PassThroughRequest::new(b"TERM"),
        PassThroughRequest::new(b"lowercase"),
    ];
    let error = construct(&request).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::MalformedPassThroughName);
    assert_eq!(error.position, 1);

    request.requested_pass_through = vec![
        PassThroughRequest::new(b"TERM"),
        PassThroughRequest::new(b"PATH"),
    ];
    let error = construct(&request).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::UnknownPassThrough);
    assert_eq!(error.position, 0);
}

#[test]
fn executable_path_requires_absolute_unique_entries_without_list_separator() {
    for (entry, kind) in [
        (b"bin".as_slice(), EnvironmentErrorKind::RelativePath),
        (
            b"/opt/../bin".as_slice(),
            EnvironmentErrorKind::DotPathSegment,
        ),
        (
            b"/opt//bin".as_slice(),
            EnvironmentErrorKind::MalformedValue,
        ),
        (
            b"//opt/bin".as_slice(),
            EnvironmentErrorKind::MalformedValue,
        ),
        (
            b"/opt/bin/".as_slice(),
            EnvironmentErrorKind::TrailingPathSeparator,
        ),
        (
            b"/opt/b:in".as_slice(),
            EnvironmentErrorKind::PathListSeparator,
        ),
    ] {
        let mut essentials = posix_essentials();
        essentials.executable_path = vec![entry.to_vec()];
        let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
        assert_eq!(error.kind, kind, "{}", String::from_utf8_lossy(entry));
    }

    let mut essentials = posix_essentials();
    essentials.executable_path = vec![b"/opt/bin".to_vec(), b"/opt/bin".to_vec()];
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::DuplicatePath);
    assert_eq!(error.position, 1);
}

#[test]
fn filesystem_roots_are_valid_executable_directories() {
    let mut essentials = posix_essentials();
    essentials.executable_path = vec![b"/".to_vec()];
    let environment = construct(&request(Platform::Posix, essentials)).unwrap();
    assert_eq!(environment.get(ENV_PATH), Some(b"/".as_slice()));

    let mut essentials = windows_essentials();
    essentials.executable_path = vec![b"C:\\".to_vec()];
    let environment = construct(&request(Platform::Windows, essentials)).unwrap();
    assert_eq!(
        environment.get(ENV_PATH),
        Some(b"C:\\;C:\\Windows\\System32".as_slice())
    );
}

#[test]
fn windows_paths_reject_relative_unc_dot_and_invalid_characters() {
    for (entry, kind) in [
        (b"Tools\\Ord".as_slice(), EnvironmentErrorKind::RelativePath),
        (
            b"C:Tools\\Ord".as_slice(),
            EnvironmentErrorKind::RelativePath,
        ),
        (
            b"\\\\server\\share\\tools".as_slice(),
            EnvironmentErrorKind::UncPath,
        ),
        (
            b"\\\\?\\UNC\\server\\share".as_slice(),
            EnvironmentErrorKind::UncPath,
        ),
        (
            b"C:\\\\Tools\\Ord".as_slice(),
            EnvironmentErrorKind::MalformedValue,
        ),
        (
            b"C:\\Tools\\..\\Ord".as_slice(),
            EnvironmentErrorKind::DotPathSegment,
        ),
        (
            b"C:\\Tools\\Ord*".as_slice(),
            EnvironmentErrorKind::MalformedValue,
        ),
    ] {
        let mut essentials = windows_essentials();
        essentials.executable_path = vec![entry.to_vec()];
        let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
        assert_eq!(error.kind, kind, "{}", String::from_utf8_lossy(entry));
    }
}

#[test]
fn windows_canonical_local_device_paths_are_accepted() {
    let mut essentials = windows_essentials();
    essentials.repository_root = verbatim_windows(b"D:\\Work\\Ordinality");
    let run_root = format!("D:\\OrdRuns\\{}", run_hex()).into_bytes();
    let verbatim_run_root = verbatim_windows(&run_root);
    essentials.run_root = verbatim_run_root.clone();

    let environment = construct(&request(Platform::Windows, essentials)).unwrap();
    let mut expected_home = verbatim_run_root;
    expected_home.extend_from_slice(b"\\home");
    assert_eq!(
        environment.get(ENV_USERPROFILE),
        Some(expected_home.as_slice())
    );

    let mut essentials = windows_essentials();
    essentials.executable_path = vec![verbatim_windows(b"C:\\")];
    construct(&request(Platform::Windows, essentials)).unwrap();
}

#[test]
fn run_root_must_be_absolute_and_scoped_to_the_run_id() {
    let mut essentials = posix_essentials();
    essentials.run_root = b"relative/run".to_vec();
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::RelativePath);

    let mut essentials = posix_essentials();
    essentials.run_root = b"/tmp/not-the-run".to_vec();
    let length = essentials.run_root.len();
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::RunRootNotScoped);
    assert_eq!(error.position, length);
}

#[test]
fn run_root_must_be_outside_the_repository() {
    let mut essentials = posix_essentials();
    essentials.run_root = format!("/work/ordinality/tmp/ord-runs/{}", run_hex()).into_bytes();
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::RunRootInsideRepository);
    assert_eq!(error.position, 0);

    let mut essentials = windows_essentials();
    essentials.run_root = format!("d:/work/ordinality/runs/{}", run_hex()).into_bytes();
    let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::RunRootInsideRepository);

    let mut essentials = windows_essentials();
    essentials.run_root =
        verbatim_windows(format!("d:/work/ordinality/runs/{}", run_hex()).as_bytes());
    let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::RunRootInsideRepository);

    let mut essentials = posix_essentials();
    essentials.run_root = format!("/work/ordinality-runs/{}", run_hex()).into_bytes();
    construct(&request(Platform::Posix, essentials)).unwrap();
}

#[test]
fn windows_system_directory_schema_is_exactly_enforced() {
    let mut essentials = posix_essentials();
    essentials.windows_system_dir = Some(b"C:\\Windows\\System32".to_vec());
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(
        error.kind,
        EnvironmentErrorKind::UnexpectedWindowsSystemDirectory
    );

    let mut essentials = windows_essentials();
    essentials.windows_system_dir = None;
    let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::MissingEssential);

    let mut essentials = windows_essentials();
    essentials.windows_system_dir = Some(b"C:\\Windows\\not-system".to_vec());
    let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
    assert_eq!(
        error.kind,
        EnvironmentErrorKind::InvalidWindowsSystemDirectory
    );

    let mut essentials = windows_essentials();
    essentials.windows_system_dir = Some(b"C:\\Win;tools\\System32".to_vec());
    let error = construct(&request(Platform::Windows, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::PathListSeparator);
    assert_eq!(error.position, 6);
}

#[test]
fn locale_is_bounded_printable_ascii() {
    for (locale, position) in [
        (Vec::new(), 0),
        (b"en_US.UTF 8".to_vec(), 9),
        (b"en_US.UTF=8".to_vec(), 9),
    ] {
        let mut essentials = posix_essentials();
        essentials.locale = locale;
        let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
        assert_eq!(error.kind, EnvironmentErrorKind::InvalidLocale);
        assert_eq!(error.position, position);
    }
}

#[test]
fn bounds_are_enforced_before_construction() {
    let mut essentials = posix_essentials();
    essentials.executable_path = vec![b"/opt/bin".to_vec(); MAX_EXECUTABLE_DIRS + 1];
    let error = construct(&request(Platform::Posix, essentials)).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::BoundExceeded);

    let mut request = request(Platform::Posix, posix_essentials());
    request.requested_pass_through =
        vec![PassThroughRequest::new(b"TERM"); MAX_PASS_THROUGH_REQUESTS + 1];
    let error = construct(&request).unwrap_err();
    assert_eq!(error.kind, EnvironmentErrorKind::BoundExceeded);
}

#[test]
fn secret_values_are_redacted_from_debug_output() {
    let environment = construct(&request(Platform::Posix, posix_essentials())).unwrap();
    let debug = format!("{environment:?}");
    let key_string = String::from_utf8(key_text()).expect("key text is utf-8");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains(&key_string));
    assert!(debug.contains("environment-hygiene-not-key-isolation"));
}

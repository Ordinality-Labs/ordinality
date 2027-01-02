use std::path::PathBuf;
use std::time::Duration;

use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_kernel::crypto::Profile;
use pqvcs_keystore::device_entry_name;

use super::super::log::device_algorithm;
use super::{who, WhoArgs, WHO_JSON_SCHEMA};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::repo::{LockMode, Repo};
use crate::term::Presentation;

fn key_mode_args() -> WhoArgs {
    WhoArgs {
        revision: None,
        count: None,
        owners: false,
        path: None,
    }
}

fn run_who_captured(args: &WhoArgs, ctx: &RunContext) -> Result<String, CliError> {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = ctx.clone().with_output_buffers(stdout.clone(), stderr);
    who(args, &ctx)?;
    Ok(String::from_utf8(stdout.take_bytes()).unwrap())
}

#[test]
fn who_key_mode_succeeds_without_blocking_while_write_lock_is_held() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let (keypair, _) = store
        .load_or_create_key_pair(
            device_entry_name(device_algorithm(Profile::Default)),
            Profile::Default,
        )
        .unwrap();
    let expected_key_id = hex::encode(keypair.key_id().as_bytes());

    // Hold an exclusive write lock on `.ord/lock` via `f.repo` (which already
    // holds `LockMode::Write`) and configure a zero lock timeout so any attempt
    // to acquire `.ord/lock` would immediately fail with `CliError::Locked`.
    let base_ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path)
        .with_lock_timeout(Some(Duration::ZERO));

    let human = run_who_captured(&key_mode_args(), &base_ctx).unwrap();
    assert!(
        human.contains(&format!("Key_ID:    {expected_key_id}")),
        "expected device key from ctx.key_store() in human output:\n{human}"
    );
    assert!(
        human.contains(&format!("Key store: {}", key_store_path.display())),
        "expected overridden key store path in human output:\n{human}"
    );

    let json_out = run_who_captured(&key_mode_args(), &base_ctx.with_json(true)).unwrap();
    assert!(
        json_out.contains(&format!("\"schema\":\"{WHO_JSON_SCHEMA}\"")),
        "expected who JSON schema:\n{json_out}"
    );
    assert!(
        json_out.contains("\"mode\":\"key\""),
        "expected key mode in JSON output:\n{json_out}"
    );
    assert!(
        json_out.contains(&format!("\"key_id\":\"{expected_key_id}\"")),
        "expected device key from ctx.key_store() in JSON output:\n{json_out}"
    );
}

#[test]
fn who_owners_and_path_modes_still_require_read_lock_and_report_when_unlocked() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    std::fs::write(root.join("CODEOWNERS"), b"*.txt @alice\n").unwrap();

    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");

    let locked_ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path)
        .with_lock_timeout(Some(Duration::ZERO));

    let owners_args = WhoArgs {
        revision: None,
        count: None,
        owners: true,
        path: Some(PathBuf::from("file.txt")),
    };
    let path_args = WhoArgs {
        revision: None,
        count: None,
        owners: false,
        path: Some(PathBuf::from("file.txt")),
    };

    // While `f.repo` holds LockMode::Write, `--owners` and `<path>` must fail
    // with `CliError::Locked` rather than bypassing `.ord/lock`.
    assert!(
        matches!(
            run_who_captured(&owners_args, &locked_ctx),
            Err(CliError::Locked { .. })
        ),
        "who --owners must still acquire LockMode::Read"
    );
    assert!(
        matches!(
            run_who_captured(&path_args, &locked_ctx),
            Err(CliError::Locked { .. })
        ),
        "who <path> must still acquire LockMode::Read"
    );

    // Release the exclusive write lock; both modes now succeed under a shared read lock.
    drop(f.idx);
    drop(f.repo);
    let _reader = Repo::open(&root, LockMode::Read).unwrap();

    let owners_out = run_who_captured(&owners_args, &locked_ctx).unwrap();
    assert!(
        owners_out.contains("@alice"),
        "expected CODEOWNERS output:\n{owners_out}"
    );

    let path_out = run_who_captured(&path_args, &locked_ctx).unwrap();
    assert!(
        path_out.contains("no revision changed file.txt"),
        "expected path output:\n{path_out}"
    );
}

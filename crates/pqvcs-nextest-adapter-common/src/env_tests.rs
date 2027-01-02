use std::process::Command;

use crate::{os_args, run_program_with_env};

#[test]
fn run_program_with_env_sets_and_removes_child_env_vars() {
    const STAGE_KEY: &str = "ORD_ADAPTER_COMMON_ENV_STAGE";
    const REMOVE_KEY: &str = "ORD_ADAPTER_COMMON_REMOVE_ME";
    const SET_KEY: &str = "ORD_ADAPTER_COMMON_SET_ME";

    match std::env::var(STAGE_KEY).as_deref() {
        Ok("leaf") => {
            assert_eq!(std::env::var_os(REMOVE_KEY), None);
            assert_eq!(std::env::var(SET_KEY).as_deref(), Ok("42"));
            return;
        }
        Ok("middle") => {
            assert_eq!(std::env::var(REMOVE_KEY).as_deref(), Ok("inherited"));
            let exe = std::env::current_exe().unwrap();
            let out = run_program_with_env(
                exe.to_str().unwrap(),
                os_args(&[
                    "--exact",
                    "env_tests::run_program_with_env_sets_and_removes_child_env_vars",
                ]),
                false,
                &[
                    (STAGE_KEY, Some("leaf")),
                    (SET_KEY, Some("42")),
                    (REMOVE_KEY, None),
                ],
            )
            .unwrap();
            assert!(
                out.status.success(),
                "leaf env test failed: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        _ => {}
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(&exe)
        .arg("--exact")
        .arg("env_tests::run_program_with_env_sets_and_removes_child_env_vars")
        .env(STAGE_KEY, "middle")
        .env(REMOVE_KEY, "inherited")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "middle env test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

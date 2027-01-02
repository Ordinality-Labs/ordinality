#[cfg(not(windows))]
#[test]
fn non_windows_vt_enablement_is_always_enabled() {
    use crate::win_console::{enable_stderr_vt, enable_stdout_vt, VtEnableResult};

    assert_eq!(enable_stdout_vt(), VtEnableResult::Enabled);
    assert_eq!(enable_stderr_vt(), VtEnableResult::Enabled);
}

//! Shared helpers for `ord-tui` integration tests.

/// On Ubuntu 24.04 GitHub Actions runners (`CI` set), AppArmor restricts
/// unprivileged user namespaces by default, which causes Linux `ord agent`
/// sandboxing to fail with `EACCES`. Best-effort disable that restriction
/// before invoking `ord agent`.
pub fn ensure_ci_linux_userns_for_agent() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("CI").is_some()
        && std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .is_some_and(|v| v.trim() != "0")
    {
        let _ = std::process::Command::new("sudo")
            .args([
                "-n",
                "sysctl",
                "-w",
                "kernel.apparmor_restrict_unprivileged_userns=0",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

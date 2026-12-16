#![cfg(unix)]

use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn sigterm_to_sidecar_is_forwarded_and_child_is_reaped() {
    let mut sidecar = Command::new(env!("CARGO_BIN_EXE_ord-sentry-sidecar"))
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("trap 'exit 42' TERM; while :; do sleep 0.1 2>/dev/null || sleep 1; done")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("sidecar starts");

    thread::sleep(Duration::from_millis(300));
    let pid = i32::try_from(sidecar.id()).expect("sidecar pid fits in pid_t");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("SIGTERM can be sent to the sidecar");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = sidecar.try_wait().expect("sidecar wait succeeds") {
            assert_eq!(status.code(), Some(42));
            return;
        }
        if Instant::now() >= deadline {
            let _ = sidecar.kill();
            let _ = sidecar.wait();
            panic!("sidecar did not forward SIGTERM and reap its child");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

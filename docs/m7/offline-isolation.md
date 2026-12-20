# M7 offline isolation runner

`scripts/m7-offline.py` is the fail-closed runner used by the M5/M6 local
baselines and the M6 integration journey when strong offline isolation is not
already provided by the platform harness.

The runner has two modes:

- `probe` proves the isolation contract before evidence is collected.
- `run` executes exactly one child command in the isolated environment and
  propagates the child's exit code, stdout, and stderr.

There is deliberately no bare-process fallback. A missing, ineffective, or
failing backend exits nonzero and the caller must treat the offline evidence as
unavailable.

## Windows backends

Windows has two supported backends. In the default `auto` mode the runner uses
Windows Sandbox when its launcher is present and otherwise uses a Windows
AppContainer. `ORD_M7_OFFLINE_BACKEND` may be set to `sandbox`, `appcontainer`,
or `auto` to select behavior explicitly; setting it to `unavailable` is a test
hook that must fail closed. If neither backend can isolate network access, the
runner fails closed.

### Windows Sandbox

When present, the preferred backend is a disposable Windows Sandbox guest. The
generated sandbox configuration sets `<Networking>Disable</Networking>`, so the
guest is created without a network adapter. The staging directory is mapped
read-only at `C:\m7-offline-input`; only the small result directory is writable
at `C:\m7-offline-output`.

Prerequisites:

- Windows 10 version 1903 or later, or Windows 11, in a Pro, Enterprise, or
  Education edition that supports Windows Sandbox. Windows Home does not
  provide this feature.
- The `Containers-DisposableClientVM` optional feature enabled:

  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM
  ```

  A restart is normally required after enabling the feature.
- On Windows 11 24H2 and later the runner prefers the `wsb` command-line
  interface because it provides a sandbox identity that can be stopped cleanly.
  On earlier supported versions it falls back to `WindowsSandbox.exe` and a
  generated `.wsb` file.
- Hardware virtualization must be enabled in firmware, as required by Windows
  Sandbox itself.

### Windows AppContainer

The AppContainer backend is available on ordinary Windows 8+ desktop editions,
including Windows 11 Home. It does not require administrator elevation,
optional Windows features, virtual-machine support, Windows Sandbox, or any
global firewall rule.

For each invocation the runner creates a uniquely named AppContainer profile
with `CreateAppContainerProfile`, derives its package SID with
`DeriveAppContainerSidFromAppContainerName`, and starts the child through
`CreateProcessW` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. The
`SECURITY_CAPABILITIES` structure contains the AppContainer SID with
**zero network capabilities**: no `internetClient`, no `internetClientServer`,
and no `privateNetworkClientServer`. Windows network isolation therefore drops TCP,
UDP, and cross-process loopback traffic. Descendant processes created normally
inherit the AppContainer token; the live probe proves this by making both the
child and a descendant attempt the same network connections.

The runner stages the verifier's fresh working directory under a disposable
input tree whose temporary root deliberately contains spaces, so every live
probe and rehearsal invocation exercises spaced executable, script, job, and
working-directory paths. It grants the AppContainer SID read/execute access
only to that staged input and the required staged executable, and adds a deny-write ACE for
the same SID so the input is behaviorally read-only even though the host user
owns the files. The separate staging output directory receives the package SID
read/write access needed for result artifacts. Parent user ACLs remain so the
host can clean the temporary tree, but the deny-write ACE is effective inside
the AppContainer. After the process exits, the runner revokes the package-SID
ACL entries, deletes the AppContainer profile, closes a kill-on-close job object
used for descendant cleanup, and removes the temporary staging tree.

This backend is process isolation, not a virtual machine and not a network
namespace. Host network adapters remain visible to the operating system, unlike
the Sandbox guest; network denial is enforced by AppContainer capability
filtering. File-system isolation is scoped to the staged inputs rather than a
VM image. The child executable still must be self-contained, as `ord.exe` is,
or be a Windows system binary already present and executable by AppContainer
processes.

No global firewall rule, proxy setting, or host network change is used by
either Windows backend. The runner copies the verifier's fresh working
directory into read-only input. The command executable is copied beside that
input unless it is a Windows system binary. Absolute path arguments must either
be inside that working directory (and are translated to the staged relative
path) or be the executable itself; other host paths fail closed rather than
silently referring to unstaged host state. The input copy is bounded at 4096
files and 256 MiB because replay inputs are expected to be small export
directories.

## Linux backend

On Linux the runner preserves the namespace model and additionally uses a
private mount namespace to enforce read-only inputs. The preferred backend is
`unshare --user --map-root-user --net --mount`; the fallback is
`unshare --net --mount` for hosts that already have the required namespace
privilege. A small bootstrap inside the namespace makes mount propagation
private, bind-mounts the child working directory over itself, remounts that
bind read-only, and re-enters the directory before executing the child. The
re-entry is required because a process's existing current-directory mount
reference otherwise continues to resolve through the pre-bind mount. Lack of
namespace or read-only-mount support is a failure, not a pass.

When `ORD_M7_OFFLINE_SUDO=1` (or GitHub Actions) enables the sudo fallback,
`sudo -n unshare --net --mount` starts the same bootstrap, which drops back to
the invoking uid/gid before executing the child. Network isolation remains the
private network namespace in every Linux backend; the uid mapping is never
relied on as the read-only-input enforcement mechanism.

## Probe contract

`python scripts/m7-offline.py probe` creates harness-owned TCP and UDP listeners
on a host non-loopback IPv4 address. Because both listeners also receive
loopback traffic, the probe independently verifies loopback TCP and UDP
controls outside isolation. It then proves inside isolation that:

- the child cannot connect to the primary TCP endpoint;
- the child cannot send a UDP datagram that reaches the primary UDP endpoint;
- the child cannot connect to or send UDP to the loopback endpoint;
- a descendant process cannot use any of those network paths, proving that the
  descendant inherited the isolated token or guest environment;
- on Windows Sandbox, `Get-NetAdapter` reports zero adapters;
- the staged input is read-only;
- the AppContainer staging output is writable;
- the AppContainer input and job paths contain spaces and are launched exactly;
- arguments containing spaces, quotes, and trailing backslashes arrive exactly;
- a probe child exit status of 17 is propagated exactly; and
- probe child stdout is propagated back to the host.

UDP transmission is connectionless and Windows may report a local send as
complete even when network isolation drops the datagram. The authoritative UDP
check is therefore absence of the probe token at the harness-owned UDP listener,
not the child-reported send return value.

Probe output is one JSON object. A passing probe has `"ok": true`; failures are
nonzero and include a stable `ERR_M7_OFFLINE_*` code. If any check is false, the
probe fails. In particular, a pass-through implementation that merely executes
the child on the host connects to the endpoint and fails.

### Shard-scoped probe receipts

In CI shards that execute multiple offline verifications under Windows
AppContainer, repeating the PowerShell preflight probe on every `run` invocation
adds unnecessary PowerShell startup overhead. `scripts/m7-offline.py probe`
accepts `--receipt-out <path>` (and optional `--nonce <nonce>`, defaulting to
`ORD_M7_OFFLINE_PROBE_NONCE`) to write a JSON receipt (`pqvcs/m7-offline-probe-receipt/v1`)
only after all probe checks pass. The receipt records the verified backend,
platform, host identity, process-tree nonce, UTC/epoch timestamp, bounded TTL
(at most 3600 seconds), and passing check map.

When `scripts/m7-offline.py run` runs on Windows AppContainer:

- If `ORD_M7_OFFLINE_PROBE_RECEIPT` is unset (the default for standalone runs),
  the runner executes the full PowerShell preflight probe before starting the
  child command and fails closed on any probe error.
- If `ORD_M7_OFFLINE_PROBE_RECEIPT` is set, the runner validates the receipt
  file against the current host identity, platform, `windows-appcontainer`
  backend, active `ORD_M7_OFFLINE_PROBE_NONCE`, passing checks, and non-expired
  timestamp. When valid, it skips launching `appcontainer-probe.ps1` and
  `appcontainer-network-probe.ps1`, while still creating a fresh zero-network
  AppContainer profile, copying the read-only worktree, applying NTFS
  deny-write ACLs, and running the child inside a kill-on-close job object.
- If `ORD_M7_OFFLINE_PROBE_RECEIPT` is unreadable, malformed, tampered,
  expired, a symlink/junction, or mismatched against the host, backend, or
  process-tree nonce, `run` fails closed with `ERR_M7_OFFLINE_PROBE` without
  launching the child process.

`scripts/check.ps1` runs `scripts/m7-offline.py probe --receipt-out <path>` once
per Windows CI shard before `cargo nextest run`, aborts the shard if the probe
fails, exports `ORD_M7_OFFLINE_PROBE_RECEIPT` and `ORD_M7_OFFLINE_PROBE_NONCE`
to child test processes, and deletes the receipt file in its `finally` block.

## Use with the baselines and journey

From the repository root in PowerShell 7:

```powershell
cargo build --locked -p pqvcs-cli
$runner = (Resolve-Path scripts/m7-offline.py).Path
$env:ORD_M6_OFFLINE_RUNNER = 'python "' + $runner + '" run'
$env:ORD_M5_OFFLINE_RUNNER = $env:ORD_M6_OFFLINE_RUNNER
python scripts/m7-offline.py probe
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --offline-runner $env:ORD_M5_OFFLINE_RUNNER
python docs/m6/local_baseline.py --ord target\debug\ord.exe --offline-runner $env:ORD_M6_OFFLINE_RUNNER --json
cargo test --locked -p pqvcs-server-sim --test integration m6_journey_complete_exit_path_rehearsal -- --test-threads=1
cargo test --locked -p pqvcs-server-sim --test integration m6_pilot_internal_synthetic_walkthrough_records_g2_evidence -- --test-threads=1
```

`ORD_M6_OFFLINE_RUNNER` and `ORD_M5_OFFLINE_RUNNER` are command prefixes, not
shell fragments evaluated by the runner. The harness appends the verifier
executable and its arguments after `run`.

On Windows Home the default automatic selection uses AppContainer because no
Sandbox launcher exists. On editions with Sandbox installed, automatic mode
uses Sandbox first; set `ORD_M7_OFFLINE_BACKEND=appcontainer` to exercise the
AppContainer backend explicitly. Each verifier invocation starts a fresh
isolated process environment. This is intentionally simple and disposable; the
M6 baseline time budget is still authoritative. If a machine cannot create the
environment, the probe and all dependent evidence fail closed with the exact
platform and exit code recorded in the verification report.

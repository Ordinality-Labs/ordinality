# Helper functions dot-sourced by scripts/check.ps1.

function Test-StepEnabled([string]$name) {
    if ($Worker) {
        return ($name -in @("Format", "NoPathAttrs", "CliMldsaCfg", "ArchiveBinAllowlist", "FileSizeRatchet", "VisibilityRatchet", "BuildFirewall", "ClippyDefault", "ClippyFaultHostedClient", "ClippyNoDefault"))
    }
    if (-not $isCiMode) {
        if ($Quick -and ($name -eq "WireTables" -or $name -eq "ConformanceStatic" -or $name -eq "ConformanceBinary" -or $name -eq "M8Lab" -or $name -eq "SnapshotTests" -or $name -eq "SnapshotDrift" -or $name -eq "ArtifactSchemas" -or $name -eq "CheckFmtTests" -or $name -eq "StaticGuardTests")) {
            return $false
        }
        return $true
    }
    if (-not $ciStepOwner.ContainsKey($name)) {
        throw "No Windows CI owner assignment for check step '$name'."
    }
    $owner = $ciStepOwner[$name]
    if ($CiBuild -or $CiPrCore) { return $false }
    if ($CiStatic) { return ($owner -eq "static") }
    if ($CiDoctests) { return ($owner -eq "doctests") }
    if ($CiLane -ne "") { return ($owner -eq "lane:$CiLane") }
    if ($CiShard -ne 0) { return ($owner -eq $CiShard) }
    return $false
}

function Resolve-PythonCommand([string]$purpose) {
    if (Get-Command python3 -ErrorAction SilentlyContinue) {
        return "python3"
    }
    if (Get-Command python -ErrorAction SilentlyContinue) {
        return "python"
    }
    throw "Python 3 is required for $purpose."
}

$offlinePython = $null
$offlineRunnerPath = $null
$offlineRunnerPrefix = $null
# CI always sets the runner. Locally on Windows, set it too (when Python exists) so
# the M6 offline tests run against the same isolation backend instead of failing closed.
if ($env:CI -or ($IsWindows -and (Get-Command python -ErrorAction SilentlyContinue))) {
    $offlinePython = Resolve-PythonCommand "the M7 offline isolation runner"
    $offlineRunnerPath = Join-Path (Get-Location).Path "scripts\m7-offline.py"
    $offlineRunnerPrefix = $offlinePython + ' "' + $offlineRunnerPath + '" run'
    if (-not $hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $offlineRunnerPrefix }
    if (-not $hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $offlineRunnerPrefix }
}

function Restore-SparseRegistryConfig {
    # Swatinem/rust-cache removes config.json from sparse registry indices.
    # Restore it before Cargo runs in CI modes so warm registry caches skip
    # crates.io index network stalls.
    $cargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } elseif ($env:USERPROFILE) {
        Join-Path $env:USERPROFILE ".cargo"
    } elseif ($HOME) {
        Join-Path $HOME ".cargo"
    } else {
        $null
    }
    if (-not $cargoHome) {
        return
    }
    $registryIndexRoot = Join-Path (Join-Path $cargoHome "registry") "index"
    if (Test-Path -LiteralPath $registryIndexRoot -PathType Container) {
        foreach ($indexDir in (Get-ChildItem -LiteralPath $registryIndexRoot -Directory -Filter "index.crates.io-*" -ErrorAction SilentlyContinue)) {
            $cacheDir = Join-Path $indexDir.FullName ".cache"
            $configPath = Join-Path $indexDir.FullName "config.json"
            if ((Test-Path -LiteralPath $cacheDir -PathType Container) -and -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
                [IO.File]::WriteAllText($configPath, '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}', [Text.UTF8Encoding]::new($false))
            }
        }
    }
}

function Write-BgStepResult([string]$name, [string]$prefix) {
    Write-Host "==> $name" -ForegroundColor Cyan
    $logPath = "$prefix.log"
    $rcPath = "$prefix.rc"
    if (Test-Path -LiteralPath $logPath -PathType Leaf) {
        Get-Content -LiteralPath $logPath | ForEach-Object { Write-Host $_ }
    }
    $rc = 1
    if (Test-Path -LiteralPath $rcPath -PathType Leaf) {
        $rawRc = ([IO.File]::ReadAllText($rcPath)).Trim()
        if (-not [int]::TryParse($rawRc, [ref]$rc)) {
            $rc = 1
        }
    }
    if ($rc -ne 0) {
        Write-Host "FAILED: $name" -ForegroundColor Red
        return $rc
    }
    return 0
}

function Get-BoundedBgJobLimit {
    $cpus = [Environment]::ProcessorCount
    if ($cpus -lt 1) { return 1 }
    if ($cpus -gt 4) { return 4 }
    return $cpus
}

function Invoke-ParallelBgSteps([string]$root, [array]$steps, [int]$maxJobs) {
    if ($null -eq $steps -or $steps.Count -eq 0) {
        return
    }
    $boundedJobs = [Math]::Max(1, [Math]::Min($maxJobs, $steps.Count))
    $pool = [runspacefactory]::CreateRunspacePool(1, $boundedJobs)
    $pool.Open()
    $handles = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($stepSpec in $steps) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            $null = $ps.AddScript({
                param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                $ErrorActionPreference = "Continue"
                $PSNativeCommandUseErrorActionPreference = $false
                Set-Location -LiteralPath $workRoot

                function Invoke-BgStep([string]$stepPrefix, [scriptblock]$cmd) {
                    $logPath = "$stepPrefix.log"
                    $rcPath = "$stepPrefix.rc"
                    $rc = 0
                    try {
                        $global:LASTEXITCODE = 0
                        & $cmd *> $logPath
                        if ($null -ne $LASTEXITCODE) {
                            $rc = [int]$LASTEXITCODE
                        }
                    } catch {
                        $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                        $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                    }
                    [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
                }

                Invoke-BgStep $prefix { & $exe @cmdArgs }
            }).AddArgument($root).AddArgument([string]$stepSpec.Prefix).AddArgument([string]$stepSpec.Exe).AddArgument([string[]]$stepSpec.Args)
            $async = $ps.BeginInvoke()
            $handles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $async })
        }
        foreach ($entry in $handles) {
            try {
                $null = $entry.PowerShell.EndInvoke($entry.Handle)
            } catch {
                # Per-step failures are already captured in .log/.rc by Invoke-BgStep.
            }
        }
    } finally {
        foreach ($entry in $handles) {
            try { $entry.PowerShell.Stop() } catch {}
            try { $entry.PowerShell.Dispose() } catch {}
        }
        try { $pool.Close() } catch {}
        try { $pool.Dispose() } catch {}
    }
}

function Step([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
    $script:lastStepExitCode = 0
    Write-Host "==> $name" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) {
        $script:lastStepExitCode = $LASTEXITCODE
        Write-Host "FAILED: $name" -ForegroundColor Red
        if (-not $NoExit) {
            exit $LASTEXITCODE
        }
    }
}

function Stop-RunspacePoolHandles($pool, $handles) {
    if ($null -ne $handles) {
        foreach ($entry in $handles) {
            try { $entry.PowerShell.Stop() } catch {}
            try { $entry.PowerShell.Dispose() } catch {}
        }
    }
    if ($null -ne $pool) {
        try { $pool.Close() } catch {}
        try { $pool.Dispose() } catch {}
    }
}

function Invoke-StaticCargoMetadata([string]$outputPath) {
    $metadata = $null
    $offlineOk = $false
    try {
        $metadata = & {
            $PSNativeCommandUseErrorActionPreference = $false
            cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features --offline 2>$null
        }
        $offlineOk = ($LASTEXITCODE -eq 0)
    } catch {
        $offlineOk = $false
    }
    if (-not $offlineOk) {
        $metadata = cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features
        if ($LASTEXITCODE -ne 0) {
            return
        }
    }
    [IO.File]::WriteAllText($outputPath, ($metadata -join "`n"), [Text.UTF8Encoding]::new($false))
}

function Start-StaticCargoMetadataBg([string]$workRoot, [string]$prefix, [string]$outputPath, [string[]]$wrapperArgs) {
    $pool = [runspacefactory]::CreateRunspacePool(1, 1)
    $pool.Open()
    $handles = [System.Collections.Generic.List[object]]::new()
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    $null = $ps.AddScript({
        param([string]$root, [string]$stepPrefix, [string]$outPath, [string[]]$cargoArgs)
        $ErrorActionPreference = "Continue"
        $PSNativeCommandUseErrorActionPreference = $false
        Set-Location -LiteralPath $root
        if ($null -eq $cargoArgs) { $cargoArgs = @() }
        $logPath = "$stepPrefix.log"
        $rcPath = "$stepPrefix.rc"
        $rc = 0
        try {
            $metadata = $null
            $offlineOk = $false
            try {
                $global:LASTEXITCODE = 0
                $metadata = cargo metadata @cargoArgs --locked --format-version 1 --all-features --offline 2>$null
                $offlineOk = ($LASTEXITCODE -eq 0)
            } catch {
                $offlineOk = $false
            }
            if (-not $offlineOk) {
                $global:LASTEXITCODE = 0
                $metadata = cargo metadata @cargoArgs --locked --format-version 1 --all-features 2>$logPath
                if ($null -ne $LASTEXITCODE) {
                    $rc = [int]$LASTEXITCODE
                } else {
                    $rc = 1
                }
            }
            if ($rc -eq 0) {
                [IO.File]::WriteAllText($outPath, ($metadata -join "`n"), [Text.UTF8Encoding]::new($false))
            }
        } catch {
            $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
            $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
        }
        [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
    }).AddArgument($workRoot).AddArgument($prefix).AddArgument($outputPath).AddArgument([string[]]$wrapperArgs)
    $handles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
    return @{ Pool = $pool; Handles = $handles }
}

function Complete-StaticCargoMetadataBg([string]$prefix, $pool, $handles) {
    $metaPoolFailed = $false
    if ($null -ne $handles) {
        foreach ($entry in $handles) {
            try {
                $null = $entry.PowerShell.EndInvoke($entry.Handle)
                if ($entry.PowerShell.HadErrors) {
                    $metaPoolFailed = $true
                    foreach ($err in $entry.PowerShell.Streams.Error) {
                        Write-Host $err -ForegroundColor Red
                    }
                }
            } catch {
                $metaPoolFailed = $true
                Write-Host $_ -ForegroundColor Red
            }
        }
    }
    Stop-RunspacePoolHandles $pool $handles
    $metaExit = Write-BgStepResult "cargo metadata (shared static graph)" $prefix
    if ($metaExit -ne 0) {
        exit $metaExit
    }
    if ($metaPoolFailed) {
        exit 1
    }
}

$clippyWrapperArgs = @("--config", "build.rustc-wrapper=''")
function Invoke-WithoutRustcWrapper([scriptblock]$cmd) {
    $prevW = Test-Path Env:RUSTC_WRAPPER; $origW = $env:RUSTC_WRAPPER
    $prevBW = Test-Path Env:CARGO_BUILD_RUSTC_WRAPPER; $origBW = $env:CARGO_BUILD_RUSTC_WRAPPER
    try {
        $env:RUSTC_WRAPPER = ""; $env:CARGO_BUILD_RUSTC_WRAPPER = ""; & $cmd
    } finally {
        if ($prevW) { $env:RUSTC_WRAPPER = $origW } else { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue }
        if ($prevBW) { $env:CARGO_BUILD_RUSTC_WRAPPER = $origBW } else { Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    }
}
function Record-CargoJsonUnits([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
    if ([string]::IsNullOrEmpty($ActiveUnitsFile)) { Step $name $cmd -NoExit:$NoExit; return }
    $script:lastStepExitCode = 0
    $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
    if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) { New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null }
    Write-Host "==> $name" -ForegroundColor Cyan
    $lines = @(& $cmd)
    $cmdExit = $LASTEXITCODE
    if ($lines.Count -gt 0) { [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$lines, [Text.UTF8Encoding]::new($false)) }
    elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) { [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false)) }
    if ($cmdExit -ne 0) {
        $script:lastStepExitCode = $cmdExit; Write-Host "FAILED: $name" -ForegroundColor Red
        if (-not $NoExit) { exit $cmdExit }
    }
}

$isDeferred8WayArchiveShard = ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and $ArchiveFile -ne "" -and $CiShardCount -eq 8)
$hasPrecomputedFirewallGraph = $false
if ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore) {
    if ($FirewallGraphJson -ne "") {
        if (-not (Test-Path -LiteralPath $FirewallGraphJson -PathType Leaf)) {
            throw "Precomputed firewall graph not found: $FirewallGraphJson"
        }
        $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH = $FirewallGraphJson
    }
    if ($ArchiveFile -ne "" -and -not [string]::IsNullOrEmpty($env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH)) {
        if (-not (Test-Path -LiteralPath $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH -PathType Leaf)) {
            throw "Precomputed firewall graph not found: $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH"
        }
        $hasPrecomputedFirewallGraph = $true
    }
}

function Invoke-AdapterLibTests([switch]$NoExit, [string[]]$Packages = @("pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter")) {
    $adapterPackages = @($Packages | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($adapterPackages.Count -eq 0) {
        $script:lastStepExitCode = 0
        Write-Host "==> cargo test (adapter crates) (skipped; outside clippy closure)" -ForegroundColor Cyan
        return
    }
    $adapterPkgArgs = @(); foreach ($pkg in $adapterPackages) { $adapterPkgArgs += @("-p", $pkg) }
    if ([string]::IsNullOrEmpty($ActiveUnitsFile)) {
        Step-TestRun "cargo test (adapter crates)" { cargo test @cargoWrapperArgs --locked @adapterPkgArgs --lib } -NoExit:$NoExit
        return
    }
    $script:lastStepExitCode = 0
    $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
    if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) { New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null }
    Write-Host "==> build and record active Cargo units (adapter crates)" -ForegroundColor Cyan
    $buildLines = @(cargo test @cargoWrapperArgs --locked --no-run --message-format=json-render-diagnostics @adapterPkgArgs --lib)
    $buildExit = $LASTEXITCODE
    if ($buildLines.Count -gt 0) {
        [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$buildLines, [Text.UTF8Encoding]::new($false))
    } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
        [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
    }
    if ($buildExit -ne 0) {
        $script:lastStepExitCode = $buildExit
        Write-Host "FAILED: build and record active Cargo units (adapter crates)" -ForegroundColor Red
        if (-not $NoExit) { exit $buildExit }
        return
    }
    $adapterTestExes = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $buildLines) {
        $text = [string]$line
        if ($text.StartsWith("{")) {
            $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $null -ne $msg.profile -and $msg.profile.test -eq $true -and -not [string]::IsNullOrEmpty($msg.executable)) {
                $adapterTestExes.Add([string]$msg.executable)
            }
        }
    }
    if ($adapterTestExes.Count -lt $adapterPackages.Count) {
        $script:lastStepExitCode = 1
        Write-Host "FAILED: adapter test binary paths missing from cargo test JSON output" -ForegroundColor Red
        if (-not $NoExit) { exit 1 }
        return
    }
    foreach ($adapterTestExe in $adapterTestExes) {
        Step-TestRun "cargo test (adapter crates: $([IO.Path]::GetFileNameWithoutExtension($adapterTestExe)))" { & $adapterTestExe } -NoExit:$NoExit
        if ($script:lastStepExitCode -ne 0) { return }
    }
}

function Invoke-FirewallProvenanceTests([switch]$NoExit) {
    if ([string]::IsNullOrEmpty($ActiveUnitsFile)) {
        Step-TestRun "cargo test (pqvcs-build-firewall provenance)" { cargo test @cargoWrapperArgs --locked -p pqvcs-build-firewall --features provenance --test integration -- at_c20_provenance provenance_bounded_reads } -NoExit:$NoExit
        return
    }
    $script:lastStepExitCode = 0
    $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
    if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) { New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null }
    Write-Host "==> build and record active Cargo units (pqvcs-build-firewall provenance)" -ForegroundColor Cyan
    $buildLines = @(cargo test @cargoWrapperArgs --locked --no-run --message-format=json-render-diagnostics -p pqvcs-build-firewall --features provenance --test integration)
    $buildExit = $LASTEXITCODE
    if ($buildLines.Count -gt 0) {
        [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$buildLines, [Text.UTF8Encoding]::new($false))
    } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
        [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
    }
    if ($buildExit -ne 0) {
        $script:lastStepExitCode = $buildExit
        Write-Host "FAILED: build and record active Cargo units (pqvcs-build-firewall provenance)" -ForegroundColor Red
        if (-not $NoExit) { exit $buildExit }
        return
    }
    $provenanceTestExes = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $buildLines) {
        $text = [string]$line
        if ($text.StartsWith("{")) {
            $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $null -ne $msg.profile -and $msg.profile.test -eq $true -and -not [string]::IsNullOrEmpty($msg.executable)) {
                $provenanceTestExes.Add([string]$msg.executable)
            }
        }
    }
    if ($provenanceTestExes.Count -lt 1) {
        $script:lastStepExitCode = 1
        Write-Host "FAILED: pqvcs-build-firewall provenance test binary paths missing from cargo test JSON output" -ForegroundColor Red
        if (-not $NoExit) { exit 1 }
        return
    }
    foreach ($provenanceTestExe in $provenanceTestExes) {
        Step-TestRun "cargo test (pqvcs-build-firewall provenance: $([IO.Path]::GetFileNameWithoutExtension($provenanceTestExe)))" { & $provenanceTestExe at_c20_provenance provenance_bounded_reads } -NoExit:$NoExit
        if ($script:lastStepExitCode -ne 0) { return }
    }
}

function Get-M7ProbeTimingPath([string]$junitPath) {
    if ([string]::IsNullOrWhiteSpace($junitPath)) { return "" }
    if ($junitPath -match '(?i)-junit\.xml$') { return ($junitPath -replace '(?i)-junit\.xml$', '-m7-probe-timing.json') }
    if ($junitPath -match '(?i)\.xml$') { return ($junitPath -replace '(?i)\.xml$', '-m7-probe-timing.json') }
    return "$junitPath.m7-probe-timing.json"
}

function Invoke-M7OfflinePreflightProbe {
    param(
        [string]$TimingOutputPath = ""
    )
    if ($env:CI -and -not $CiBuild -and -not $CiStatic -and -not $CiDoctests -and -not $CiPrCore -and $CiLane -eq "" -and -not $hadM7OfflineProbeReceipt) {
        if ($env:ORD_M6_OFFLINE_RUNNER -eq $offlineRunnerPrefix -or $env:ORD_M5_OFFLINE_RUNNER -eq $offlineRunnerPrefix) {
            $probeReceiptBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
            $offlineProbeReceiptPath = Join-Path $probeReceiptBase ("ord-m7-probe-receipt-{0}.json" -f [Guid]::NewGuid().ToString("N"))
            $script:offlineProbeReceiptPath = $offlineProbeReceiptPath
            $env:ORD_M7_OFFLINE_PROBE_NONCE = [Guid]::NewGuid().ToString("N")
            $probeTimer = [System.Diagnostics.Stopwatch]::StartNew()
            Step "M7 offline isolation preflight probe" { & $offlinePython $offlineRunnerPath probe --receipt-out $offlineProbeReceiptPath }
            $probeTimer.Stop()
            if (-not (Test-Path -LiteralPath $offlineProbeReceiptPath -PathType Leaf)) {
                Write-Host "FAILED: M7 offline isolation preflight probe (missing probe receipt)" -ForegroundColor Red
                exit 2
            }
            $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $offlineProbeReceiptPath
            $elapsedSecs = [Math]::Round($probeTimer.Elapsed.TotalSeconds, 3)
            if (-not [string]::IsNullOrWhiteSpace($TimingOutputPath)) {
                $timingParent = Split-Path -Parent $TimingOutputPath
                if ($timingParent -and -not (Test-Path -LiteralPath $timingParent)) {
                    New-Item -ItemType Directory -Force -Path $timingParent | Out-Null
                }
                $timingPayload = [ordered]@{
                    schema_version = 1
                    m7_probe_elapsed_secs = $elapsedSecs
                }
                if ($CiShard -gt 0) {
                    $timingPayload["shard"] = $CiShard
                }
                [IO.File]::WriteAllText($TimingOutputPath, (($timingPayload | ConvertTo-Json -Compress) + "`n"), [Text.UTF8Encoding]::new($false))
            }
        }
    }
}

function Ensure-OfflineCargoMetadata {
    # The offline AT-C20 test reads the full lock graph, including non-Windows
    # crates. Probe offline metadata first so warm shard caches skip fetching.
    $offlineMetadataReady = $false
    try {
        $null = & {
            $PSNativeCommandUseErrorActionPreference = $false
            cargo metadata @cargoWrapperArgs --format-version 1 --locked --all-features --offline 2>&1
        }
        $offlineMetadataReady = ($LASTEXITCODE -eq 0)
    } catch {
        $offlineMetadataReady = $false
    }
    if ($offlineMetadataReady) {
        Write-Host "==> offline cargo metadata cache warm; skipping cargo fetch" -ForegroundColor Cyan
    } else {
        Step "fetch locked dependencies for offline tests" { cargo fetch @cargoWrapperArgs --locked }
    }
}

function Test-RequiresM7OfflineProbe([string]$packageName, [string]$binaryId, [string]$testName) {
    $isServerSim = ($packageName -eq "pqvcs-server-sim" -or $binaryId -eq "pqvcs-server-sim" -or $binaryId.StartsWith("pqvcs-server-sim::"))
    return ($isServerSim -and ($testName -match '(^|::)(m6_export|m6_journey|m6_pilot)(::|_|$)'))
}

function Get-ShardPreflightRequirements {
    param(
        [string]$listJson = "",
        [AllowEmptyCollection()]
        [object[]]$AssignedTests = $null
    )
    $needsOfflineMetadata = $false
    $needsM7OfflineProbe = $false
    if ($null -ne $AssignedTests) {
        foreach ($entry in $AssignedTests) {
            $packageName = if ($entry.PackageName) { [string]$entry.PackageName } else { "" }
            $binaryId = if ($entry.BinaryId) { [string]$entry.BinaryId } else { "" }
            $testName = if ($entry.TestName) { [string]$entry.TestName } else { "" }
            $isBuildFirewall = ($packageName -eq "pqvcs-build-firewall" -or $binaryId -eq "pqvcs-build-firewall" -or $binaryId.StartsWith("pqvcs-build-firewall::"))
            if ($isBuildFirewall) {
                $needsOfflineMetadata = $true
            }
            if (Test-RequiresM7OfflineProbe -packageName $packageName -binaryId $binaryId -testName $testName) {
                $needsM7OfflineProbe = $true
            }
        }
        return @{
            NeedsOfflineMetadata = $needsOfflineMetadata
            NeedsM7OfflineProbe = $needsM7OfflineProbe
        }
    }
    $listed = $listJson | ConvertFrom-Json
    if ($null -ne $listed.'rust-suites') {
        foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
            $suite = $suiteProp.Value
            if ($suite.status -ne "listed" -or $null -eq $suite.testcases) {
                continue
            }
            $packageName = if ($suite.'package-name') { [string]$suite.'package-name' } else { "" }
            $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }
            $isBuildFirewall = ($packageName -eq "pqvcs-build-firewall" -or $binaryId -eq "pqvcs-build-firewall" -or $binaryId.StartsWith("pqvcs-build-firewall::"))
            $isServerSim = ($packageName -eq "pqvcs-server-sim" -or $binaryId -eq "pqvcs-server-sim" -or $binaryId.StartsWith("pqvcs-server-sim::"))
            if (-not $isBuildFirewall -and -not $isServerSim) {
                continue
            }
            foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                $tc = $tcProp.Value
                if ($null -ne $tc.'filter-match' -and $tc.'filter-match'.status -eq "matches") {
                    if ($isBuildFirewall) {
                        $needsOfflineMetadata = $true
                    }
                    if ($isServerSim) {
                        $testName = [string]$tcProp.Name
                        if ($testName -match '(^|::)(m6_export|m6_journey|m6_pilot)(::|_|$)') {
                            $needsM7OfflineProbe = $true
                        }
                    }
                }
            }
        }
    }
    return @{
        NeedsOfflineMetadata = $needsOfflineMetadata
        NeedsM7OfflineProbe = $needsM7OfflineProbe
    }
}

if (-not $isDeferred8WayArchiveShard -and -not $CiPrCore) {
    Invoke-M7OfflinePreflightProbe
}

function Invoke-CargoDenyCheck([string]$metadataPath) {
    $denyArgs = @()
    if (-not [string]::IsNullOrEmpty($metadataPath)) {
        $denyArgs += @("--metadata-path", $metadataPath)
    }
    $denyArgs += @("--locked", "--all-features", "check")
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        cargo deny @denyArgs
        $denyExit = $LASTEXITCODE
        if ($denyExit -eq 0) { return }
        if ($attempt -lt 3) {
            $delay = 5 * $attempt
            Write-Host "cargo deny check failed (attempt $attempt/3, exit $denyExit); retrying in $delay seconds..." -ForegroundColor Yellow
            Start-Sleep -Seconds $delay
        }
    }
}

# `cargo test --doc --workspace` runs rustdoc even for crates with
# `[lib] doctest = false`, so resolve the doctest-enabled workspace packages
# from Cargo metadata and pass them explicitly.
function Invoke-DocTests {
    $metadataJson = (cargo metadata --locked --no-deps --format-version 1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        return
    }
    $metadata = $metadataJson | ConvertFrom-Json
    $doctestPkgArgs = @()
    foreach ($pkg in $metadata.packages) {
        if (@($pkg.targets | Where-Object { $_.doctest -eq $true }).Count -gt 0) {
            $doctestPkgArgs += "-p"
            $doctestPkgArgs += $pkg.name
        }
    }
    if ($doctestPkgArgs.Count -eq 0) {
        throw "No workspace packages have doctests enabled."
    }
    if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
        $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
        if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
            New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
        }
        $writer = [IO.StreamWriter]::new($ActiveUnitsFile, $true, [Text.UTF8Encoding]::new($false))
        try {
            cargo test @cargoWrapperArgs --locked --doc --message-format=json-render-diagnostics @doctestPkgArgs @featureArgs | ForEach-Object {
                $line = [string]$_
                if ($line.StartsWith("{")) {
                    $writer.WriteLine($line)
                } else {
                    Write-Host $line
                }
            }
        } finally {
            $writer.Dispose()
        }
    } else {
        cargo test @cargoWrapperArgs --locked --doc @doctestPkgArgs @featureArgs
    }
}

# Runs a test command while proving at least one test passed. `cargo test`
# exits zero for a mistyped filter that matches nothing, and older nextest
# configurations could be told to pass empty selections; neither may become
# silent check-script success. Output still streams live through Tee-Object.
function Step-TestRun([string]$name, [scriptblock]$cmd, [switch]$NoExit) {
    $script:lastStepExitCode = 0
    Write-Host "==> $name" -ForegroundColor Cyan
    $log = Join-Path ([IO.Path]::GetTempPath()) ("ord-check-tests-{0}.log" -f [guid]::NewGuid())
    $commandFailed = $false
    try {
        & $cmd 2>&1 | Tee-Object -FilePath $log
    } catch {
        Write-Host $_ -ForegroundColor Red
        $commandFailed = $true
    }
    $exitCode = $LASTEXITCODE
    if ($commandFailed) { $exitCode = 1 }

    $passed = 0
    if (Test-Path -LiteralPath $log -PathType Leaf) {
        $ansiPattern = [string][char]27 + "\[[0-9;?]*[A-Za-z]"
        foreach ($rawLine in [IO.File]::ReadLines($log)) {
            $line = [regex]::Replace("$rawLine", $ansiPattern, "")
            foreach ($passedMatch in [regex]::Matches($line, '(?i)(\d+)\s+passed')) {
                $passed += [int]$passedMatch.Groups[1].Value
            }
        }
    }
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue

    if ($exitCode -ne 0) {
        $script:lastStepExitCode = $exitCode
        Write-Host "FAILED: $name" -ForegroundColor Red
        if (-not $NoExit) {
            exit $exitCode
        }
        return
    }
    if ($passed -eq 0) {
        $script:lastStepExitCode = 1
        Write-Host "FAILED: $name (no tests passed; empty filter or skipped run)" -ForegroundColor Red
        if (-not $NoExit) {
            exit 1
        }
        return
    }
}

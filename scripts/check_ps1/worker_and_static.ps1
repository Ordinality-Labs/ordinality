# CI static, worker, and local clippy/static flows dot-sourced by scripts/check.ps1.
function Invoke-CheckWorkerAndStatic {
if ($CiStatic) {
    $ciStaticClippyFault = ($ScopeFault -ne "false")
    $ciStaticClippyNoDefault = ($ScopeNoDefault -ne "false")
    $ciStaticClippySignHttps = ($ScopeSignHttps -ne "false")
    $ciStaticClippyFirewallProvenance = ($ScopeFirewallProvenance -ne "false")
    $ciStaticClippyPkgArgs = @("--workspace"); $ciStaticAdapterPackages = @("pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter")
    if ($ScopeClippyPackages -ne "workspace" -and $ScopeClippyPackages -cmatch '^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$') {
        $scopedPkgs = $ScopeClippyPackages.Split(","); $ciStaticClippyPkgArgs = @(); foreach ($pkg in $scopedPkgs) { $ciStaticClippyPkgArgs += @("-p", $pkg) }
        $ciStaticAdapterPackages = @($ciStaticAdapterPackages | Where-Object { $scopedPkgs -ccontains $_ })
    }
    Record-CargoJsonUnits "cargo clippy" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked @ciStaticClippyPkgArgs --lib --bins --tests --examples @featureArgs @clippyMessageFormatArgs -- -D warnings } }
    if ($ciStaticClippyFault) {
        Record-CargoJsonUnits "cargo clippy (fault-injection)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings } }
    } else {
        Write-Host "==> cargo clippy (fault-injection) (skipped; outside fault closure)" -ForegroundColor Cyan
    }
    if ($ciStaticClippyNoDefault) {
        Record-CargoJsonUnits "cargo clippy (no default features)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core @clippyMessageFormatArgs -- -D warnings } }
    } else {
        Write-Host "==> cargo clippy (no default features) (skipped; outside no_default closure)" -ForegroundColor Cyan
    }
    if ($ciStaticClippySignHttps) {
        Record-CargoJsonUnits "cargo clippy (pqvcs-sign https-transport)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings } }
    } else {
        Write-Host "==> cargo clippy (pqvcs-sign https-transport) (skipped; outside sign_https closure)" -ForegroundColor Cyan
    }
    if ($ciStaticClippyFirewallProvenance) {
        Record-CargoJsonUnits "cargo clippy (pqvcs-build-firewall provenance)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-build-firewall --all-targets --features provenance @clippyMessageFormatArgs -- -D warnings } }
    } else {
        Write-Host "==> cargo clippy (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)" -ForegroundColor Cyan
    }
    if ($ciStaticAdapterPackages.Count -gt 0) { Invoke-AdapterLibTests -Packages $ciStaticAdapterPackages } else { Write-Host "==> cargo test (adapter crates) (skipped; outside clippy closure)" -ForegroundColor Cyan }
    if ($ciStaticClippyFirewallProvenance) {
        Invoke-FirewallProvenanceTests
    } else {
        Write-Host "==> cargo test (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)" -ForegroundColor Cyan
    }
    Write-Host "Windows CI static checks passed." -ForegroundColor Green
    exit 0
}

if ($Worker) {
    $pythonCommand = Resolve-PythonCommand "worker static checks and scope graph classification"
    $workspaceRoot = (Get-Location).Path
    $workerScoped = $false
    $workerRunFirewall = $true
    $workerRunClippy = $true
    $workerClippyFault = $true
    $workerClippyNoDefault = $true
    $workerExistingFiles = [System.Collections.Generic.List[string]]::new()
    $workerWildcardFiles = [System.Collections.Generic.List[string]]::new()
    $workerClippyPkgArgs = [System.Collections.Generic.List[string]]::new()

    if (-not [string]::IsNullOrEmpty($workerChangedFilesFile) -and (Test-Path -LiteralPath $workerChangedFilesFile -PathType Leaf)) {
        $workerPlanOk = $false; $workerPlanLines = @()
        try {
            $manifestText = [IO.File]::ReadAllText($workerChangedFilesFile)
            $workerPlanLines = @(& {
                $PSNativeCommandUseErrorActionPreference = $false
                $workerPlanArgs = @(if ($env:ORD_WORKER_CHECK_WORKFLOW_SCOPED -eq "1") { "--check-workflow-scoped" }; if ($env:ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY -eq "1" -and -not [string]::IsNullOrEmpty($env:ORD_WORKER_CARGO_LOCK_CRATES)) { "--cargo-lock-internal-only"; "--cargo-lock-crates"; $env:ORD_WORKER_CARGO_LOCK_CRATES })
                $manifestText | & $pythonCommand scripts/ci-scope-graph.py --repo-root . --worker-plan @workerPlanArgs 2>$null
            })
            $workerPlanOk = ($LASTEXITCODE -eq 0)
        } catch {
            $workerPlanOk = $false
        }
        if ($workerPlanOk) {
            $scopeFault = ""
            $scopeNoDefault = ""
            $workerFailClosed = $true
            $planRunClippy = $null
            $planClippyFault = $null
            $planClippyNoDefault = $null
            foreach ($rawPlanLine in $workerPlanLines) {
                $planLine = ([string]$rawPlanLine).TrimEnd("`r")
                if ($planLine -eq "fault=true" -or $planLine -eq "fault=false") { $scopeFault = $planLine.Substring(6) }
                elseif ($planLine -eq "no_default=true" -or $planLine -eq "no_default=false") { $scopeNoDefault = $planLine.Substring(11) }
                elseif ($planLine -eq "FAIL_CLOSED=0" -or $planLine -eq "FAIL_CLOSED=1") { $workerFailClosed = ($planLine -eq "FAIL_CLOSED=1") }
                elseif ($planLine -eq "RUN_CLIPPY=0" -or $planLine -eq "RUN_CLIPPY=1") { $planRunClippy = ($planLine -eq "RUN_CLIPPY=1") }
                elseif ($planLine -eq "CLIPPY_FAULT=0" -or $planLine -eq "CLIPPY_FAULT=1") { $planClippyFault = ($planLine -eq "CLIPPY_FAULT=1") }
                elseif ($planLine -eq "CLIPPY_NO_DEFAULT=0" -or $planLine -eq "CLIPPY_NO_DEFAULT=1") { $planClippyNoDefault = ($planLine -eq "CLIPPY_NO_DEFAULT=1") }
                elseif ($planLine.StartsWith("CLIPPY_CRATE=")) { $workerClippyPkgArgs.Add("-p"); $workerClippyPkgArgs.Add($planLine.Substring(13)) }
                elseif ($planLine.StartsWith("EXISTING=")) { $workerExistingFiles.Add($planLine.Substring(9)) }
                elseif ($planLine.StartsWith("WILDCARD=")) { $workerWildcardFiles.Add($planLine.Substring(9)) }
            }

            if ($scopeFault -ne "" -and $scopeNoDefault -ne "" -and -not $workerFailClosed) {
                $workerScoped = $true
                $workerRunClippy = if ($null -ne $planRunClippy) { [bool]$planRunClippy } else { $true }
                $workerClippyFault = if ($null -ne $planClippyFault) { [bool]$planClippyFault } else { ($scopeFault -eq "true") }
                $workerClippyNoDefault = if ($null -ne $planClippyNoDefault) { [bool]$planClippyNoDefault } else { $true }
                if (-not $workerRunClippy) { $workerClippyFault = $false; $workerClippyNoDefault = $false }
                $workerRunFirewall = ($env:ORD_WORKER_NEEDS_DEPS -ne "0")
            }
        }
    }

    $workerSkipNamingGuard = ($env:ORD_WORKER_SKIP_NAMING_GUARD -eq "1")
    $workerRunStatic = -not ($workerScoped -and $workerExistingFiles.Count -eq 0)
    if (-not $workerRunStatic) {
        Write-Host "==> static checks (skipped; no existing changed files)" -ForegroundColor Cyan
    }

    $workerHasBg = $workerRunStatic -or $workerRunFirewall
    $workerWorkspaceRoot = (Get-Location).Path
    $workerMetadataPath = $null
    $workerFirewallExe = $null
    if ($workerHasBg) {
        $staticTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
        $staticTmpDir = Join-Path $staticTmpBase ("ord-worker-static-{0}" -f [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $staticTmpDir | Out-Null
    }

    if ($workerRunFirewall) {
        $workerMetadataPath = Join-Path $staticTmpDir "cargo-metadata.json"
        $workerMetadataPrefix = Join-Path $staticTmpDir "metadata"
        $workerMetadataBg = Start-StaticCargoMetadataBg $workerWorkspaceRoot $workerMetadataPrefix $workerMetadataPath $cargoWrapperArgs
        $workerMetadataPool = $workerMetadataBg.Pool
        $workerMetadataHandles = $workerMetadataBg.Handles

        if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
            $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
            if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
                New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
            }
            Write-Host "==> build and record active Cargo units (build firewall)" -ForegroundColor Cyan
            $fwBuildLines = @(cargo build @cargoWrapperArgs --locked --message-format=json-render-diagnostics -p pqvcs-build-firewall)
            $fwBuildExit = $LASTEXITCODE
            if ($fwBuildLines.Count -gt 0) {
                [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$fwBuildLines, [Text.UTF8Encoding]::new($false))
            } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
                [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
            }
            if ($fwBuildExit -ne 0) {
                Write-Host "FAILED: build and record active Cargo units (build firewall)" -ForegroundColor Red
                exit $fwBuildExit
            }
            foreach ($line in $fwBuildLines) {
                $text = [string]$line
                if ($text.StartsWith("{")) {
                    $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
                    if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $msg.target.name -eq "pqvcs-build-firewall" -and -not [string]::IsNullOrEmpty($msg.executable)) {
                        $workerFirewallExe = [string]$msg.executable
                    }
                }
            }
            if ([string]::IsNullOrEmpty($workerFirewallExe)) {
                Write-Host "FAILED: build firewall binary path missing from cargo build JSON output" -ForegroundColor Red
                exit 1
            }
        } else {
            Step "cargo build (pqvcs-build-firewall)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-build-firewall }
            $workerTargetDir = if ($env:CARGO_TARGET_DIR) {
                if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path $workerWorkspaceRoot $env:CARGO_TARGET_DIR)) }
            } else {
                Join-Path $workerWorkspaceRoot "target"
            }
            $workerFirewallExeName = if ($IsLinux -or $IsMacOS) { "pqvcs-build-firewall" } else { "pqvcs-build-firewall.exe" }
            $workerFirewallExe = Join-Path (Join-Path $workerTargetDir "debug") $workerFirewallExeName
        }

        Complete-StaticCargoMetadataBg $workerMetadataPrefix $workerMetadataPool $workerMetadataHandles
        $workerMetadataHandles = $null
        $workerMetadataPool = $null
    } else {
        Write-Host "==> locked dependency qualification and build firewall (skipped; no dependency or manifest changes)" -ForegroundColor Cyan
    }

    $workerOrderedSteps = [System.Collections.Generic.List[object]]::new()
    if ($workerHasBg) {
        $workerExecSpecs = [System.Collections.Generic.List[object]]::new()
        if ($workerRunStatic) {
            $existingArgs = if ($workerScoped) { $workerExistingFiles.ToArray() } else { @() }
            $wildcardArgs = if ($workerScoped) { $workerWildcardFiles.ToArray() } else { @() }

            $prefix = Join-Path $staticTmpDir "fmt"
            $workerOrderedSteps.Add(@{ Name = "cargo fmt --check"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 7; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check_fmt.py") + $existingArgs) })

            $prefix = Join-Path $staticTmpDir "legacy_names"
            if ($workerSkipNamingGuard) {
                $workerOrderedSteps.Add(@{ Name = "legacy naming guard"; Prefix = $prefix; Skipped = $true })
            } else {
                $workerOrderedSteps.Add(@{ Name = "legacy naming guard"; Prefix = $prefix; Skipped = $false })
                $workerExecSpecs.Add(@{ Weight = 4; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/naming-guard.py", "--strict-baseline") + $existingArgs) })
            }

            $prefix = Join-Path $staticTmpDir "no_path_attrs"
            $workerOrderedSteps.Add(@{ Name = "no #[path] attributes"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-no-path-attrs.py") + $existingArgs) })

            $prefix = Join-Path $staticTmpDir "cli_mldsa_cfg"
            $workerOrderedSteps.Add(@{ Name = "CLI mldsa-context cfg guard"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-cli-mldsa-cfg.py") + $existingArgs) })
            $prefix = Join-Path $staticTmpDir "internal_feature_forwarding"; $workerOrderedSteps.Add(@{ Name = "internal feature forwarding guard"; Prefix = $prefix; Skipped = $false }); $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = @("scripts/check-feature-parity.py", "--internal-forwarding-only") })

            $prefix = Join-Path $staticTmpDir "archive_bin_allowlist"
            $workerOrderedSteps.Add(@{ Name = "archive binary allowlist"; Prefix = $prefix })
            $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-archive-bin-allowlist.py") + $existingArgs) })

            $prefix = Join-Path $staticTmpDir "test_target_hygiene"
            $workerOrderedSteps.Add(@{ Name = "test-target hygiene guard"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 2; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-test-target-hygiene.py") + $existingArgs) })

            $prefix = Join-Path $staticTmpDir "file_size_ratchet"
            $workerOrderedSteps.Add(@{ Name = "file-size ratchet"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 3; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-file-size-ratchet.py") + $existingArgs) })

            $prefix = Join-Path $staticTmpDir "visibility_ratchet"
            $workerOrderedSteps.Add(@{ Name = "visibility ratchet"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 9; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-visibility-ratchet.py") + $existingArgs) })

            if (-not $workerScoped -or $wildcardArgs.Count -gt 0) {
                $prefix = Join-Path $staticTmpDir "wildcard_reexports"
                $workerOrderedSteps.Add(@{ Name = "wildcard re-export check"; Prefix = $prefix; Skipped = $false })
                $workerExecSpecs.Add(@{ Weight = 5; Prefix = $prefix; Exe = $pythonCommand; Args = (@("scripts/check-wildcard-reexports.py") + $wildcardArgs) })
            }
        }
        if ($workerRunFirewall) {
            $prefix = Join-Path $staticTmpDir "firewall"
            $workerOrderedSteps.Add(@{ Name = "locked dependency qualification and build firewall"; Prefix = $prefix; Skipped = $false })
            $workerExecSpecs.Add(@{ Weight = 1; Prefix = $prefix; Exe = $workerFirewallExe; Args = @("--metadata-path", $workerMetadataPath, ".") })
        }

        $env:PYTHONDONTWRITEBYTECODE = "1"
        $scheduledWorkerSpecs = @($workerExecSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
        $workerBgJobs = [Math]::Max(1, [Math]::Min((Get-BoundedBgJobLimit), $scheduledWorkerSpecs.Count))
        $workerPool = [runspacefactory]::CreateRunspacePool(1, $workerBgJobs)
        $workerPool.Open()
        $workerHandles = [System.Collections.Generic.List[object]]::new()
        foreach ($spec in $scheduledWorkerSpecs) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $workerPool
            $null = $ps.AddScript({
                param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                $ErrorActionPreference = "Continue"
                $PSNativeCommandUseErrorActionPreference = $false
                Set-Location -LiteralPath $workRoot
                if ($null -eq $cmdArgs) { $cmdArgs = @() }

                $logPath = "$prefix.log"
                $rcPath = "$prefix.rc"
                $rc = 0
                try {
                    $global:LASTEXITCODE = 0
                    & $exe @cmdArgs *> $logPath
                    if ($null -ne $LASTEXITCODE) {
                        $rc = [int]$LASTEXITCODE
                    }
                } catch {
                    $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                    $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                }
                [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
            }).AddArgument($workerWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.Exe).AddArgument([string[]]$spec.Args)
            $workerHandles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        }
    }

    $workerClippyExit = 0
    if ($workerScoped -and -not $workerRunClippy) {
        Write-Host "==> cargo clippy (skipped; no compile-affecting Rust changes)" -ForegroundColor Cyan
        Write-Host "==> cargo clippy (fault-injection) (skipped; no compile-affecting Rust changes)" -ForegroundColor Cyan
        Write-Host "==> cargo clippy (no default features) (skipped; no compile-affecting Rust changes)" -ForegroundColor Cyan
        Write-Host "==> cargo clippy (pqvcs-sign https-transport) (skipped; no compile-affecting Rust changes)" -ForegroundColor Cyan
    } else {
        if ($workerScoped -and $workerClippyPkgArgs.Count -gt 0) {
            $clippyPkgArray = $workerClippyPkgArgs.ToArray()
            Record-CargoJsonUnits "cargo clippy" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked @clippyPkgArray --lib --bins --tests --examples @featureArgs @clippyMessageFormatArgs -- -D warnings } } -NoExit
            if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
        } else {
            Record-CargoJsonUnits "cargo clippy" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked --workspace --lib --bins --tests --examples @featureArgs @clippyMessageFormatArgs -- -D warnings } } -NoExit
            if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
        }

        if ($workerClippyExit -eq 0) {
            if ($workerClippyFault) {
                Record-CargoJsonUnits "cargo clippy (fault-injection)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings } } -NoExit
                if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
            } else {
                Write-Host "==> cargo clippy (fault-injection) (skipped; outside fault closure)" -ForegroundColor Cyan
            }
        }

        if ($workerClippyExit -eq 0) {
            if ($workerClippyNoDefault) {
                Record-CargoJsonUnits "cargo clippy (no default features)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core @clippyMessageFormatArgs -- -D warnings } } -NoExit
                if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode }
                if ($workerClippyExit -eq 0) { Record-CargoJsonUnits "cargo clippy (pqvcs-sign https-transport)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings } } -NoExit; if ($script:lastStepExitCode -ne 0) { $workerClippyExit = $script:lastStepExitCode } }
            } else {
                Write-Host "==> cargo clippy (no default features) (skipped; outside no_default closure)" -ForegroundColor Cyan
            }
        }
    }

    if ($workerHasBg) {
        $workerPoolFailed = $false
        foreach ($entry in $workerHandles) {
            try {
                $null = $entry.PowerShell.EndInvoke($entry.Handle)
                if ($entry.PowerShell.HadErrors) {
                    $workerPoolFailed = $true
                    foreach ($err in $entry.PowerShell.Streams.Error) {
                        Write-Host $err -ForegroundColor Red
                    }
                }
            } catch {
                $workerPoolFailed = $true
                Write-Host $_ -ForegroundColor Red
            }
        }
        Stop-RunspacePoolHandles $workerPool $workerHandles
        $workerHandles = $null
        $workerPool = $null

        $bgExit = 0
        foreach ($st in $workerOrderedSteps) {
            if ($st.Skipped) {
                Write-Host "==> $($st.Name) (skipped; already verified by pre-push)" -ForegroundColor Cyan
                continue
            }
            $stepExit = Write-BgStepResult $st.Name $st.Prefix
            if ($stepExit -ne 0) {
                $bgExit = $stepExit
            }
        }
        if ($staticTmpDir) {
            Remove-Item -LiteralPath $staticTmpDir -Recurse -Force -ErrorAction SilentlyContinue
            $staticTmpDir = $null
        }
        if ($workerClippyExit -ne 0) {
            exit $workerClippyExit
        }
        if ($bgExit -ne 0) {
            exit $bgExit
        }
        if ($workerPoolFailed) { exit 1 }
    } elseif ($workerClippyExit -ne 0) {
        exit $workerClippyExit
    }

    $hadWorkerOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
    $originalWorkerOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
    $workerHasFaultInjection = ($WorkerArgs -join " ") -match '(^|\s|,|")fault-injection($|\s|,|")'
    try {
        if ($workerHasFaultInjection) {
            Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
        } elseif (-not $hadWorkerOrdTestNoFsync) {
            $env:ORD_TEST_NO_FSYNC = "1"
        }
        Step-TestRun "worker: targeted nextest" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @WorkerArgs }
        $review = (& $pythonCommand scripts/automation/review_check.py | Out-String).Trim()
        if ($review) {
            if ($workerHasFaultInjection) {
                if ($hadWorkerOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalWorkerOrdTestNoFsync } else { $env:ORD_TEST_NO_FSYNC = "1" }
            }
            Write-Host $review
            Step-TestRun "worker: M4 binding, retry and durability regressions" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs -p pqvcs-server-proofs-core -p pqvcs-server-sim --lib --test unit --test integration -E 'test(/^proof_composition::(tests::)?(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)' }
        }
    } finally {
        if ($hadWorkerOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalWorkerOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
    }
    Write-Host "Worker checks passed (targeted tests only; full CI still required)." -ForegroundColor Green
    exit 0
}

$runFormat = Test-StepEnabled "Format"
$runLegacyNames = Test-StepEnabled "LegacyNames"
$runNoPathAttrs = Test-StepEnabled "NoPathAttrs"
$runWildcardReexports = Test-StepEnabled "WildcardReexports"
$runPythonImports = Test-StepEnabled "PythonImports"
$runCliMldsaCfg = Test-StepEnabled "CliMldsaCfg"
$runArchiveBinAllowlist = Test-StepEnabled "ArchiveBinAllowlist"
$runTestTargetHygiene = Test-StepEnabled "TestTargetHygiene"
$runFileSizeRatchet = Test-StepEnabled "FileSizeRatchet"
$runVisibilityRatchet = Test-StepEnabled "VisibilityRatchet"
$runBuildFirewall = Test-StepEnabled "BuildFirewall"; $runFeatureParity = Test-StepEnabled "FeatureParity"; $runThirdPartyNotice = Test-StepEnabled "ThirdPartyNotice"
$runCargoDeny = Test-StepEnabled "CargoDeny"
$needsLocalSharedMetadata = $runFormat -or $runBuildFirewall -or $runFeatureParity -or $runCargoDeny
$hasLocalPreClippyBgSteps = $runFormat -or $runLegacyNames -or $runNoPathAttrs -or $runWildcardReexports -or $runPythonImports -or $runCliMldsaCfg -or $runArchiveBinAllowlist -or $runTestTargetHygiene -or $runFileSizeRatchet -or $runVisibilityRatchet -or $runBuildFirewall -or $runFeatureParity -or $runThirdPartyNotice -or $runCargoDeny

$localWorkspaceRoot = (Get-Location).Path
$localPreClippyOrderedSteps = [System.Collections.Generic.List[object]]::new()
$localStaticMetadataPath = $null; $localStaticFmtReceiptPath = $null; $localStaticWildcardReceiptPath = $null; $localStaticPythonImportsReceiptPath = $null
$localMetadataOverlapped = $false
if ($hasLocalPreClippyBgSteps) {
    $localPreClippyTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
    $localPreClippyTmpDir = Join-Path $localPreClippyTmpBase ("ord-local-preclippy-{0}" -f [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $localPreClippyTmpDir | Out-Null
    if ($needsLocalSharedMetadata) {
        $localStaticMetadataPath = Join-Path $localPreClippyTmpDir "cargo-metadata.json"
    }
}

$firewallExe = $null
if ($runBuildFirewall) {
    $localMetadataPrefix = $null
    if ($needsLocalSharedMetadata -and $localStaticMetadataPath) {
        $localMetadataPrefix = Join-Path $localPreClippyTmpDir "metadata"
        $localMetadataBg = Start-StaticCargoMetadataBg $localWorkspaceRoot $localMetadataPrefix $localStaticMetadataPath $cargoWrapperArgs
        $localMetadataPool = $localMetadataBg.Pool
        $localMetadataHandles = $localMetadataBg.Handles
        $localMetadataOverlapped = $true
    }
    if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
        $activeUnitsParent = Split-Path -Parent $ActiveUnitsFile
        if ($activeUnitsParent -and -not (Test-Path -LiteralPath $activeUnitsParent)) {
            New-Item -ItemType Directory -Force -Path $activeUnitsParent | Out-Null
        }
        Write-Host "==> build and record active Cargo units (build firewall)" -ForegroundColor Cyan
        $fwBuildLines = @(cargo build @cargoWrapperArgs --locked --message-format=json-render-diagnostics -p pqvcs-build-firewall)
        $fwBuildExit = $LASTEXITCODE
        if ($fwBuildLines.Count -gt 0) {
            [IO.File]::AppendAllLines($ActiveUnitsFile, [string[]]$fwBuildLines, [Text.UTF8Encoding]::new($false))
        } elseif (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf)) {
            [IO.File]::AppendAllText($ActiveUnitsFile, "", [Text.UTF8Encoding]::new($false))
        }
        if ($fwBuildExit -ne 0) {
            Write-Host "FAILED: build and record active Cargo units (build firewall)" -ForegroundColor Red
            exit $fwBuildExit
        }
        foreach ($line in $fwBuildLines) {
            $text = [string]$line
            if ($text.StartsWith("{")) {
                $msg = $text | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($null -ne $msg -and $msg.reason -eq "compiler-artifact" -and $msg.target.name -eq "pqvcs-build-firewall" -and -not [string]::IsNullOrEmpty($msg.executable)) {
                    $firewallExe = [string]$msg.executable
                }
            }
        }
        if ([string]::IsNullOrEmpty($firewallExe)) {
            Write-Host "FAILED: build firewall binary path missing from cargo build JSON output" -ForegroundColor Red
            exit 1
        }
    } else {
        Step "cargo build (pqvcs-build-firewall)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-build-firewall }
        $localTargetDir = if ($env:CARGO_TARGET_DIR) {
            if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:CARGO_TARGET_DIR)) }
        } else {
            Join-Path (Get-Location).Path "target"
        }
        $firewallExeName = if ($IsLinux -or $IsMacOS) { "pqvcs-build-firewall" } else { "pqvcs-build-firewall.exe" }
        $firewallExe = Join-Path (Join-Path $localTargetDir "debug") $firewallExeName
    }
    if ($localMetadataOverlapped) {
        Complete-StaticCargoMetadataBg $localMetadataPrefix $localMetadataPool $localMetadataHandles
        $localMetadataHandles = $null
        $localMetadataPool = $null
    }
} elseif ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and -not $isDeferred8WayArchiveShard -and -not $hasPrecomputedFirewallGraph) {
    Ensure-OfflineCargoMetadata
}

if ($hasLocalPreClippyBgSteps) {
    if ($needsLocalSharedMetadata -and -not $localMetadataOverlapped) {
        Step "cargo metadata (shared static graph)" { Invoke-StaticCargoMetadata $localStaticMetadataPath }
    }

    $localPreClippyPython = $null
    if ($runFormat -or $runLegacyNames -or $runNoPathAttrs -or $runWildcardReexports -or $runPythonImports -or $runCliMldsaCfg -or $runArchiveBinAllowlist -or $runTestTargetHygiene -or $runFileSizeRatchet -or $runVisibilityRatchet -or $runFeatureParity -or $runThirdPartyNotice) {
        $localPreClippyPython = Resolve-PythonCommand "the static Python guard and formatting checks"
    }

    $localPreClippyExecSpecs = [System.Collections.Generic.List[object]]::new()
    if (Test-StepEnabled "Format") {
        $prefix = Join-Path $localPreClippyTmpDir "fmt"
        $localStaticFmtReceiptPath = Join-Path $localPreClippyTmpDir "fmt-parity.json"
        $localPreClippyOrderedSteps.Add(@{ Name = "cargo fmt --check"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 7; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check_fmt.py", "--metadata-path", $localStaticMetadataPath, "--verify-parity", "--parity-receipt", $localStaticFmtReceiptPath) })
    }
    if ($runLegacyNames) {
        $prefix = Join-Path $localPreClippyTmpDir "legacy_names"
        $localPreClippyOrderedSteps.Add(@{ Name = "legacy naming guard"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 4; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/naming-guard.py", "--strict-baseline") })
    }
    if ($runNoPathAttrs) {
        $prefix = Join-Path $localPreClippyTmpDir "no_path_attrs"
        $localPreClippyOrderedSteps.Add(@{ Name = "no #[path] attributes"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-no-path-attrs.py") })
    }
    if ($runWildcardReexports) {
        $prefix = Join-Path $localPreClippyTmpDir "wildcard_reexports"; $localStaticWildcardReceiptPath = Join-Path $localPreClippyTmpDir "wildcard-reexports.json"
        $localPreClippyOrderedSteps.Add(@{ Name = "wildcard re-export check"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 5; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-wildcard-reexports.py", "--receipt-path", $localStaticWildcardReceiptPath) })
    }
    if ($runPythonImports) {
        $prefix = Join-Path $localPreClippyTmpDir "python_imports"; $localStaticPythonImportsReceiptPath = Join-Path $localPreClippyTmpDir "python-imports.json"
        $localPreClippyOrderedSteps.Add(@{ Name = "python import hygiene check"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 6; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-python-imports.py", "--receipt-path", $localStaticPythonImportsReceiptPath) })
    }
    if ($runCliMldsaCfg) {
        $prefix = Join-Path $localPreClippyTmpDir "cli_mldsa_cfg"; $localPreClippyOrderedSteps.Add(@{ Name = "CLI mldsa-context cfg guard"; Prefix = $prefix }); $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-cli-mldsa-cfg.py") })
        $prefix = Join-Path $localPreClippyTmpDir "internal_feature_forwarding"; $localPreClippyOrderedSteps.Add(@{ Name = "internal feature forwarding guard"; Prefix = $prefix }); $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-feature-parity.py", "--internal-forwarding-only") })
    }
    if ($runArchiveBinAllowlist) {
        $prefix = Join-Path $localPreClippyTmpDir "archive_bin_allowlist"; $localPreClippyOrderedSteps.Add(@{ Name = "archive binary allowlist"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-archive-bin-allowlist.py") })
    }
    if ($runTestTargetHygiene) {
        $prefix = Join-Path $localPreClippyTmpDir "test_target_hygiene"; $localPreClippyOrderedSteps.Add(@{ Name = "test-target hygiene guard"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-test-target-hygiene.py") })
    }
    if ($runFileSizeRatchet) {
        $prefix = Join-Path $localPreClippyTmpDir "file_size_ratchet"
        $localPreClippyOrderedSteps.Add(@{ Name = "file-size ratchet"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 3; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-file-size-ratchet.py") })
    }
    if ($runVisibilityRatchet) {
        $prefix = Join-Path $localPreClippyTmpDir "visibility_ratchet"
        $localPreClippyOrderedSteps.Add(@{ Name = "visibility ratchet"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 9; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-visibility-ratchet.py", "--check-slack") })
    }
    if ($runBuildFirewall) {
        $prefix = Join-Path $localPreClippyTmpDir "firewall"
        $localPreClippyOrderedSteps.Add(@{ Name = "locked dependency qualification and build firewall"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 1; Prefix = $prefix; Exe = $firewallExe; Args = @("--metadata-path", $localStaticMetadataPath, ".") })
    }
    if ($runFeatureParity) { $prefix = Join-Path $localPreClippyTmpDir "feature_parity"; $localPreClippyOrderedSteps.Add(@{ Name = "workspace feature parity"; Prefix = $prefix }); $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 8; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/check-feature-parity.py", "--metadata-path", $localStaticMetadataPath) }) }; if ($runThirdPartyNotice) { $prefix = Join-Path $localPreClippyTmpDir "third_party_notice"; $localPreClippyOrderedSteps.Add(@{ Name = "third-party NOTICE freshness"; Prefix = $prefix }); $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 2; Prefix = $prefix; Exe = $localPreClippyPython; Args = @("scripts/update-third-party-notice.py", "--check") }) }
    if ($runCargoDeny) {
        $prefix = Join-Path $localPreClippyTmpDir "deny"
        $localPreClippyOrderedSteps.Add(@{ Name = "cargo deny check"; Prefix = $prefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "deny"; Weight = 10; Prefix = $prefix; MetadataPath = $localStaticMetadataPath })
        $sidecarDenyPrefix = Join-Path $localPreClippyTmpDir "sidecar_deny"
        $localPreClippyOrderedSteps.Add(@{ Name = "sidecar cargo deny check"; Prefix = $sidecarDenyPrefix })
        $localPreClippyExecSpecs.Add(@{ Kind = "exec"; Weight = 9; Prefix = $sidecarDenyPrefix; Exe = $localPreClippyPython; Args = @("scripts/check-sidecar-deny.py", "--all") })
    }

    $env:PYTHONDONTWRITEBYTECODE = "1"
    $scheduledLocalPreClippySpecs = @($localPreClippyExecSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
    $localPreClippyJobs = [Math]::Max(1, [Math]::Min((Get-BoundedBgJobLimit), $scheduledLocalPreClippySpecs.Count))
    $localPreClippyPool = [runspacefactory]::CreateRunspacePool(1, $localPreClippyJobs)
    $localPreClippyPool.Open()
    $localPreClippyHandles = [System.Collections.Generic.List[object]]::new()
    foreach ($spec in $scheduledLocalPreClippySpecs) {
        $ps = [powershell]::Create()
        $ps.RunspacePool = $localPreClippyPool
        if ($spec.Kind -eq "deny") {
            $null = $ps.AddScript({
                param([string]$workRoot, [string]$prefix, [string]$metadataPath)
                $ErrorActionPreference = "Continue"
                $PSNativeCommandUseErrorActionPreference = $false
                Set-Location -LiteralPath $workRoot

                $logPath = "$prefix.log"
                $rcPath = "$prefix.rc"
                $rc = 0
                try {
                    $global:LASTEXITCODE = 0
                    & {
                        $denyArgs = @("--metadata-path", $metadataPath, "--locked", "--all-features", "check")
                        for ($attempt = 1; $attempt -le 3; $attempt++) {
                            cargo deny @denyArgs
                            $denyExit = $LASTEXITCODE
                            if ($denyExit -eq 0) { return }
                            if ($attempt -lt 3) {
                                $delay = 5 * $attempt
                                Write-Output "cargo deny check failed (attempt $attempt/3, exit $denyExit); retrying in $delay seconds..."
                                Start-Sleep -Seconds $delay
                            }
                        }
                    } *> $logPath
                    if ($null -ne $LASTEXITCODE) {
                        $rc = [int]$LASTEXITCODE
                    }
                } catch {
                    $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                    $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                }
                [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
            }).AddArgument($localWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.MetadataPath)
        } else {
            $null = $ps.AddScript({
                param([string]$workRoot, [string]$prefix, [string]$exe, [string[]]$cmdArgs)
                $ErrorActionPreference = "Continue"
                $PSNativeCommandUseErrorActionPreference = $false
                Set-Location -LiteralPath $workRoot

                $logPath = "$prefix.log"
                $rcPath = "$prefix.rc"
                $rc = 0
                try {
                    $global:LASTEXITCODE = 0
                    & $exe @cmdArgs *> $logPath
                    if ($null -ne $LASTEXITCODE) {
                        $rc = [int]$LASTEXITCODE
                    }
                } catch {
                    $_ | Out-String | Out-File -FilePath $logPath -Append -Encoding utf8
                    $rc = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
                }
                [IO.File]::WriteAllText($rcPath, "$rc", [Text.UTF8Encoding]::new($false))
            }).AddArgument($localWorkspaceRoot).AddArgument([string]$spec.Prefix).AddArgument([string]$spec.Exe).AddArgument([string[]]$spec.Args)
        }
        $localPreClippyHandles.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
    }
}

$localClippyExit = 0
if (Test-StepEnabled "ClippyDefault") {
    Record-CargoJsonUnits "cargo clippy" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked --workspace --lib --bins --tests --examples @featureArgs @clippyMessageFormatArgs -- -D warnings } } -NoExit
    if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
}
# Scope secondary feature passes to feature-affected targets: fault-injection
# (pqvcs-cli-wc/git/cli), --no-default-features (mldsa-context-gated crates
# pqvcs-kernel/sign/keystore; CLI crates enforced by check-cli-mldsa-cfg.py),
# and pqvcs-sign's opt-in https-transport feature.
if ($localClippyExit -eq 0 -and (Test-StepEnabled "ClippyFaultHostedClient")) {
    Record-CargoJsonUnits "cargo clippy (fault-injection)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection @clippyMessageFormatArgs -- -D warnings } } -NoExit
    if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
}
if ($localClippyExit -eq 0 -and (Test-StepEnabled "ClippyNoDefault")) {
    Record-CargoJsonUnits "cargo clippy (no default features)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked @interimClippy --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core @clippyMessageFormatArgs -- -D warnings } } -NoExit
    if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
    if ($localClippyExit -eq 0) {
        Record-CargoJsonUnits "cargo clippy (pqvcs-sign https-transport)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration @clippyMessageFormatArgs -- -D warnings } } -NoExit
        if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
    }
}
if ($localClippyExit -eq 0 -and (Test-StepEnabled "BuildFirewall")) {
    Record-CargoJsonUnits "cargo clippy (pqvcs-build-firewall provenance)" { Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs --locked -p pqvcs-build-firewall --all-targets --features provenance @clippyMessageFormatArgs -- -D warnings } } -NoExit
    if ($script:lastStepExitCode -ne 0) { $localClippyExit = $script:lastStepExitCode }
}

if ($hasLocalPreClippyBgSteps) {
    $localPreClippyPoolFailed = $false
    foreach ($entry in $localPreClippyHandles) {
        try {
            $null = $entry.PowerShell.EndInvoke($entry.Handle)
            if ($entry.PowerShell.HadErrors) {
                $localPreClippyPoolFailed = $true
                foreach ($err in $entry.PowerShell.Streams.Error) {
                    Write-Host $err -ForegroundColor Red
                }
            }
        } catch {
            $localPreClippyPoolFailed = $true
            Write-Host $_ -ForegroundColor Red
        }
    }
    Stop-RunspacePoolHandles $localPreClippyPool $localPreClippyHandles
    $localPreClippyHandles = $null
    $localPreClippyPool = $null

    $localPreClippyBgExit = 0
    foreach ($stepItem in $localPreClippyOrderedSteps) {
        $stepExit = Write-BgStepResult $stepItem.Name $stepItem.Prefix
        if ($stepExit -ne 0) {
            $localPreClippyBgExit = $stepExit
        }
    }
    if ($localClippyExit -ne 0) {
        exit $localClippyExit
    }
    if ($localPreClippyBgExit -ne 0) {
        exit $localPreClippyBgExit
    }
    if ($localPreClippyPoolFailed) {
        exit 1
    }
} elseif ($localClippyExit -ne 0) {
    exit $localClippyExit
}
}

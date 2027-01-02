# CI build, lane, shard, and local test flows dot-sourced by scripts/check.ps1.

function Resolve-CargoTargetDir {
    if ($env:CARGO_TARGET_DIR) {
        if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:CARGO_TARGET_DIR)) }
    } else { Join-Path (Get-Location).Path "target" }
}
function Invoke-BinaryConformanceSuites {
    $pythonCommand = Resolve-PythonCommand "the binary-dependent M8 conformance tests"
    $hadReplayBin = Test-Path Env:ORD_M8_REPLAY_BIN; $originalReplayBin = $env:ORD_M8_REPLAY_BIN
    try {
        if (-not $hadReplayBin -or [string]::IsNullOrEmpty($env:ORD_M8_REPLAY_BIN)) {
            $targetDir = Resolve-CargoTargetDir
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) { Record-CargoJsonUnits "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-cli --bin ord } } else { Step "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-cli --bin ord } }
            $ordExeName = if ($IsLinux -or $IsMacOS) { "ord" } else { "ord.exe" }
            $ordCandidate = Join-Path (Join-Path $targetDir "debug") $ordExeName
            if (-not (Test-Path -LiteralPath $ordCandidate -PathType Leaf)) { throw "Expected ord binary at $ordCandidate after cargo build -p pqvcs-cli --bin ord." }
            $env:ORD_M8_REPLAY_BIN = $ordCandidate
        }
        Step "conformance suites (docs/m8 binary)" { & $pythonCommand -m unittest docs/m8/test_qualification_cases.py }
    } finally { if ($hadReplayBin) { $env:ORD_M8_REPLAY_BIN = $originalReplayBin } else { Remove-Item Env:ORD_M8_REPLAY_BIN -ErrorAction SilentlyContinue } }
}
function Invoke-CheckCiModes {
$localBgTmpDir = $null; $localStaticSteps = [System.Collections.Generic.List[object]]::new(); $localStaticPythonPurpose = $null
if (Test-StepEnabled "WireTables") {
    $localStaticPythonPurpose = "the M4 and M7 wire table checks"
    $localStaticSteps.Add(@{ Name = "M4 wire table check"; Key = "wire_m4"; Weight = 1; Args = @("docs/m4/gen_wire_table.py", "--check") })
    $localStaticSteps.Add(@{ Name = "M7 wire table check"; Key = "wire_m7"; Weight = 1; Args = @("docs/m7/gen_wire_table.py", "--check") })
}
$hadPrimitiveBoundary = Test-Path Env:PQVCS_PRIMITIVE_BOUNDARY; $originalPrimitiveBoundary = $env:PQVCS_PRIMITIVE_BOUNDARY
$localPrimitiveBoundary = $null
if (Test-StepEnabled "ConformanceStatic") {
    if (-not $hadPrimitiveBoundary -or [string]::IsNullOrEmpty($env:PQVCS_PRIMITIVE_BOUNDARY)) {
        $boundaryTargetDir = Resolve-CargoTargetDir
        if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
            Record-CargoJsonUnits "cargo build (aws_lc_primitive_boundary)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-primitive-boundary --bin aws_lc_primitive_boundary }
        } else {
            Step "cargo build (aws_lc_primitive_boundary)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-primitive-boundary --bin aws_lc_primitive_boundary }
        }
        $boundaryExeName = if ($IsLinux -or $IsMacOS) { "aws_lc_primitive_boundary" } else { "aws_lc_primitive_boundary.exe" }
        $boundaryCandidate = Join-Path (Join-Path $boundaryTargetDir "debug") $boundaryExeName
        if (-not (Test-Path -LiteralPath $boundaryCandidate -PathType Leaf)) { throw "Expected aws_lc_primitive_boundary binary at $boundaryCandidate after cargo build -p pqvcs-primitive-boundary --bin aws_lc_primitive_boundary." }
        $boundaryEnvValue = $boundaryCandidate.Replace('\', '/')
        if ($boundaryEnvValue -match '\s') { $boundaryEnvValue = '"' + $boundaryEnvValue.Replace('"', '\"') + '"' }
        $localPrimitiveBoundary = $boundaryEnvValue
    }
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the docs/m4..m8 static conformance suites" }
    foreach ($suiteDir in @("docs/m4", "docs/m5", "docs/m6", "docs/m7")) {
        $suiteKey = "conformance_" + ($suiteDir -replace '[^A-Za-z0-9_]', '_')
        $localStaticSteps.Add(@{ Name = "conformance suites ($suiteDir)"; Key = $suiteKey; Weight = 3; Args = @("-m", "unittest", "discover", "-s", $suiteDir, "-p", "test_*.py") })
    }
    $m8StaticSuites = @(
        Get-ChildItem -LiteralPath "docs/m8" -File -Filter "test_*.py" |
            Where-Object { $_.Name -ne "test_qualification_cases.py" } |
            Sort-Object -Property Name |
            ForEach-Object { "docs/m8/$($_.Name)" }
    )
    if ($m8StaticSuites.Count -eq 0) {
        throw "No static conformance suites found in docs/m8."
    }
    $localStaticSteps.Add(@{ Name = "conformance suites (docs/m8 static)"; Key = "conformance_m8_static"; Weight = 4; Args = (@("-m", "unittest") + $m8StaticSuites) })
}
if (Test-StepEnabled "CliDocsCoverage") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the CLI user-guide documentation coverage check" }
    $localStaticSteps.Add(@{ Name = "CLI user-guide documentation coverage"; Key = "cli_docs"; Weight = 1; Args = @("scripts/check-cli-docs-coverage.py") })
}
if (Test-StepEnabled "M8Lab") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the M8 lab harness unit tests" }
    $localStaticSteps.Add(@{ Name = "M8 lab harness unit tests"; Key = "m8_lab"; Weight = 2; Args = @("-m", "unittest", "discover", "-s", "scripts/m8_lab", "-p", "test_*.py") })
}
if (Test-StepEnabled "M9Corpus") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the M9 corpus, schema and byte-identical tests" }
    $localStaticSteps.Add(@{ Name = "M9 corpus, schema and byte-identical tests"; Key = "m9_corpus"; Weight = 10; Args = @("-m", "unittest", "discover", "-s", "docs/m9", "-p", "test_*.py") })
}
if (Test-StepEnabled "SnapshotTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the automation and snapshot contract tests" }; $automationJobs = [string](Get-BoundedBgJobLimit)
    $localStaticSteps.Add(@{ Name = "automation and snapshot contract tests"; Key = "automation_tests"; Weight = 12; Args = @("scripts/automation/run_tests.py", "-j", $automationJobs) })
}
if (Test-StepEnabled "SnapshotDrift") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the context doc and snapshot drift check" }; $localStaticSteps.Add(@{ Name = "context doc and snapshot drift check"; Key = "snapshot_drift"; Weight = 1; Args = @("scripts/automation/stitch_snapshot.py", "check") })
}
if (Test-StepEnabled "ArtifactSchemas") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the artifact JSON Schema validation tests" }; $localStaticSteps.Add(@{ Name = "artifact JSON Schema validation"; Key = "artifact_schemas"; Weight = 6; Args = @("-m", "unittest", "scripts/test_artifact_schemas.py", "scripts/test_artifact_schemas_batch.py") })
}
if (Test-StepEnabled "CheckFmtTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the parallel rustfmt helper unit tests" }; $localStaticSteps.Add(@{ Name = "parallel rustfmt helper unit tests"; Key = "check_fmt_tests"; Weight = 8; Args = @("-m", "unittest", "scripts/test_check_fmt.py") })
}
if (Test-StepEnabled "StaticGuardTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the static guardrail unit tests" }; $localStaticSteps.Add(@{ Name = "static guardrail unit tests"; Key = "static_guard_tests"; Weight = 8; Args = @("-m", "unittest", "scripts/test_check_python_imports.py", "scripts/test_check_wildcard_reexports.py", "scripts/test_check_feature_parity.py", "scripts/test_check_test_target_hygiene.py", "scripts/test_audit_root_split_tree.py") })
}
if (Test-StepEnabled "DocHonesty") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the documentation honesty checks" }; $localStaticSteps.Add(@{ Name = "documentation honesty check"; Key = "doc_honesty"; Weight = 1; Args = @("-m", "unittest", "discover", "-s", "scripts", "-p", "test_doc_honesty.py") })
}
if (Test-StepEnabled "CliContractAudit") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the CLI contract audit" }
    $localStaticSteps.Add(@{ Name = "CLI contract audit"; Key = "cli_contract_audit"; Weight = 1; Args = @("scripts/cli_contract_audit.py") })
}
if (Test-StepEnabled "PrototypeAudit") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype suite audit" }
    $localStaticSteps.Add(@{ Name = "prototype suite audit"; Key = "prototype_audit"; Weight = 1; Args = @("docs/prototypes/prototype_audit.py", "--json") })
}
if (Test-StepEnabled "PrototypeAuditTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype audit unit tests" }
    $localStaticSteps.Add(@{ Name = "prototype audit unit tests"; Key = "prototype_audit_tests"; Weight = 6; Args = @("-m", "unittest", "docs/prototypes/test_prototype_audit.py") })
}
if (Test-StepEnabled "PrototypeCssAuditTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype CSS audit unit tests" }
    $localStaticSteps.Add(@{ Name = "prototype CSS audit unit tests"; Key = "prototype_css_audit_tests"; Weight = 8; Args = @("-m", "unittest", "docs/prototypes/test_prototype_css_audit.py") })
}
if (Test-StepEnabled "PrototypeJsonEnvelopeAuditTests") {
    if (-not $localStaticPythonPurpose) { $localStaticPythonPurpose = "the prototype JSON envelope audit unit tests" }
    $localStaticSteps.Add(@{ Name = "prototype JSON envelope audit unit tests"; Key = "prototype_json_envelope_audit_tests"; Weight = 2; Args = @("-m", "unittest", "docs/prototypes/test_prototype_json_envelope_audit.py") })
}
if ($localStaticSteps.Count -gt 0) {
    $pythonCommand = Resolve-PythonCommand $localStaticPythonPurpose
    $localBgTmpBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
    $localBgTmpDir = Join-Path $localBgTmpBase ("ord-local-static-{0}" -f [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $localBgTmpDir | Out-Null
    try {
        $orderedSpecs = @(
            foreach ($item in $localStaticSteps) {
                @{
                    Name = $item.Name
                    Prefix = (Join-Path $localBgTmpDir $item.Key)
                    Weight = $item.Weight
                    Exe = $pythonCommand
                    Args = $item.Args
                }
            }
        )
        $scheduledSpecs = @($orderedSpecs | Sort-Object -Property @{ Expression = { $_.Weight }; Descending = $true })
        if ($localStaticMetadataPath -and (Test-Path -LiteralPath $localStaticMetadataPath -PathType Leaf)) {
            $env:ORD_CARGO_METADATA_PATH = $localStaticMetadataPath
        }
        if ($localStaticFmtReceiptPath -and (Test-Path -LiteralPath $localStaticFmtReceiptPath -PathType Leaf)) { $env:ORD_FMT_PARITY_RECEIPT = $localStaticFmtReceiptPath; Remove-Item Env:ORD_FMT_PARITY_RC_PATH -ErrorAction SilentlyContinue }
        if ($localStaticWildcardReceiptPath -and (Test-Path -LiteralPath $localStaticWildcardReceiptPath -PathType Leaf)) { $env:ORD_WILDCARD_REEXPORTS_RECEIPT = $localStaticWildcardReceiptPath; Remove-Item Env:ORD_WILDCARD_REEXPORTS_RC_PATH -ErrorAction SilentlyContinue }
        if ($localStaticPythonImportsReceiptPath -and (Test-Path -LiteralPath $localStaticPythonImportsReceiptPath -PathType Leaf)) { $env:ORD_PYTHON_IMPORTS_RECEIPT = $localStaticPythonImportsReceiptPath; Remove-Item Env:ORD_PYTHON_IMPORTS_RC_PATH -ErrorAction SilentlyContinue }
        $env:PYTHONDONTWRITEBYTECODE = "1"
        if ($localPrimitiveBoundary) { $env:PQVCS_PRIMITIVE_BOUNDARY = $localPrimitiveBoundary }
        Invoke-ParallelBgSteps (Get-Location).Path $scheduledSpecs (Get-BoundedBgJobLimit)
        $localStaticExit = 0
        foreach ($spec in $orderedSpecs) {
            $stepExit = Write-BgStepResult $spec.Name $spec.Prefix
            if ($stepExit -ne 0) { $localStaticExit = $stepExit }
        }
        if ($localStaticExit -ne 0) { exit $localStaticExit }
    } finally {
        if ($localPrimitiveBoundary) { if ($hadPrimitiveBoundary) { $env:PQVCS_PRIMITIVE_BOUNDARY = $originalPrimitiveBoundary } else { Remove-Item Env:PQVCS_PRIMITIVE_BOUNDARY -ErrorAction SilentlyContinue } }
        if ($localBgTmpDir) {
            Remove-Item -LiteralPath $localBgTmpDir -Recurse -Force -ErrorAction SilentlyContinue
            $localBgTmpDir = $null
        }
    }
}
# The interim build reruns only the tests whose behavior depends on the active
# signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
# module named `backend_tests` (unit tests) or `backend_*` (modules of
# tests/integration/main.rs). Both runners match `backend_` anywhere in the
# test's path.
$hasNextest = [bool](Get-Command cargo-nextest -ErrorAction SilentlyContinue)
if (($CiShard -ne 0 -or $CiBuild -or $CiPrCore -or $CiLane -ne "") -and -not $hasNextest) {
    throw "cargo-nextest is required for Windows CI build, PR core, lane, and shard execution."
}

if ($CiBuild) {
    if ($ArchiveFile -ne "") {
        $archiveParent = Split-Path -Parent $ArchiveFile
        if ($archiveParent -and -not (Test-Path -LiteralPath $archiveParent)) { New-Item -ItemType Directory -Force -Path $archiveParent | Out-Null }
    }
    function Invoke-NextestArchive([string]$name, [string[]]$archiveArgs) {
        if ([string]::IsNullOrEmpty($ActiveUnitsFile)) { Step $name { cargo nextest archive @archiveArgs }; return }
        $p = Split-Path -Parent $ActiveUnitsFile; if ($p -and -not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }; $w = if ($IsLinux -or $IsMacOS) { Join-Path (Get-Location).Path "scripts/cargo-tee-active-units.sh" } else { Join-Path (Get-Location).Path "scripts\cargo-tee-active-units.cmd" }; $py = if ($IsLinux -or $IsMacOS) { "" } else { Resolve-PythonCommand "Cargo active-unit tee wrapper" }; $realCargo = if ($env:ORD_REAL_CARGO) { $env:ORD_REAL_CARGO } elseif ($env:CARGO -and $env:CARGO -ne $w) { $env:CARGO } else { (Get-Command cargo -ErrorAction Stop).Source }
        $orig = @{ CARGO = $env:CARGO; ORD_REAL_CARGO = $env:ORD_REAL_CARGO; ORD_ACTIVE_UNITS_FILE = $env:ORD_ACTIVE_UNITS_FILE; ORD_TEE_PYTHON = $env:ORD_TEE_PYTHON }; $had = @{}; foreach ($k in @($orig.Keys)) { $had[$k] = Test-Path "Env:$k" }; $preLen = if (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf) { (Get-Item -LiteralPath $ActiveUnitsFile).Length } else { 0 }
        try { $env:CARGO = $w; $env:ORD_REAL_CARGO = $realCargo; $env:ORD_ACTIVE_UNITS_FILE = $ActiveUnitsFile; if ($py) { $env:ORD_TEE_PYTHON = $py }; Step $name { cargo-nextest nextest archive @archiveArgs } } finally { foreach ($k in @($orig.Keys)) { if ($had[$k]) { Set-Item "Env:$k" $orig[$k] } else { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } } }
        # Fail-safe: the tee wrapper only records units when nextest routes its build
        # through $env:CARGO and emits JSON on stdout. If it did not, no units land in
        # $ActiveUnitsFile and the prune step would fail closed for lack of a units file,
        # so record them from an explicit `cargo test --no-run` JSON stream instead.
        if (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf) -or (Get-Item -LiteralPath $ActiveUnitsFile).Length -le $preLen) {
            $recordArgs = @()
            for ($i = 0; $i -lt $archiveArgs.Count; $i++) {
                if ($archiveArgs[$i] -in @("--archive-file", "--zstd-level", "--archive-format", "--workspace-remap")) { $i++; continue }
                $recordArgs += $archiveArgs[$i]
            }
            Record-CargoJsonUnits "record active Cargo units ($name)" { cargo test @recordArgs --no-run --message-format=json-render-diagnostics }
        }
    }
    function Invoke-NextestBinariesMetadata([string]$name, [string[]]$listArgs, [string]$outputPath) {
        $outParent = Split-Path -Parent $outputPath; if ($outParent -and -not (Test-Path -LiteralPath $outParent)) { New-Item -ItemType Directory -Force -Path $outParent | Out-Null }
        $fullArgs = @("nextest", "list", "--list-type", "binaries-only", "--message-format", "json") + $listArgs
        if ([string]::IsNullOrEmpty($ActiveUnitsFile)) {
            Step $name { $out = (cargo-nextest @fullArgs | Out-String); if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $outputPath $out } }
            return
        }
        $p = Split-Path -Parent $ActiveUnitsFile; if ($p -and -not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }; $w = if ($IsLinux -or $IsMacOS) { Join-Path (Get-Location).Path "scripts/cargo-tee-active-units.sh" } else { Join-Path (Get-Location).Path "scripts\cargo-tee-active-units.cmd" }; $py = if ($IsLinux -or $IsMacOS) { "" } else { Resolve-PythonCommand "Cargo active-unit tee wrapper" }; $realCargo = if ($env:ORD_REAL_CARGO) { $env:ORD_REAL_CARGO } elseif ($env:CARGO -and $env:CARGO -ne $w) { $env:CARGO } else { (Get-Command cargo -ErrorAction Stop).Source }
        $orig = @{ CARGO = $env:CARGO; ORD_REAL_CARGO = $env:ORD_REAL_CARGO; ORD_ACTIVE_UNITS_FILE = $env:ORD_ACTIVE_UNITS_FILE; ORD_TEE_PYTHON = $env:ORD_TEE_PYTHON }; $had = @{}; foreach ($k in @($orig.Keys)) { $had[$k] = Test-Path "Env:$k" }; $preLen = if (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf) { (Get-Item -LiteralPath $ActiveUnitsFile).Length } else { 0 }
        try { $env:CARGO = $w; $env:ORD_REAL_CARGO = $realCargo; $env:ORD_ACTIVE_UNITS_FILE = $ActiveUnitsFile; if ($py) { $env:ORD_TEE_PYTHON = $py }; Step $name { $out = (cargo-nextest @fullArgs | Out-String); if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $outputPath $out } } } finally { foreach ($k in @($orig.Keys)) { if ($had[$k]) { Set-Item "Env:$k" $orig[$k] } else { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } } }
        if (-not (Test-Path -LiteralPath $ActiveUnitsFile -PathType Leaf) -or (Get-Item -LiteralPath $ActiveUnitsFile).Length -le $preLen) {
            Record-CargoJsonUnits "record active Cargo units ($name)" { cargo test @listArgs --no-run --message-format=json-render-diagnostics }
        }
    }
    function Write-WindowsShardPlanJson([string]$testListPath, [string]$planOutputPath, [int]$shardCount, [bool]$includeE5) {
        Step "compute Windows weighted shard plan ($shardCount shards)" {
            $planListJson = [IO.File]::ReadAllText($testListPath)
            $planPart = Resolve-WindowsShardPartition -listJson $planListJson -shard 1 -shardCount $shardCount -workspaceRoot (Get-Location).Path -runnerThreads (Resolve-WindowsShardRunnerThreads)
            $shardsMap = [ordered]@{}
            for ($s = 1; $s -le $shardCount; $s++) {
                $binSet = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
                $pkgSet = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
                foreach ($t in $planPart.AllShardBuckets[$s]) { [void]$binSet.Add([string]$t.BinaryId); [void]$pkgSet.Add($(if ($t.PackageName) { [string]$t.PackageName } else { ([string]$t.BinaryId).Split("::")[0] })) }
                $shardsMap["$s"] = [ordered]@{ binary_ids = @($binSet); packages = @($pkgSet); test_count = $planPart.AllShardBuckets[$s].Count }
            }
            $planObj = [ordered]@{ schema_version = 1; platform = "windows"; shard_count = $shardCount; shards = $shardsMap }
            if ($includeE5) {
                $e5PkgNames = @($e5Packages | Where-Object { $_ -ne "-p" })
                $planObj["extra_archives"] = [ordered]@{ e5 = [ordered]@{ output_filename = "windows-e5-nextest-archive.tar.zst"; binary_ids = @(); packages = $e5PkgNames; packages_match = $e5PkgNames; extra_bins = @("ord") } }
            }
            Write-TextUtf8NoBom $planOutputPath (($planObj | ConvertTo-Json -Depth 6) + "`n")
        }
    }
    $nextestZstdLevelRaw = if ([string]::IsNullOrWhiteSpace($env:ORD_NEXTEST_ZSTD_LEVEL)) { "1" } else { $env:ORD_NEXTEST_ZSTD_LEVEL.Trim() }
    $nextestZstdLevelInt = 0
    if (-not [int]::TryParse($nextestZstdLevelRaw, [ref]$nextestZstdLevelInt) -or $nextestZstdLevelInt -lt 1 -or $nextestZstdLevelInt -gt 19) { throw "ORD_NEXTEST_ZSTD_LEVEL must be an integer between 1 and 19, got: '$nextestZstdLevelRaw'" }
    $nextestZstdLevel = "$nextestZstdLevelInt"
    if ($CiLane -eq "FaultTests") {
        Invoke-NextestArchive "cargo nextest archive (fault injection)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + @("-p", "pqvcs-cli", "--features", "fault-injection", "--test", "fault_integration"))
    } elseif ($CiLane -eq "NoDefaultTests") {
        $noDefaultLibArchiveFile = Get-NoDefaultLibArchivePath $ArchiveFile
        Invoke-NextestArchive "cargo nextest archive (no default features, lib)" (@("--archive-file", $noDefaultLibArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $interimLib + @("--lib"))
        Invoke-NextestArchive "cargo nextest archive (no default features, integration)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $interimTests + @("--test", "integration", "--test", "unit_backend", "--test", "backend_integration"))
    } elseif ($CiLane -eq "E5") {
        Invoke-NextestArchive "cargo nextest archive (Windows E5)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $e5Packages + @("--tests") + $featureArgs)
        if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) { Record-CargoJsonUnits "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter } } else { Step "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked -p pqvcs-e5-test-adapter } }
    } elseif ($CiPrCore) {
        $prCoreTargetArgs = @("--tests")
        $activePrCoreBuildPackages = @($activePrCorePackages)
        if ($ScopePrCorePackages.Trim() -ne "all") {
            $pythonCommand = Resolve-PythonCommand "PR-core allowlist provider package resolution"
            $providerLines = @(& $pythonCommand scripts/check-archive-bin-allowlist.py --print-provider-packages @activePrCorePackages)
            if ($LASTEXITCODE -ne 0) { throw "check-archive-bin-allowlist.py --print-provider-packages failed with exit code $LASTEXITCODE." }
            $seenBuildPkgs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($tok in $activePrCoreBuildPackages) { if ($tok -ne "-p") { [void]$seenBuildPkgs.Add($tok) } }
            foreach ($line in $providerLines) {
                $prov = $line.Trim()
                if ($prov -ne "" -and $seenBuildPkgs.Add($prov)) {
                    $activePrCoreBuildPackages += @("-p", $prov)
                }
            }
        }
        if ($BinariesMetadataJson -ne "") {
            Invoke-NextestBinariesMetadata "cargo nextest list (Windows PR core binaries metadata)" (@("--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs) $BinariesMetadataJson
            $metaParent = Split-Path -Parent $CargoMetadataJson; if ($metaParent -and -not (Test-Path -LiteralPath $metaParent)) { New-Item -ItemType Directory -Force -Path $metaParent | Out-Null }
            Step "cargo metadata (Windows PR core direct packaging)" { $metaOut = (cargo metadata --format-version 1 --locked | Out-String); if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $CargoMetadataJson $metaOut } }
            if ($activePrCorePackages -contains "pqvcs-cli") {
                $ordExeName = if ($IsLinux -or $IsMacOS) { "ord" } else { "ord.exe" }
                $ordCandidate = Join-Path (Join-Path (Resolve-CargoTargetDir) "debug") $ordExeName
                if (-not (Test-Path -LiteralPath $ordCandidate -PathType Leaf)) {
                    if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                        Record-CargoJsonUnits "cargo build (pqvcs-cli ord)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-cli --bin ord }
                    } else {
                        Step "cargo build (pqvcs-cli ord)" { cargo build @cargoWrapperArgs --locked -p pqvcs-cli --bin ord }
                    }
                }
            }
        } else {
            Invoke-NextestArchive "cargo nextest archive (Windows PR core crates)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs)
        }
        if ($TestListJson -ne "") {
            Step "cargo nextest list (precomputed Windows PR core list)" {
                $listOut = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs @activePrCorePackages @prCoreTargetArgs @featureArgs -E "not test(/prop_/)" --message-format json | Out-String)
                if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $TestListJson $listOut }
            }
            if ($ShardPlanJson -ne "") {
                Write-WindowsShardPlanJson $TestListJson $ShardPlanJson $CiShardCount $false
            }
        }
    } else {
        $archiveTargetArgs = @("--tests")
        if ($BinariesMetadataJson -ne "") {
            Invoke-NextestBinariesMetadata "cargo nextest list (binaries metadata)" (@("--locked") + $cargoWrapperArgs + @("--workspace") + $ciArchiveExcludeArgs + $archiveTargetArgs + $featureArgs) $BinariesMetadataJson
            $metaParent = Split-Path -Parent $CargoMetadataJson; if ($metaParent -and -not (Test-Path -LiteralPath $metaParent)) { New-Item -ItemType Directory -Force -Path $metaParent | Out-Null }
            Step "cargo metadata (direct packaging)" { $metaOut = (cargo metadata --format-version 1 --locked | Out-String); if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $CargoMetadataJson $metaOut } }
        } else {
            Invoke-NextestArchive "cargo nextest archive" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + @("--workspace") + $ciArchiveExcludeArgs + $archiveTargetArgs + $featureArgs)
        }
        if ($TestListJson -ne "") {
            Step "cargo nextest list (precomputed windows shard list)" {
                $listOut = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace @e5ExcludeArgs @archiveTargetArgs @featureArgs --message-format json | Out-String)
                if ($LASTEXITCODE -eq 0) { Write-TextUtf8NoBom $TestListJson $listOut }
            }
            if ($ShardPlanJson -ne "") {
                Write-WindowsShardPlanJson $TestListJson $ShardPlanJson $CiShardCount ($ScopeE5 -ne "false")
            }
        }
        if ($FirewallGraphJson -ne "") {
            $pythonCommand = Resolve-PythonCommand "precomputed firewall graph generation"; $genArgs = @("scripts/generate-firewall-graph.py", "--output", $FirewallGraphJson)
            foreach ($wrapperArg in $cargoWrapperArgs) { $genArgs += "--cargo-arg=$wrapperArg" }
            Step "generate precomputed firewall graph" { & $pythonCommand @genArgs }
        }
        if ($ScopeE5 -ne "false") {
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter }
            } else { Step "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked -p pqvcs-e5-test-adapter } }
        } else {
            Write-Host "==> cargo build (pqvcs-e5-test-adapter) (skipped; outside E5 scope)" -ForegroundColor Cyan
        }
    }
} elseif ($CiStatic) {
    # Static checks have already run above; doctests run via -CiDoctests when scoped.
    if (Test-StepEnabled "AdapterTests") {
        Invoke-AdapterLibTests
    }
} elseif ($CiDoctests) {
    if (Test-StepEnabled "DocTests") {
        Step "cargo test --doc" { Invoke-DocTests }
    }
} elseif ($CiPrCore) {
    $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
    $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
    $prCorePartitionArgs = @(); $prCoreShardSuffix = ""
    if ($CiShard -ne 0) { $prCorePartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}"); $prCoreShardSuffix = " (shard ${CiShard}/${CiShardCount})" }
    try {
        if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
        if ($ArchiveFile -ne "" -and $CiShard -ne 0) {
            Invoke-WeightedArchiveShard -WorkPrefix "nextest-pr-core-extract-" -ConfigName "nextest-pr-core-shard.toml" -LogLabel "PR core shard" -StepLabel "cargo nextest run (archive, Windows PR core crates)$prCoreShardSuffix" -ListFailLabel "cargo nextest list (archive, Windows PR core crates)$prCoreShardSuffix" -ListFilterArgs @("-E", "not test(/prop_/)")
        } elseif ($ArchiveFile -ne "") {
            if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) { throw "Nextest archive not found: $ArchiveFile" }
            $workspaceRoot = (Get-Location).Path
            Step-TestRun "cargo nextest run (archive, Windows PR core crates)$prCoreShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot @nextestProfileArgs @prCorePartitionArgs -E "not test(/prop_/)" }
        } else {
            Step-TestRun "cargo nextest run (Windows PR core crates)$prCoreShardSuffix" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @prCorePartitionArgs @activePrCorePackages @featureArgs -E "not test(/prop_/)" }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) { Record-CargoJsonUnits "record active Cargo units (Windows PR core crates)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @activePrCorePackages @featureArgs } }
        }
    } finally {
        if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
    }
} elseif ($CiLane -ne "") {
    if (Test-StepEnabled "E5") {
        function Invoke-E5TestAdapter([string[]]$AdapterArgs) {
            if (-not [string]::IsNullOrEmpty($env:PQVCS_E5_TEST_ADAPTER_BIN)) {
                if (-not (Test-Path -LiteralPath $env:PQVCS_E5_TEST_ADAPTER_BIN -PathType Leaf)) { throw "PQVCS_E5_TEST_ADAPTER_BIN not found: $($env:PQVCS_E5_TEST_ADAPTER_BIN)" }
                & $env:PQVCS_E5_TEST_ADAPTER_BIN @AdapterArgs
            } else { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @AdapterArgs }
        }
        $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
        $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
        $e5AdapterArgs = @() + $nextestProfileArgs
        if ($featureArgs.Count -eq 0) { $e5AdapterArgs += "--e5-only" }
        try {
            if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
            if ($ArchiveFile -ne "") {
                if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) { throw "Nextest archive not found: $ArchiveFile" }
                $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }; $e5ExtractDir = Join-Path $extractBase ("nextest-extract-" + [Guid]::NewGuid().ToString("N")); New-Item -ItemType Directory -Force -Path $e5ExtractDir | Out-Null
                try {
                    Step "E5 qualified-test execution comparison" { Invoke-E5TestAdapter ($e5AdapterArgs + @("--archive-file", $ArchiveFile, "--extract-to", $e5ExtractDir)) }
                    if (Test-StepEnabled "ConformanceBinary") {
                        $hadReplayBin = Test-Path Env:ORD_M8_REPLAY_BIN; $originalReplayBin = $env:ORD_M8_REPLAY_BIN
                        try {
                            if (-not $hadReplayBin -or [string]::IsNullOrEmpty($env:ORD_M8_REPLAY_BIN)) { $ordExeName = if ($IsLinux -or $IsMacOS) { "ord" } else { "ord.exe" }; $extractedOrdBin = Join-Path (Join-Path (Join-Path $e5ExtractDir "target") "debug") $ordExeName; if (Test-Path -LiteralPath $extractedOrdBin -PathType Leaf) { $env:ORD_M8_REPLAY_BIN = $extractedOrdBin } }
                            Invoke-BinaryConformanceSuites
                        } finally { if ($hadReplayBin) { $env:ORD_M8_REPLAY_BIN = $originalReplayBin } else { Remove-Item Env:ORD_M8_REPLAY_BIN -ErrorAction SilentlyContinue } }
                    }
                } finally { Remove-Item -LiteralPath $e5ExtractDir -Recurse -Force -ErrorAction SilentlyContinue }
            } else {
                Step "E5 qualified-test execution comparison" { Invoke-E5TestAdapter ($e5AdapterArgs + $cargoWrapperArgs + $featureArgs) }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                    if ([string]::IsNullOrEmpty($env:PQVCS_E5_TEST_ADAPTER_BIN)) { Record-CargoJsonUnits "record active Cargo units (E5 adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter } }
                    Record-CargoJsonUnits "record active Cargo units (E5)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @e5Packages @featureArgs }
                }
                if (Test-StepEnabled "ConformanceBinary") { Invoke-BinaryConformanceSuites }
            }
        } finally {
            if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
        }
    } elseif (Test-StepEnabled "ConformanceBinary") { Invoke-BinaryConformanceSuites }
    if (Test-StepEnabled "NoDefaultTests") {
        $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
        $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
        $noDefaultPartitionArgs = @(); if ($CiShard -ne 0) { $noDefaultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}") }
        try {
            if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
            if ($ArchiveFile -ne "" -and $CiShard -ne 0) {
                $noDefaultLibArchiveFile = Get-NoDefaultLibArchivePath $ArchiveFile; $noDefaultLibJunitOutput = Get-NoDefaultLibJunitPath $JunitOutput; foreach ($archivePath in @($noDefaultLibArchiveFile, $ArchiveFile)) { if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw "Nextest archive not found: $archivePath" } }
                Invoke-WeightedArchiveShard -WorkPrefix "nextest-no-default-lib-extract-" -ConfigName "nextest-no-default-lib-shard.toml" -LogLabel "NoDefaultTests lib shard" -StepLabel "cargo nextest run (archive, no default features, lib backend_ tests)$nextestShardSuffix" -ListFailLabel "cargo nextest list (archive, no default features, lib backend_ tests)$nextestShardSuffix" -ListFilterArgs @("-E", "test(backend_)") -ArchiveFile $noDefaultLibArchiveFile -JunitOutput $noDefaultLibJunitOutput
                Invoke-WeightedArchiveShard -WorkPrefix "nextest-no-default-int-extract-" -ConfigName "nextest-no-default-int-shard.toml" -LogLabel "NoDefaultTests integration shard" -StepLabel "cargo nextest run (archive, no default features, integration backend_ tests)$nextestShardSuffix" -ListFailLabel "cargo nextest list (archive, no default features, integration backend_ tests)$nextestShardSuffix" -ListFilterArgs @("-E", "test(backend_)") -ArchiveFile $ArchiveFile -JunitOutput $JunitOutput
            } else {
                Step-TestRun "cargo nextest run (no default features, lib backend_ tests)$nextestShardSuffix" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @noDefaultPartitionArgs @interimLib --lib -E 'test(backend_)' }
                Step-TestRun "cargo nextest run (no default features, integration backend_ tests)$nextestShardSuffix" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @noDefaultPartitionArgs @interimTests --test integration --test unit_backend --test backend_integration -E 'test(backend_)' }
                if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) { Record-CargoJsonUnits "record active Cargo units (no default features, lib)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @interimLib --lib }; Record-CargoJsonUnits "record active Cargo units (no default features, integration)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json @interimTests --test integration --test unit_backend --test backend_integration } }
            }
        } finally {
            if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
        }
    }
    if (Test-StepEnabled "FaultTests") {
        $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
        $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
        $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
        $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
        $faultTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "2" -CurrentValue $originalOrdTestWorkers
        $faultPartitionArgs = @()
        if ($CiShard -ne 0) {
            $faultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")
        }
        if ($ArchiveFile -ne "") {
            if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) { throw "Nextest archive not found: $ArchiveFile" }
            $workspaceRoot = (Get-Location).Path
            try {
                Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
                $env:ORD_TEST_WORKERS = $faultTestWorkers
                Step-TestRun "cargo nextest run (archive, checkout, bridge and export fault injection)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot --profile ci-fault @faultPartitionArgs -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
            } finally {
                if ($hadOrdTestWorkers) {
                    $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                } else {
                    Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                }
                if ($hadOrdTestNoFsync) {
                    $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync
                } else {
                    Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
                }
            }
        } else {
            try {
                Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
                $env:ORD_TEST_WORKERS = $faultTestWorkers
                Step-TestRun "cargo nextest run (checkout, bridge and export fault injection)$nextestShardSuffix" { cargo nextest run --locked --profile ci-fault @cargoWrapperArgs @faultPartitionArgs -p pqvcs-cli --features fault-injection --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)' }
            } finally {
                if ($hadOrdTestWorkers) {
                    $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
                } else {
                    Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
                }
                if ($hadOrdTestNoFsync) {
                    $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync
                } else {
                    Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
                }
            }
            if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
                Record-CargoJsonUnits "record active Cargo units (fault injection)" { cargo test @cargoWrapperArgs --locked --no-run --message-format=json -p pqvcs-cli --features fault-injection --test fault_integration }
            }
        }
    }
} elseif ($CiShard -ne 0) {
    $hadOrdTestWorkers = Test-Path Env:ORD_TEST_WORKERS
    $originalOrdTestWorkers = $env:ORD_TEST_WORKERS
    $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
    $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
    $shardTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "1" -CurrentValue $originalOrdTestWorkers
    $workspaceRoot = (Get-Location).Path
    $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
    if ($ArchiveFile -ne "") {
        if ($CiShardCount -eq 8) {
            try {
                if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
                Invoke-WeightedArchiveShard `
                    -WorkPrefix "nextest-extract-" -ConfigName "nextest-shard.toml" `
                    -LogLabel "shard" -StepLabel "cargo nextest run (archive)$nextestShardSuffix" `
                    -ListFailLabel "cargo nextest list (archive)$nextestShardSuffix" `
                    -CheckPreflight -OrdTestWorkers $shardTestWorkers
            } finally {
                if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
            }
        } else {
            if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) { throw "Nextest archive not found: $ArchiveFile" }
            $shardWorkDir = Join-Path $extractBase ("nextest-extract-" + [Guid]::NewGuid().ToString("N"))
            $extractDir = Join-Path $shardWorkDir "extracted"
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            try {
                try {
                    if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
                    $env:ORD_TEST_WORKERS = $shardTestWorkers
                    Step-TestRun "cargo nextest run (archive)$nextestShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard @nextestShardPartitionArgs }
                } finally {
                    if ($hadOrdTestWorkers) { $env:ORD_TEST_WORKERS = $originalOrdTestWorkers } else { Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue }
                    if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
                }
            } finally {
                Copy-ShardJunitOutput @(
                    (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard") "junit.xml"),
                    (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard") "junit.xml")
                )
                Remove-Item -LiteralPath $shardWorkDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        $shardConfigDir = $null
        try {
            if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
            if ($CiShardCount -eq 8) {
                $shardConfigDir = Join-Path $extractBase ("nextest-shard-config-" + [Guid]::NewGuid().ToString("N"))
                New-Item -ItemType Directory -Force -Path $shardConfigDir | Out-Null
                if ($TestListJson -ne "") {
                    if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) {
                        throw "Precomputed nextest list not found: $TestListJson"
                    }
                    $listJson = [IO.File]::ReadAllText($TestListJson)
                } else {
                    $listJson = (cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs --message-format json | Out-String)
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "FAILED: cargo nextest list$nextestShardSuffix" -ForegroundColor Red
                        exit $LASTEXITCODE
                    }
                }
                $shardRunnerThreads = Resolve-WindowsShardRunnerThreads
                $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads
                $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
                $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
                Write-Host "==> shard $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
                $shardConfigPath = Join-Path $shardConfigDir "nextest-shard.toml"
                New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
                $env:ORD_TEST_WORKERS = $shardTestWorkers
                Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --config-file $shardConfigPath --profile ci-windows-shard-combined @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs }
            } else {
                $env:ORD_TEST_WORKERS = $shardTestWorkers
                Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked --profile ci-windows-shard @cargoWrapperArgs @nextestShardPartitionArgs --workspace @e5ExcludeArgs @featureArgs }
            }
        } finally {
            if ($JunitOutput -ne "") {
                $junitTargetBase = if ($env:CARGO_TARGET_DIR) {
                    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { [IO.Path]::GetFullPath((Join-Path $workspaceRoot $env:CARGO_TARGET_DIR)) }
                } else { Join-Path $workspaceRoot "target" }
                Copy-ShardJunitOutput @(
                    (Join-Path (Join-Path (Join-Path $junitTargetBase "nextest") "ci-windows-shard-combined") "junit.xml"),
                    (Join-Path (Join-Path (Join-Path $junitTargetBase "nextest") "ci-windows-shard") "junit.xml")
                )
            }
            if ($hadOrdTestWorkers) {
                $env:ORD_TEST_WORKERS = $originalOrdTestWorkers
            } else {
                Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue
            }
            if ($hadOrdTestNoFsync) {
                $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync
            } else {
                Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
            }
            if ($shardConfigDir) {
                Remove-Item -LiteralPath $shardConfigDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($env:EVIDENCE_GATE_ARTIFACTS -and (Test-StepEnabled "EvidenceGate")) {
        Step "evidence-only gate artifact validation" { ./scripts/evidence-gate.ps1 -ArtifactDir $env:EVIDENCE_GATE_ARTIFACTS }
    }
} elseif ($hasNextest) {
    $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
    $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
    try {
        if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
        # Extra caller-selected features are outside the canonical qualification
        # matrix. Quick mode also keeps a direct workspace lane because Quick
        # skips the feature-qualification adapter below.
        if ($Quick -or $featureArgs.Count -gt 0) {
            $e5ExcludeArgs = @(
                "--exclude", "pqvcs-server-admission",
                "--exclude", "pqvcs-server-concealment",
                "--exclude", "pqvcs-server-foundation",
                "--exclude", "pqvcs-server-governance",
                "--exclude", "pqvcs-server-hosted", "--exclude", "pqvcs-server-hosted-lifecycle", "--exclude", "pqvcs-server-hosted-ops", "--exclude", "pqvcs-server-hosted-runtime",
                "--exclude", "pqvcs-server-identity",
                "--exclude", "pqvcs-server-ops", "--exclude", "pqvcs-server-ops-core", "--exclude", "pqvcs-server-ops-workflows",
                "--exclude", "pqvcs-server-proofs", "--exclude", "pqvcs-server-proofs-aux", "--exclude", "pqvcs-server-proofs-change", "--exclude", "pqvcs-server-proofs-core", "--exclude", "pqvcs-server-proofs-custody", "--exclude", "pqvcs-server-proofs-witness",
                "--exclude", "pqvcs-server-qualification"
            )
            Step-TestRun "cargo nextest run" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs --workspace @e5ExcludeArgs @featureArgs }
            if (Test-StepEnabled "E5") {
                $e5AdapterArgs = @("--workspace-build")
                $e5AdapterArgs += $nextestProfileArgs
                Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @e5AdapterArgs @cargoWrapperArgs @featureArgs }
            }
            if (Test-StepEnabled "DocTests") {
                Step "cargo test --doc" { Invoke-DocTests }
            }
            if ($Quick) {
                Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
            } else {
                # The adapter is the execution lane for the canonical default, backend,
                # fault-injection and production-refusal selectors; running those lanes
                # separately would duplicate the full test matrix.
                Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
            }
        } else {
            $prevEvidenceDir = $env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR
            $createdEvidenceDir = [string]::IsNullOrEmpty($prevEvidenceDir)
            $evidenceDir = if ($createdEvidenceDir) {
                $dir = Join-Path ([IO.Path]::GetTempPath()) ("ord-e5-evidence-{0}" -f [guid]::NewGuid())
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                $env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR = $dir
                $dir
            } else {
                $prevEvidenceDir
            }
            try {
                # The adapter is the execution lane for the canonical default, backend,
                # fault-injection and production-refusal selectors; reuse its captured
                # DefaultWorkspace streams for E5 verification instead of running the
                # nine pqvcs-server-* suites twice.
                Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
                if (Test-StepEnabled "E5") {
                    $e5ListPath = Join-Path $evidenceDir "default-workspace-list.json"
                    $e5ExecutionPath = Join-Path $evidenceDir "default-workspace-execution.jsonl"
                    Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- --from-evidence $e5ListPath $e5ExecutionPath }
                }
            } finally {
                if ($createdEvidenceDir) {
                    Remove-Item Env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR -ErrorAction SilentlyContinue
                    Remove-Item -LiteralPath $evidenceDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            if (Test-StepEnabled "DocTests") { Step "cargo test --doc" { Invoke-DocTests } }
            if (-not $Quick) { Step-TestRun "cargo nextest run (pqvcs-sign https-transport)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs -p pqvcs-sign --features https-transport --lib --test integration } }
            Step-TestRun "cargo nextest run (pqvcs-build-firewall provenance)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs -p pqvcs-build-firewall --features provenance --test integration -E 'test(at_c20_provenance) | test(provenance_bounded_reads)' }
        }
        if ($env:EVIDENCE_GATE_ARTIFACTS -and (Test-StepEnabled "EvidenceGate")) { Step "evidence-only gate artifact validation" { ./scripts/evidence-gate.ps1 -ArtifactDir $env:EVIDENCE_GATE_ARTIFACTS } }
    } finally {
        if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
    }
} else {
    $hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
    $originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC
    try {
        if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }
        Write-Host "==> cargo-nextest not found; falling back to cargo test" -ForegroundColor Yellow
        Step-TestRun "cargo test" { cargo test @cargoWrapperArgs --locked --workspace @featureArgs }
        if ($Quick) {
            Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
        } else {
            Step-TestRun "cargo test (no default features, lib backend_ tests)" { cargo test @cargoWrapperArgs --locked @interimLib --lib backend_ }
            Step-TestRun "cargo test (no default features, integration backend_ tests)" { cargo test @cargoWrapperArgs --locked @interimTests --test integration --test unit_backend --test backend_integration backend_ }
            $hadFaultLocalNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC
            $prevFaultLocalNoFsync = $env:ORD_TEST_NO_FSYNC
            try {
                Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue
                Step-TestRun "cargo test (checkout, bridge and export fault injection)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test fault_integration -- prop_checkout_safety backend_prop_git_crash export_fault_env }
            } finally {
                if ($hadFaultLocalNoFsync) { $env:ORD_TEST_NO_FSYNC = $prevFaultLocalNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
            }
            Step-TestRun "cargo test (pqvcs-sign https-transport)" { cargo test @cargoWrapperArgs --locked -p pqvcs-sign --features https-transport --lib --test integration }
            Step-TestRun "cargo test (pqvcs-build-firewall provenance)" { cargo test @cargoWrapperArgs --locked -p pqvcs-build-firewall --features provenance --test integration -- at_c20_provenance provenance_bounded_reads }
        }
    } finally {
        if ($hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
    }
}
if (-not $isCiMode -and (Test-StepEnabled "ConformanceBinary")) { Invoke-BinaryConformanceSuites }
}

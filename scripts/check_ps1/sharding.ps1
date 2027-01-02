# Windows shard partitioning and execution helpers dot-sourced by scripts/check.ps1.

function Format-NextestExactMatcher([string]$value) {
    return $value.Replace('\', '\\').Replace(')', '\)')
}

function ConvertTo-WeightMs([double]$seconds, [long]$minimumMs = 1) {
    if ([double]::IsNaN($seconds) -or [double]::IsInfinity($seconds) -or $seconds -lt 0.0) {
        return $minimumMs
    }
    $ms = [long][Math]::Round($seconds * 1000.0)
    if ($ms -lt $minimumMs) {
        return $minimumMs
    }
    return $ms
}

function Get-WindowsShardWeights([string]$workspaceRoot) {
    $weightsPath = if (-not [string]::IsNullOrWhiteSpace($env:ORD_WINDOWS_SHARD_WEIGHTS_FILE)) {
        $env:ORD_WINDOWS_SHARD_WEIGHTS_FILE
    } else {
        Join-Path (Join-Path $workspaceRoot ".config") "windows-shard-weights.json"
    }
    $testWeights = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
    $moduleWeights = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
    $shardOverhead = [System.Collections.Generic.Dictionary[int, long]]::new()
    $defaultWeightMs = [long]250
    $m7ProbeOverheadMs = [long]9000

    if (-not (Test-Path -LiteralPath $weightsPath -PathType Leaf)) {
        Write-Warning "Windows shard weights manifest not found at '$weightsPath'; falling back to default weight (0.25s) and deterministic hash tie-breaking."
        return @{
            DefaultWeightMs = $defaultWeightMs
            TestWeights = $testWeights
            ModuleWeights = $moduleWeights
            ShardOverhead = $shardOverhead
            M7ProbeOverheadMs = $m7ProbeOverheadMs
        }
    }

    $raw = [IO.File]::ReadAllText($weightsPath) | ConvertFrom-Json
    if ($null -ne $raw.default_weight_secs) {
        $defaultWeightMs = ConvertTo-WeightMs ([double]$raw.default_weight_secs) 1
    }
    if ($null -ne $raw.m7_probe_overhead_secs) {
        $m7ProbeOverheadMs = ConvertTo-WeightMs ([double]$raw.m7_probe_overhead_secs) 0
    }
    if ($null -ne $raw.test_weights_secs) {
        foreach ($prop in $raw.test_weights_secs.PSObject.Properties) {
            $testWeights[[string]$prop.Name] = ConvertTo-WeightMs ([double]$prop.Value) 1
        }
    }
    if ($null -ne $raw.module_weights_secs) {
        foreach ($prop in $raw.module_weights_secs.PSObject.Properties) {
            $moduleWeights[[string]$prop.Name] = ConvertTo-WeightMs ([double]$prop.Value) 1
        }
    }
    if ($null -ne $raw.shard_overhead_secs) {
        foreach ($prop in $raw.shard_overhead_secs.PSObject.Properties) {
            $shardKey = 0
            if ([int]::TryParse([string]$prop.Name, [ref]$shardKey) -and $shardKey -ge 1) {
                $shardOverhead[$shardKey] = ConvertTo-WeightMs ([double]$prop.Value) 0
            }
        }
    }

    return @{
        DefaultWeightMs = $defaultWeightMs
        TestWeights = $testWeights
        ModuleWeights = $moduleWeights
        ShardOverhead = $shardOverhead
        M7ProbeOverheadMs = $m7ProbeOverheadMs
    }
}

function Get-WindowsShardTestWeightMs([string]$binaryId, [string]$packageName, [string]$testName, [hashtable]$weights) {
    $testMap = $weights.TestWeights
    $moduleMap = $weights.ModuleWeights
    $weightVal = [long]0

    $binaryFullKey = "${binaryId}::${testName}"
    if ($testMap.TryGetValue($binaryFullKey, [ref]$weightVal)) {
        return $weightVal
    }
    if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
        $pkgFullKey = "${packageName}::${testName}"
        if ($testMap.TryGetValue($pkgFullKey, [ref]$weightVal)) {
            return $weightVal
        }
    }

    # Check longest matching module prefix under binaryId, then packageName.
    $sepIdx = $testName.LastIndexOf("::")
    while ($sepIdx -gt 0) {
        $modPrefix = $testName.Substring(0, $sepIdx)
        if ($moduleMap.TryGetValue("${binaryId}::${modPrefix}", [ref]$weightVal)) {
            return $weightVal
        }
        if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
            if ($moduleMap.TryGetValue("${packageName}::${modPrefix}", [ref]$weightVal)) {
                return $weightVal
            }
        }
        $sepIdx = $modPrefix.LastIndexOf("::")
    }

    if ($moduleMap.TryGetValue($binaryId, [ref]$weightVal)) {
        return $weightVal
    }
    if (-not [string]::IsNullOrEmpty($packageName) -and $packageName -ne $binaryId) {
        if ($moduleMap.TryGetValue($packageName, [ref]$weightVal)) {
            return $weightVal
        }
    }

    return [long]$weights.DefaultWeightMs
}

function Get-WindowsShardTestGroupConfig([string]$workspaceRoot) {
    $groupLimits = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    $rules = [System.Collections.Generic.List[object]]::new()
    $nextestConfigPath = Join-Path (Join-Path $workspaceRoot ".config") "nextest.toml"

    if (Test-Path -LiteralPath $nextestConfigPath -PathType Leaf) {
        $section = ""
        $pendingFilter = ""
        $pendingGroup = ""
        $flushOverride = {
            if (-not [string]::IsNullOrEmpty($pendingFilter) -and -not [string]::IsNullOrEmpty($pendingGroup)) {
                if ($pendingFilter -match 'package\(=([^)]+)\)\s*&\s*test\(/(.+)/\)') {
                    $rules.Add([PSCustomObject]@{
                        Package = $Matches[1]
                        TestRegex = $Matches[2]
                        Group = $pendingGroup
                    })
                }
            }
            $pendingFilter = ""
            $pendingGroup = ""
        }
        foreach ($rawLine in [IO.File]::ReadLines($nextestConfigPath)) {
            $line = $rawLine.Trim()
            if ([string]::IsNullOrEmpty($line) -or $line.StartsWith("#")) {
                continue
            }
            if ($line -eq "[[profile.ci-windows-shard.overrides]]") {
                & $flushOverride
                $section = "ci-windows-shard-override"
                continue
            }
            if ($line.StartsWith("[")) {
                & $flushOverride
                $section = $line
                continue
            }
            if ($section -eq "[test-groups]") {
                if ($line -match '^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*max-threads\s*=\s*(\d+)') {
                    $groupLimits[$Matches[1]] = [Math]::Max(1, [int]$Matches[2])
                }
            } elseif ($section -eq "ci-windows-shard-override") {
                if ($line -match "^filter\s*=\s*'([^']+)'") {
                    $pendingFilter = $Matches[1]
                } elseif ($line -match '^filter\s*=\s*"([^"]+)"') {
                    $pendingFilter = $Matches[1]
                } elseif ($line -match '^test-group\s*=\s*"([^"]+)"') {
                    $pendingGroup = $Matches[1]
                } elseif ($line -match "^test-group\s*=\s*'([^']+)'") {
                    $pendingGroup = $Matches[1]
                }
            }
        }
        & $flushOverride
    }

    if ($groupLimits.Count -eq 0 -or $rules.Count -eq 0) {
        $groupLimits.Clear()
        $rules.Clear()
        $groupLimits["windows-subprocess-heavy"] = 3
        $groupLimits["windows-ord-property"] = 3
        $rules.Add([PSCustomObject]@{
            Package = "pqvcs-cli"
            TestRegex = '^(backend_prop_git_crash|prop_git_(agent|clean|drift|export|ignore|import|index|no_panic|objects|smudge|undo|verify|wc))::'
            Group = "windows-subprocess-heavy"
        })
        $rules.Add([PSCustomObject]@{
            Package = "pqvcs-cli"
            TestRegex = '^(backend_prop_no_panic|prop_no_escape|prop_roundtrip|prop_undo|prop_undo_revision|prop_undo_run|prop_unmaterialized|prop_verify)::'
            Group = "windows-ord-property"
        })
    }

    return @{
        GroupLimits = $groupLimits
        Rules = $rules
    }
}

function Resolve-WindowsShardTestGroup([string]$packageName, [string]$binaryId, [string]$testName, [hashtable]$groupConfig) {
    foreach ($rule in $groupConfig.Rules) {
        $pkgMatches = ($packageName -eq $rule.Package) -or (
            [string]::IsNullOrEmpty($packageName) -and (
                $binaryId -eq $rule.Package -or $binaryId.StartsWith("$($rule.Package)::")
            )
        )
        if ($pkgMatches -and ($testName -cmatch $rule.TestRegex)) {
            if ($groupConfig.GroupLimits.ContainsKey($rule.Group)) {
                return $rule.Group
            }
        }
    }
    return ""
}

function Resolve-WindowsShardRunnerThreads {
    foreach ($rawValue in @($env:ORD_WINDOWS_SHARD_RUNNER_THREADS, $env:NEXTEST_TEST_THREADS)) {
        $parsed = 0
        if (-not [string]::IsNullOrWhiteSpace($rawValue) -and [int]::TryParse($rawValue.Trim(), [ref]$parsed) -and $parsed -ge 1) { return $parsed }
    }
    return [Math]::Max(1, [Environment]::ProcessorCount)
}

function Resolve-WindowsShardPartition([string]$listJson, [int]$shard, [int]$shardCount, [string]$workspaceRoot, [int]$runnerThreads = 4) {
    $weights = Get-WindowsShardWeights -workspaceRoot $workspaceRoot
    $groupConfig = Get-WindowsShardTestGroupConfig -workspaceRoot $workspaceRoot
    $listed = $listJson | ConvertFrom-Json
    $effectiveRunnerThreads = [Math]::Max(1, $runnerThreads)
    $groupNames = @($groupConfig.GroupLimits.Keys | Sort-Object)
    $m7ProbeOverheadMs = if ($null -ne $weights.M7ProbeOverheadMs) { [long]$weights.M7ProbeOverheadMs } else { [long]0 }

    $shardOverheads = [long[]]::new($shardCount + 1)
    $shardHasM7Probe = [bool[]]::new($shardCount + 1)
    $shardGlobalSlots = [object[]]::new($shardCount + 1)
    $shardGlobalMakespans = [long[]]::new($shardCount + 1)
    $shardIdleGapStarts = [object[]]::new($shardCount + 1)
    $shardIdleGapEnds = [object[]]::new($shardCount + 1)
    $shardGroupSlots = [object[]]::new($shardCount + 1)
    $shardGroupMakespans = [object[]]::new($shardCount + 1)
    $shardGroupWork = [object[]]::new($shardCount + 1)
    $shardTotalWork = [long[]]::new($shardCount + 1)
    $shardMakespans = [long[]]::new($shardCount + 1)
    $shardBuckets = [object[]]::new($shardCount + 1)
    for ($s = 1; $s -le $shardCount; $s++) {
        $overheadMs = [long]0
        $shardOverheads[$s] = if ($weights.ShardOverhead.TryGetValue($s, [ref]$overheadMs)) { $overheadMs } else { [long]0 }
        $shardHasM7Probe[$s] = $false
        $shardGlobalSlots[$s] = [long[]]::new($effectiveRunnerThreads)
        $shardGlobalMakespans[$s] = [long]0
        $shardIdleGapStarts[$s] = [System.Collections.Generic.List[long]]::new()
        $shardIdleGapEnds[$s] = [System.Collections.Generic.List[long]]::new()
        $gSlots = [System.Collections.Generic.Dictionary[string, long[]]]::new([System.StringComparer]::Ordinal)
        $gMakespans = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
        $gWork = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
        foreach ($gName in $groupNames) {
            $limit = [Math]::Max(1, [int]$groupConfig.GroupLimits[$gName])
            $gSlots[$gName] = [long[]]::new($limit)
            $gMakespans[$gName] = [long]0
            $gWork[$gName] = [long]0
        }
        $shardGroupSlots[$s] = $gSlots
        $shardGroupMakespans[$s] = $gMakespans
        $shardGroupWork[$s] = $gWork
        $shardTotalWork[$s] = [long]0
        $shardMakespans[$s] = $shardOverheads[$s]
        $shardBuckets[$s] = [System.Collections.Generic.List[object]]::new()
    }

    $unpinned = [System.Collections.Generic.List[object]]::new()
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        if ($null -ne $listed.'rust-suites') {
            foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
                $suite = $suiteProp.Value
                if ($suite.status -ne "listed" -or $null -eq $suite.testcases) { continue }
                $packageName = if ($suite.'package-name') { [string]$suite.'package-name' } else { "" }
                $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }

                foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                    $tc = $tcProp.Value
                    if ($null -eq $tc.'filter-match' -or $tc.'filter-match'.status -ne "matches") { continue }
                    $testName = [string]$tcProp.Name
                    $weightMs = Get-WindowsShardTestWeightMs -binaryId $binaryId -packageName $packageName -testName $testName -weights $weights
                    $testGroup = Resolve-WindowsShardTestGroup -packageName $packageName -binaryId $binaryId -testName $testName -groupConfig $groupConfig
                    $groupLimit = if (-not [string]::IsNullOrEmpty($testGroup)) { [int]$groupConfig.GroupLimits[$testGroup] } else { $effectiveRunnerThreads }
                    $requiresM7Probe = Test-RequiresM7OfflineProbe -packageName $packageName -binaryId $binaryId -testName $testName
                    $hashInput = [System.Text.Encoding]::UTF8.GetBytes("${binaryId}::${testName}")
                    $hashBytes = $sha256.ComputeHash($hashInput)
                    $tieHex = ([System.BitConverter]::ToString($hashBytes, 0, 8)).Replace("-", "").ToLowerInvariant()
                    [uint32]$bucketWord = (([uint32]$hashBytes[0] -shl 24) -bor ([uint32]$hashBytes[1] -shl 16) -bor ([uint32]$hashBytes[2] -shl 8) -bor [uint32]$hashBytes[3])
                    $preferredShard = [int]($bucketWord % [uint32]$shardCount) + 1
                    $unpinned.Add([PSCustomObject]@{
                        BinaryId = $binaryId; PackageName = $packageName; TestName = $testName; WeightMs = $weightMs
                        TestGroup = $testGroup; GroupLimit = $groupLimit; RequiresM7Probe = $requiresM7Probe
                        TieHex = $tieHex; PreferredShard = $preferredShard; Pinned = $false
                    })
                }
            }
        }
    } finally {
        $sha256.Dispose()
    }

    # Affinity-capped LPT grouping: keep light binaries atomic on one shard and cap
    # heavy binaries to K = min(shardCount, max(1, ceil(binWeight / targetChunkMs)))
    # deterministic affinity shards so shard archives avoid replicating binaries everywhere.
    $byBinary = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
    $totalRunnableMs = [long]0
    foreach ($item in $unpinned) {
        $totalRunnableMs += [long]$item.WeightMs
        $binList = $null
        if (-not $byBinary.TryGetValue($item.BinaryId, [ref]$binList)) { $binList = [System.Collections.Generic.List[object]]::new(); $byBinary[$item.BinaryId] = $binList }
        $binList.Add($item)
    }
    $targetChunkMs = if ($shardCount -gt 1) { [long][Math]::Max(1, [Math]::Floor($totalRunnableMs / (5 * $shardCount))) } else { [long][Math]::Max(1, $totalRunnableMs) }
    $plannedLoad = [long[]]::new($shardCount + 1)
    for ($s = 1; $s -le $shardCount; $s++) { $plannedLoad[$s] = [long]$shardTotalWork[$s] + ([long]$shardOverheads[$s] * [long]$effectiveRunnerThreads) }
    $allShards = @(for ($s = 1; $s -le $shardCount; $s++) { $s })
    $binaryRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($kv in $byBinary.GetEnumerator()) {
        $items = $kv.Value
        $items.Sort([System.Comparison[object]]{
            param($a, $b)
            $cmp = $b.WeightMs.CompareTo($a.WeightMs); if ($cmp -ne 0) { return $cmp }
            $cmp = $a.GroupLimit.CompareTo($b.GroupLimit); if ($cmp -ne 0) { return $cmp }
            $cmp = [System.StringComparer]::Ordinal.Compare($a.TieHex, $b.TieHex); if ($cmp -ne 0) { return $cmp }
            $cmp = [System.StringComparer]::Ordinal.Compare($a.BinaryId, $b.BinaryId); if ($cmp -ne 0) { return $cmp }
            return [System.StringComparer]::Ordinal.Compare($a.TestName, $b.TestName)
        })
        $binWeight = [long]0; $minGrpLim = $effectiveRunnerThreads
        foreach ($it in $items) { $binWeight += [long]$it.WeightMs; if ($it.GroupLimit -lt $minGrpLim) { $minGrpLim = $it.GroupLimit } }
        $binaryRecords.Add([PSCustomObject]@{ Key = $kv.Key; WeightMs = $binWeight; MinGroupLimit = $minGrpLim; Items = $items })
    }
    $binaryRecords.Sort([System.Comparison[object]]{
        param($a, $b)
        $cmp = $b.WeightMs.CompareTo($a.WeightMs); if ($cmp -ne 0) { return $cmp }
        return [System.StringComparer]::Ordinal.Compare($a.Key, $b.Key)
    })
    $scheduleUnits = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $binaryRecords) {
        $items = $rec.Items; $binWeight = [long]$rec.WeightMs
        $k = if ($byBinary.Count -le 1 -and $shardCount -gt 1) { $shardCount } else { [int][Math]::Min($shardCount, [Math]::Max(1, [long][Math]::Floor(($binWeight + $targetChunkMs - 1) / $targetChunkMs))) }
        $orderedShards = [int[]]$allShards.Clone()
        [Array]::Sort($orderedShards, [System.Comparison[int]]{ param($x, $y) $c = $plannedLoad[$x].CompareTo($plannedLoad[$y]); if ($c -ne 0) { return $c }; return $x.CompareTo($y) })
        if ($k -le 1) {
            $plannedLoad[$orderedShards[0]] += $binWeight
            $first = $items[0]
            $scheduleUnits.Add([PSCustomObject]@{ Items = $items; WeightMs = $binWeight; GroupLimit = $rec.MinGroupLimit; TieHex = $first.TieHex; BinaryId = $rec.Key; TestName = ""; PreferredShard = $first.PreferredShard; AffinityShards = $allShards })
        } else {
            $aff = [int[]]::new($k); [Array]::Copy($orderedShards, 0, $aff, 0, $k); [Array]::Sort($aff)
            $perShard = [long][Math]::Floor($binWeight / $k)
            foreach ($s in $aff) { $plannedLoad[$s] += $perShard }
            foreach ($it in $items) {
                $single = [System.Collections.Generic.List[object]]::new(); $single.Add($it)
                $scheduleUnits.Add([PSCustomObject]@{ Items = $single; WeightMs = [long]$it.WeightMs; GroupLimit = $it.GroupLimit; TieHex = $it.TieHex; BinaryId = $it.BinaryId; TestName = $it.TestName; PreferredShard = $it.PreferredShard; AffinityShards = $aff })
            }
        }
    }
    $scheduleUnits.Sort([System.Comparison[object]]{
        param($a, $b)
        $cmp = $a.AffinityShards.Count.CompareTo($b.AffinityShards.Count); if ($cmp -ne 0) { return $cmp }
        $cmp = $b.WeightMs.CompareTo($a.WeightMs); if ($cmp -ne 0) { return $cmp }
        $cmp = $a.GroupLimit.CompareTo($b.GroupLimit); if ($cmp -ne 0) { return $cmp }
        $cmp = [System.StringComparer]::Ordinal.Compare($a.TieHex, $b.TieHex); if ($cmp -ne 0) { return $cmp }
        $cmp = [System.StringComparer]::Ordinal.Compare($a.BinaryId, $b.BinaryId); if ($cmp -ne 0) { return $cmp }
        return [System.StringComparer]::Ordinal.Compare($a.TestName, $b.TestName)
    })

    $globalMaxMakespan = $shardMakespans[1]
    for ($s = 2; $s -le $shardCount; $s++) { if ($shardMakespans[$s] -gt $globalMaxMakespan) { $globalMaxMakespan = $shardMakespans[$s] } }

    foreach ($unit in $scheduleUnits) {
        $bestShard = $unit.AffinityShards[0]; $bestPeak = [long]::MaxValue; $bestGroupWork = [long]::MaxValue; $bestTotalWork = [long]::MaxValue; $bestMakespan = [long]::MaxValue; $bestDist = [int]::MaxValue
        $bestSimGlobal = $null; $bestSimGlobalMax = [long]0; $bestSimGapStarts = $null; $bestSimGapEnds = $null; $bestSimGroups = $null; $bestSimGroupMax = $null; $bestSimGroupWork = $null; $bestSimM7 = $false

        foreach ($s in $unit.AffinityShards) {
            $simGlobal = [long[]]$shardGlobalSlots[$s].Clone()
            $simGlobalMax = $shardGlobalMakespans[$s]
            $simGapStarts = [System.Collections.Generic.List[long]]::new([System.Collections.Generic.IEnumerable[long]]$shardIdleGapStarts[$s])
            $simGapEnds = [System.Collections.Generic.List[long]]::new([System.Collections.Generic.IEnumerable[long]]$shardIdleGapEnds[$s])
            $simGroups = [System.Collections.Generic.Dictionary[string, long[]]]::new([System.StringComparer]::Ordinal)
            $simGroupMax = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
            $simGroupWork = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
            foreach ($gName in $groupNames) { $simGroups[$gName] = [long[]]$shardGroupSlots[$s][$gName].Clone(); $simGroupMax[$gName] = $shardGroupMakespans[$s][$gName]; $simGroupWork[$gName] = $shardGroupWork[$s][$gName] }
            $simM7 = $shardHasM7Probe[$s]; $candGroupWork = [long]0

            foreach ($entry in $unit.Items) {
                $w = [long]$entry.WeightMs; $group = [string]$entry.TestGroup
                $minGlobalIdx = 0; $minGlobalVal = $simGlobal[0]
                for ($i = 1; $i -lt $simGlobal.Length; $i++) { if ($simGlobal[$i] -lt $minGlobalVal) { $minGlobalVal = $simGlobal[$i]; $minGlobalIdx = $i } }
                $minGroupIdx = 0; $minGroupVal = [long]0
                if (-not [string]::IsNullOrEmpty($group)) {
                    $grpArr = $simGroups[$group]; $minGroupVal = $grpArr[0]
                    for ($i = 1; $i -lt $grpArr.Length; $i++) { if ($grpArr[$i] -lt $minGroupVal) { $minGroupVal = $grpArr[$i]; $minGroupIdx = $i } }
                    $startTime = if ($minGlobalVal -gt $minGroupVal) { $minGlobalVal } else { $minGroupVal }; $finishTime = $startTime + $w
                } else { $startTime = $minGlobalVal; $finishTime = $minGlobalVal + $w }

                $candGapIdx = -1
                for ($gi = 0; $gi -lt $simGapStarts.Count; $gi++) {
                    $gapStart = $simGapStarts[$gi]; $gapEnd = $simGapEnds[$gi]
                    $gapCandStart = if (-not [string]::IsNullOrEmpty($group) -and $minGroupVal -gt $gapStart) { $minGroupVal } else { $gapStart }
                    $gapCandFinish = $gapCandStart + $w
                    if ($gapCandFinish -le $gapEnd -and $gapCandFinish -lt $finishTime) { $startTime = $gapCandStart; $finishTime = $gapCandFinish; $candGapIdx = $gi }
                }
                if ($candGapIdx -ge 0) {
                    $origStart = $simGapStarts[$candGapIdx]; $origEnd = $simGapEnds[$candGapIdx]
                    $hasBefore = $startTime -gt $origStart; $hasAfter = $finishTime -lt $origEnd
                    if ($hasBefore -and $hasAfter) { $simGapEnds[$candGapIdx] = $startTime; $simGapStarts.Insert($candGapIdx + 1, $finishTime); $simGapEnds.Insert($candGapIdx + 1, $origEnd) }
                    elseif ($hasBefore) { $simGapEnds[$candGapIdx] = $startTime }
                    elseif ($hasAfter) { $simGapStarts[$candGapIdx] = $finishTime }
                    else { $simGapStarts.RemoveAt($candGapIdx); $simGapEnds.RemoveAt($candGapIdx) }
                } else {
                    if ($startTime -gt $minGlobalVal) { $simGapStarts.Add($minGlobalVal); $simGapEnds.Add($startTime) }
                    $simGlobal[$minGlobalIdx] = $finishTime
                }
                if ($finishTime -gt $simGlobalMax) { $simGlobalMax = $finishTime }
                if (-not [string]::IsNullOrEmpty($group)) {
                    $grpArr[$minGroupIdx] = $finishTime
                    if ($finishTime -gt $simGroupMax[$group]) { $simGroupMax[$group] = $finishTime }
                    $simGroupWork[$group] += $w
                    if ($simGroupWork[$group] -gt $candGroupWork) { $candGroupWork = $simGroupWork[$group] }
                }
                if ([bool]$entry.RequiresM7Probe) { $simM7 = $true }
            }

            $candWorkMakespan = $simGlobalMax
            foreach ($gName in $groupNames) { if ($simGroupMax[$gName] -gt $candWorkMakespan) { $candWorkMakespan = $simGroupMax[$gName] } }
            $candOverheadMs = $shardOverheads[$s] + $(if ($simM7) { $m7ProbeOverheadMs } else { [long]0 })
            $candMakespan = $candOverheadMs + $candWorkMakespan
            $candPeak = if ($candMakespan -gt $globalMaxMakespan) { $candMakespan } else { $globalMaxMakespan }
            $candTotalWork = $shardTotalWork[$s] + $unit.WeightMs + ($candOverheadMs * [long]$effectiveRunnerThreads)
            $candDist = ($s - $unit.PreferredShard + $shardCount) % $shardCount

            $isBetter = ($candPeak -lt $bestPeak) -or ($candPeak -eq $bestPeak -and (($candGroupWork -lt $bestGroupWork) -or ($candGroupWork -eq $bestGroupWork -and (($candTotalWork -lt $bestTotalWork) -or ($candTotalWork -eq $bestTotalWork -and (($candMakespan -lt $bestMakespan) -or ($candMakespan -eq $bestMakespan -and $candDist -lt $bestDist)))))))
            if ($isBetter) {
                $bestShard = $s; $bestPeak = $candPeak; $bestGroupWork = $candGroupWork; $bestTotalWork = $candTotalWork; $bestMakespan = $candMakespan; $bestDist = $candDist
                $bestSimGlobal = $simGlobal; $bestSimGlobalMax = $simGlobalMax; $bestSimGapStarts = $simGapStarts; $bestSimGapEnds = $simGapEnds; $bestSimGroups = $simGroups; $bestSimGroupMax = $simGroupMax; $bestSimGroupWork = $simGroupWork; $bestSimM7 = $simM7
            }
        }

        foreach ($entry in $unit.Items) { $shardBuckets[$bestShard].Add($entry) }
        $shardGlobalSlots[$bestShard] = $bestSimGlobal; $shardGlobalMakespans[$bestShard] = $bestSimGlobalMax
        $shardIdleGapStarts[$bestShard] = $bestSimGapStarts; $shardIdleGapEnds[$bestShard] = $bestSimGapEnds
        $shardGroupSlots[$bestShard] = $bestSimGroups; $shardGroupMakespans[$bestShard] = $bestSimGroupMax; $shardGroupWork[$bestShard] = $bestSimGroupWork
        $shardHasM7Probe[$bestShard] = $bestSimM7; $shardTotalWork[$bestShard] += $unit.WeightMs; $shardMakespans[$bestShard] = $bestMakespan
        if ($bestMakespan -gt $globalMaxMakespan) { $globalMaxMakespan = $bestMakespan }
    }

    $minLoad = $shardMakespans[1]; $maxLoad = $shardMakespans[1]
    for ($s = 2; $s -le $shardCount; $s++) { if ($shardMakespans[$s] -lt $minLoad) { $minLoad = $shardMakespans[$s] }; if ($shardMakespans[$s] -gt $maxLoad) { $maxLoad = $shardMakespans[$s] } }

    return @{ AssignedTests = $shardBuckets[$shard]; AllShardBuckets = $shardBuckets; EstimatedLoadMs = $shardMakespans[$shard]; EstimatedSpreadMs = ($maxLoad - $minLoad); ShardLoadsMs = $shardMakespans }
}

function New-CombinedShardNextestConfig {
    param(
        [AllowEmptyCollection()]
        [object[]]$AssignedTests = $null,
        [string]$listJson = "",
        [string]$shardedPropertyFilter = "",
        [string]$workspaceRoot,
        [string]$outputPath
    )
    $clauses = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $AssignedTests) {
        $byBinary = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::Ordinal)
        foreach ($entry in $AssignedTests) {
            $binaryId = [string]$entry.BinaryId
            $testName = [string]$entry.TestName
            $list = $null
            if (-not $byBinary.TryGetValue($binaryId, [ref]$list)) {
                $list = [System.Collections.Generic.List[string]]::new()
                $byBinary[$binaryId] = $list
            }
            $list.Add($testName)
        }
        $binaryIds = [System.Collections.Generic.List[string]]::new($byBinary.Keys)
        $binaryIds.Sort([System.StringComparer]::Ordinal)
        foreach ($binaryId in $binaryIds) {
            $testNames = $byBinary[$binaryId]
            $testNames.Sort([System.StringComparer]::Ordinal)
            $matchedTests = [System.Collections.Generic.List[string]]::new($testNames.Count)
            foreach ($testName in $testNames) {
                $matchedTests.Add("test(=" + (Format-NextestExactMatcher $testName) + ")")
            }
            if ($matchedTests.Count -gt 0) {
                $escapedBinaryId = Format-NextestExactMatcher $binaryId
                $testsExpr = [string]::Join(" | ", $matchedTests)
                $clauses.Add("(binary_id(=$escapedBinaryId) & ($testsExpr))")
            }
        }
    } else {
        if (-not [string]::IsNullOrEmpty($shardedPropertyFilter)) {
            $clauses.Add("($shardedPropertyFilter)")
        }
        $listed = $listJson | ConvertFrom-Json
        if ($null -ne $listed.'rust-suites') {
            foreach ($suiteProp in $listed.'rust-suites'.PSObject.Properties) {
                $suite = $suiteProp.Value
                if ($suite.status -ne "listed" -or $null -eq $suite.testcases) {
                    continue
                }
                $binaryId = if ($suite.'binary-id') { [string]$suite.'binary-id' } else { [string]$suiteProp.Name }
                $matchedTests = [System.Collections.Generic.List[string]]::new()
                foreach ($tcProp in $suite.testcases.PSObject.Properties) {
                    $tc = $tcProp.Value
                    if ($null -ne $tc.'filter-match' -and $tc.'filter-match'.status -eq "matches") {
                        $matchedTests.Add("test(=" + (Format-NextestExactMatcher ([string]$tcProp.Name)) + ")")
                    }
                }
                if ($matchedTests.Count -gt 0) {
                    $escapedBinaryId = Format-NextestExactMatcher $binaryId
                    $testsExpr = [string]::Join(" | ", $matchedTests)
                    $clauses.Add("(binary_id(=$escapedBinaryId) & ($testsExpr))")
                }
            }
        }
    }
    $combinedFilter = if ($clauses.Count -gt 0) { [string]::Join(" | ", $clauses) } else { "none()" }
    $escapedTomlFilter = $combinedFilter.Replace('\', '\\').Replace('"', '\"')
    $baseConfigPath = Join-Path (Join-Path $workspaceRoot ".config") "nextest.toml"
    $baseConfig = [IO.File]::ReadAllText($baseConfigPath)
    $profileBlock = "`n[profile.ci-windows-shard-combined]`ninherits = `"ci-windows-shard`"`ndefault-filter = `"$escapedTomlFilter`"`n"
    [IO.File]::WriteAllText($outputPath, $baseConfig + $profileBlock, [Text.UTF8Encoding]::new($false))
}


function Write-TextUtf8NoBom([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding $false))
}
function Copy-ShardJunitOutput([string[]]$Candidates, [string]$Destination = $script:JunitOutput) {
    if ($Destination -eq "") { return }
    foreach ($junitSrc in $Candidates) {
        if (Test-Path -LiteralPath $junitSrc -PathType Leaf) {
            $junitParent = Split-Path -Parent $Destination
            if ($junitParent -and -not (Test-Path -LiteralPath $junitParent)) { New-Item -ItemType Directory -Force -Path $junitParent | Out-Null }
            Copy-Item -LiteralPath $junitSrc -Destination $Destination -Force
            break
        }
    }
}
function Invoke-WeightedArchiveShard(
    [string]$WorkPrefix, [string]$ConfigName, [string]$LogLabel, [string]$StepLabel,
    [string]$ListFailLabel, [string[]]$ListFilterArgs = @(), [switch]$CheckPreflight, [string]$OrdTestWorkers = "", [string]$ArchiveFile = $script:ArchiveFile, [string]$JunitOutput = $script:JunitOutput
) {
    if (-not (Test-Path -LiteralPath $ArchiveFile -PathType Leaf)) { throw "Nextest archive not found: $ArchiveFile" }
    $workspaceRoot = (Get-Location).Path
    $extractBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
    $shardWorkDir = Join-Path $extractBase ($WorkPrefix + [Guid]::NewGuid().ToString("N"))
    $extractDir = Join-Path $shardWorkDir "extracted"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    try {
        $extractedTargetDir = Join-Path $extractDir "target"
        $extractedNextestDir = Join-Path $extractedTargetDir "nextest"
        $cargoMetadataPath = Join-Path $extractedNextestDir "cargo-metadata.json"
        $binariesMetadataPath = Join-Path $extractedNextestDir "binaries-metadata.json"
        $usedPrecomputedTestList = $false
        if ($TestListJson -ne "") {
            if (-not (Test-Path -LiteralPath $TestListJson -PathType Leaf)) { throw "Precomputed nextest list not found: $TestListJson" }
            $listJson = [IO.File]::ReadAllText($TestListJson)
            $usedPrecomputedTestList = $true
        } else {
            $listJson = (cargo-nextest nextest list --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --profile ci-windows-shard @ListFilterArgs --message-format json | Out-String)
            if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: $ListFailLabel" -ForegroundColor Red; exit $LASTEXITCODE }
        }
        $shardRunnerThreads = Resolve-WindowsShardRunnerThreads
        $partition = Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads
        $estLoadSecs = [Math]::Round($partition.EstimatedLoadMs / 1000.0, 2)
        $estSpreadSecs = [Math]::Round($partition.EstimatedSpreadMs / 1000.0, 2)
        Write-Host "==> $LogLabel $CiShard/$CiShardCount bin-packed: $($partition.AssignedTests.Count) tests (est. ${estLoadSecs}s; spread est. ${estSpreadSecs}s across $CiShardCount shards)" -ForegroundColor Cyan
        if ($CheckPreflight) {
            $preflight = Get-ShardPreflightRequirements -AssignedTests $partition.AssignedTests
            if ($preflight.NeedsOfflineMetadata) {
                if ($hasPrecomputedFirewallGraph) { Write-Host "==> using precomputed firewall graph; skipping offline cargo metadata check" -ForegroundColor Cyan }
                else { throw "Shard $CiShard/$CiShardCount received pqvcs-build-firewall tests (NeedsOfflineMetadata=True) without a precomputed firewall graph (-FirewallGraphJson / PQVCS_FIREWALL_PRECOMPUTED_GRAPH); prebuilt archive shards run without a Rust toolchain." }
            } else { Write-Host "==> shard $CiShard/$CiShardCount has no pqvcs-build-firewall tests; skipping offline cargo metadata check" -ForegroundColor Cyan }
            if ($preflight.NeedsM7OfflineProbe) { Invoke-M7OfflinePreflightProbe -TimingOutputPath (Get-M7ProbeTimingPath $JunitOutput) }
            else { Write-Host "==> shard $CiShard/$CiShardCount has no pqvcs-server-sim offline tests; skipping M7 offline isolation preflight probe" -ForegroundColor Cyan }
        }
        $shardConfigPath = Join-Path $shardWorkDir $ConfigName
        New-CombinedShardNextestConfig -AssignedTests $partition.AssignedTests -workspaceRoot $workspaceRoot -outputPath $shardConfigPath
        $hadWorkers = Test-Path Env:ORD_TEST_WORKERS
        $origWorkers = $env:ORD_TEST_WORKERS
        try {
            if ($OrdTestWorkers -ne "") { $env:ORD_TEST_WORKERS = $OrdTestWorkers }
            if ($usedPrecomputedTestList) {
                Step-TestRun $StepLabel { cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
            } else {
                Step-TestRun $StepLabel { cargo-nextest nextest run --cargo-metadata $cargoMetadataPath --binaries-metadata $binariesMetadataPath --target-dir-remap $extractedTargetDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined }
            }
        } finally {
            if ($OrdTestWorkers -ne "") { if ($hadWorkers) { $env:ORD_TEST_WORKERS = $origWorkers } else { Remove-Item Env:ORD_TEST_WORKERS -ErrorAction SilentlyContinue } }
        }
    } finally {
        Copy-ShardJunitOutput @(
            (Join-Path (Join-Path (Join-Path (Join-Path $workspaceRoot "target") "nextest") "ci-windows-shard-combined") "junit.xml"),
            (Join-Path (Join-Path (Join-Path (Join-Path $extractDir "target") "nextest") "ci-windows-shard-combined") "junit.xml")
        ) $JunitOutput
        Remove-Item -LiteralPath $shardWorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

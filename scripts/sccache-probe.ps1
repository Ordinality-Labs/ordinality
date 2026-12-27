# GitHub Actions step (Windows): use sccache for later steps only when a server answers.
#
# `sccache --show-stats` exits 0 with empty counters when no server is running, so
# liveness is read from its JSON output: `effective_cache_mode` is null unless the
# stats came from a server. Clear inherited wrappers on failure so a missing
# or failed sccache server cannot block the checks.
$ErrorActionPreference = "Stop"

function Disable-Sccache([string]$Reason, [bool]$RateLimited = $false) {
    Write-Host "sccache: $Reason; building without a wrapper"
    if ($env:GITHUB_ENV) {
        "RUSTC_WRAPPER=" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
        "CARGO_BUILD_RUSTC_WRAPPER=" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
        if ($env:SCCACHE_GHA_ENABLED -eq "true" -or -not [string]::IsNullOrEmpty($env:SCCACHE_GHA_RW_MODE)) {
            "SCCACHE_GHA_ENABLED=" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
            "SCCACHE_GHA_RW_MODE=" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
        }
        if ($RateLimited) {
            "GHA_CACHE_RATE_LIMITED=true" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
        }
    }
    if ($env:GITHUB_OUTPUT) {
        $rlVal = if ($RateLimited) { "true" } else { "false" }
        "rate_limited=$rlVal" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
        "enabled=false" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    }
    exit 0
}

function Test-GhaCacheRateLimited {
    $timeoutSecs = 5
    if (-not [string]::IsNullOrEmpty($env:SCCACHE_GHA_PROBE_TIMEOUT_SECS)) {
        [int]::TryParse($env:SCCACHE_GHA_PROBE_TIMEOUT_SECS, [ref]$timeoutSecs) | Out-Null
    }
    $headers = @{ Authorization = "Bearer $($env:ACTIONS_RUNTIME_TOKEN)" }
    $probeUrl = ""
    $method = "Get"
    $body = $null
    if (-not [string]::IsNullOrEmpty($env:ACTIONS_RESULTS_URL)) {
        $probeUrl = "$($env:ACTIONS_RESULTS_URL.TrimEnd('/'))/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL"
        $method = "Post"
        $headers["Content-Type"] = "application/json"
        $body = '{"key":"sccache-health-probe","restore_keys":[],"version":"0000000000000000000000000000000000000000000000000000000000000000"}'
    } elseif (-not [string]::IsNullOrEmpty($env:ACTIONS_CACHE_URL)) {
        $probeUrl = "$($env:ACTIONS_CACHE_URL.TrimEnd('/'))/_apis/artifactcache/cache?keys=sccache-health-probe&version=0000000000000000000000000000000000000000000000000000000000000000"
        $method = "Get"
        $headers["Accept"] = "application/json;api-version=6.0-preview.1"
    } else {
        return $false
    }

    try {
        $params = @{
            Uri         = $probeUrl
            Method      = $method
            Headers     = $headers
            TimeoutSec  = $timeoutSecs
            ErrorAction = "Stop"
        }
        if ($null -ne $body) {
            $params["Body"] = $body
        }
        $resp = Invoke-WebRequest @params
        return ($resp.StatusCode -eq 429)
    } catch {
        $statusCode = $null
        if ($_.Exception.Response) {
            try {
                $statusCode = [int]$_.Exception.Response.StatusCode
            } catch {
                $statusCode = $null
            }
        }
        return ($statusCode -eq 429)
    }
}

function Test-SccacheLive([string]$ExePath) {
    try {
        $statsOutput = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $ExePath --show-stats --stats-format=json 2>$null
        }
        if ($LASTEXITCODE -ne 0 -or -not $statsOutput) {
            return $false
        }
        $statsJson = ($statsOutput -join "`n") | ConvertFrom-Json -ErrorAction Stop
        return ($statsJson.effective_cache_mode -is [string] -and -not [string]::IsNullOrEmpty($statsJson.effective_cache_mode))
    } catch {
        return $false
    }
}

# Remove empty GHA cache variables so sccache sees them as unset rather than empty strings.
foreach ($varName in @("SCCACHE_GHA_ENABLED", "SCCACHE_GHA_RW_MODE")) {
    $val = [Environment]::GetEnvironmentVariable($varName)
    if ([string]::IsNullOrEmpty($val)) {
        Remove-Item "Env:$varName" -ErrorAction SilentlyContinue
    }
}

if ($env:SCCACHE_GHA_ENABLED -eq "true") {
    $hasToken = -not [string]::IsNullOrEmpty($env:ACTIONS_RUNTIME_TOKEN)
    $hasUrl = (-not [string]::IsNullOrEmpty($env:ACTIONS_RESULTS_URL)) -or (-not [string]::IsNullOrEmpty($env:ACTIONS_CACHE_URL))
    if (-not ($hasToken -and $hasUrl)) {
        Disable-Sccache "GitHub Actions cache runtime environment unavailable"
    }
    if (Test-GhaCacheRateLimited) {
        Disable-Sccache "GitHub Actions cache service returned HTTP 429" $true
    }
}

$sccacheCmd = @(Get-Command sccache -CommandType Application -ErrorAction SilentlyContinue)[0]
if (-not $sccacheCmd) {
    $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    if ($homeDir) {
        foreach ($candidateDir in @(
            (Join-Path $homeDir ".cargo\bin"),
            (Join-Path $homeDir ".install-action\bin")
        )) {
            $candidateExe = Join-Path $candidateDir "sccache.exe"
            if (Test-Path -LiteralPath $candidateExe -PathType Leaf) {
                $env:PATH = "$candidateDir;$env:PATH"
                if ($env:GITHUB_PATH) {
                    $candidateDir | Out-File -FilePath $env:GITHUB_PATH -Append -Encoding utf8
                }
                $sccacheCmd = @(Get-Command $candidateExe -CommandType Application -ErrorAction SilentlyContinue)[0]
                break
            }
        }
    }
}

if (-not $sccacheCmd) {
    Disable-Sccache "sccache binary not found"
}

$sccacheExe = $sccacheCmd.Source
$live = Test-SccacheLive $sccacheExe
if (-not $live) {
    try {
        $null = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $sccacheExe --start-server 2>$null
        }
    } catch {
        # Fail open below if server did not come up.
    }
    $live = Test-SccacheLive $sccacheExe
}

if ($live) {
    if ($env:GITHUB_ENV) {
        "RUSTC_WRAPPER=$sccacheExe" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
        if ($env:SCCACHE_GHA_ENABLED -eq "true") {
            "SCCACHE_GHA_ENABLED=true" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
            if (-not [string]::IsNullOrEmpty($env:SCCACHE_GHA_RW_MODE)) {
                "SCCACHE_GHA_RW_MODE=$($env:SCCACHE_GHA_RW_MODE)" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
            }
        }
    }
    if ($env:GITHUB_OUTPUT) {
        "rate_limited=false" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
        "enabled=true" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    }
    Write-Host "sccache: live server ready ($sccacheExe)"
} else {
    Disable-Sccache "no live server"
}

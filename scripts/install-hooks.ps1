#requires -Version 7
<#
.SYNOPSIS
  Configures Git to use the repository's tracked hooks in .githooks.
.DESCRIPTION
  Sets core.hooksPath to .githooks for the current repository and verifies that
  the tracked pre-commit and pre-push hook scripts exist and are executable.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = (git -C (Join-Path $PSScriptRoot '..') rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($repoRoot)) {
    throw 'install-hooks: failed to locate Git repository root.'
}

Push-Location $repoRoot
try {
    $hooks = @('pre-commit', 'pre-push')
    foreach ($hook in $hooks) {
        $relPath = ".githooks/$hook"
        $hookPath = Join-Path $repoRoot $relPath
        if (-not (Test-Path -LiteralPath $hookPath -PathType Leaf)) {
            throw "install-hooks: missing hook script: $relPath"
        }

        $firstLine = [IO.File]::ReadLines($hookPath) | Select-Object -First 1
        if (-not $firstLine -or -not $firstLine.StartsWith('#!')) {
            throw "install-hooks: hook script is missing a shebang line: $relPath"
        }

        if (-not $IsWindows) {
            & chmod +x $hookPath
            if ($LASTEXITCODE -ne 0) {
                throw "install-hooks: failed to mark hook executable: $relPath"
            }
            & test -x $hookPath
            if ($LASTEXITCODE -ne 0) {
                throw "install-hooks: hook script is not executable: $relPath"
            }
        } else {
            $stageEntry = (git ls-files --stage -- $relPath | Select-Object -First 1)
            if ($stageEntry -and ($stageEntry -notmatch '^100755\s')) {
                throw "install-hooks: tracked hook does not have executable mode 100755 in Git: $relPath"
            }
        }
    }

    git config core.hooksPath .githooks
    if ($LASTEXITCODE -ne 0) {
        throw 'install-hooks: failed to set git config core.hooksPath.'
    }

    $configured = (git config --get core.hooksPath).Trim()
    if ($LASTEXITCODE -ne 0 -or $configured -ne '.githooks') {
        throw "install-hooks: expected core.hooksPath=.githooks, got '$configured'."
    }

    Write-Host "Configured Git hooks: core.hooksPath=$configured"
    Write-Host 'Active hooks: .githooks/pre-commit, .githooks/pre-push'

    if (-not (Get-Command cargo-deny -ErrorAction SilentlyContinue)) {
        Write-Warning 'cargo-deny is not on PATH; pre-commit will require it. Install with: cargo install --locked cargo-deny --version 0.22.3'
    }
} finally {
    Pop-Location
}

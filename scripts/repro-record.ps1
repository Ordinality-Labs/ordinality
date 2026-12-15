#requires -Version 7
<#
.SYNOPSIS
  Task 1.69: build the pinned tree in a separate directory and write a build record.
.DESCRIPTION
  Checks out HEAD into -Work (a fresh path), builds `ord` with /Brepro, path remapping and
  SOURCE_DATE_EPOCH, then writes key=value inputs and artifact digests to -Out. Compare two
  records from separated environments with:
    cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- compare-builds a.txt b.txt
#>
param(
  [Parameter(Mandatory)][string]$EnvId,
  [Parameter(Mandatory)][string]$Work,
  [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
$Out = [IO.Path]::GetFullPath($Out)
$Work = [IO.Path]::GetFullPath($Work)
$repo = (git rev-parse --show-toplevel).Trim()
if (Test-Path $Work) { throw "work directory $Work already exists" }
git -C $repo worktree add --detach $Work HEAD | Out-Null

$epoch = (git -C $Work log -1 --format=%ct).Trim()
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$flags = "-C link-arg=/Brepro --remap-path-prefix=$Work=/src --remap-path-prefix=$cargoHome=/cargo"
# The record stores the flags with the environment-specific paths replaced by placeholders.
$flagsRecord = $flags.Replace($Work, '<work>').Replace($cargoHome, '<cargo-home>')
$env:SOURCE_DATE_EPOCH = $epoch
$env:RUSTFLAGS = $flags
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_TARGET_DIR = Join-Path $Work 'target'

Push-Location $Work
try {
  cargo build --release --locked -p pqvcs-cli --bin ord
  if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
  $sha = { param($p) (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant() }
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $linker = (& $vswhere -latest -products * -property installationVersion | Select-Object -First 1)
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include'
  $sdk = (Get-ChildItem $kits -Directory | Where-Object Name -Match '^10\.' | Sort-Object { [version]$_.Name } | Select-Object -Last 1).Name
  if (-not $linker -or -not $sdk) { throw 'could not determine MSVC or Windows SDK version' }
  $lines = @(
    "env_id=$EnvId",
    "source_sha256=$(git rev-parse HEAD)",
    "cargo_lock_sha256=$(& $sha 'Cargo.lock')",
    "rustc_version=$((rustc -Vv) -join ' ; ')",
    "cargo_version=$(cargo -V)",
    "target=$((rustc -vV | Select-String '^host: (.+)$').Matches[0].Groups[1].Value)",
    "linker_version=$linker",
    "sdk_version=$sdk",
    "source_date_epoch=$epoch",
    "rustflags=$flagsRecord",
    "artifact.ord.exe=$(& $sha 'target/release/ord.exe')"
  )
  Set-Content -LiteralPath $Out -Value $lines -Encoding utf8
} finally {
  Pop-Location
  git -C $repo worktree remove --force $Work
}
Write-Host "wrote $Out"

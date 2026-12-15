# Validate immutable Linux/Windows evidence artifacts against this exact clean freeze tree.
param(
    [Parameter(Mandatory=$true)][string]$ArtifactDir,
    [string]$Commit = "",
    [string]$Tree = ""
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (($Commit -eq "") -ne ($Tree -eq "")) { throw "pass both -Commit and -Tree or neither" }
if ($Commit -eq "") {
    if (git status --porcelain) { throw "evidence gate requires a clean exact freeze tree; commit or clean the working copy first" }
    $Commit = (git rev-parse HEAD).Trim()
    $Tree = (git rev-parse 'HEAD^{tree}').Trim()
}
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify --commit $Commit --tree $Tree $ArtifactDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

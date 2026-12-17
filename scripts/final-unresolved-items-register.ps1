# Validate an immutable final unresolved-items register packet against an exact freeze tree.
param(
    [Parameter(Mandatory=$true)][string]$Packet,
    [string]$Commit = "",
    [string]$Tree = ""
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (($Commit -eq "") -ne ($Tree -eq "")) { throw "pass both -Commit and -Tree or neither" }
if ($Commit -eq "") {
    if (git status --porcelain) { throw "final unresolved-items register validation requires a clean exact freeze tree; pass explicit object IDs or clean the working copy first" }
    $Commit = (git rev-parse HEAD).Trim()
    $Tree = (git rev-parse 'HEAD^{tree}').Trim()
}
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify-final-unresolved-register --commit $Commit --tree $Tree $Packet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

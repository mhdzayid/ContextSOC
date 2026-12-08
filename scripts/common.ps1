# Dot-sourced by the run_*.ps1 scripts. Run those from the repository root.
$ErrorActionPreference = 'Stop'
if (-not (Test-Path .\triage\run_batch.py)) { throw "Run from the repository root." }

# Exit code 1 = some rows failed (kept, scored as escalate); 2 or more stops the script.
function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some failed rows (scored as escalate)" -ForegroundColor Yellow }
}

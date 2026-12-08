# Exploratory, dev only: does a different or stronger reviewer beat gemma4:12b reviewing itself?
# Also: gemma4:26b as the investigator. harrison is NOT touched; the registered test is unchanged.
# Run from the ContextSOC root:  powershell -ExecutionPolicy Bypass -File .\scripts\run_reviewer_models.ps1
param([string]$Py = "python")
$ErrorActionPreference = 'Stop'
function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some non-ok rows (kept, scored as escalate)" -ForegroundColor Yellow }
}
$cfgs = @('ch_gemma4-12b_rev-gemma4-26b', 'ch_gemma4-12b_rev-gpt-oss-20b', 'sp_gemma4-26b')
$dirs = @()
foreach ($c in $cfgs) {
    $name = (Get-Content ".\configs\$c.json" -Raw | ConvertFrom-Json).run_name
    if (Test-Path ".\outputs\runs\$name") {
        Step "resume $c" { & $Py -m triage.run_batch --config ".\configs\$c.json" --resume }
    } else {
        Step "$c" { & $Py -m triage.run_batch --config ".\configs\$c.json" }
    }
    $dirs += ".\outputs\runs\$name"
}
Step "score reviewers" { & $Py -m evaluation.score --run .\outputs\runs\ch_gemma4-12b_t0_s1 `
    --run $dirs[0] --run $dirs[1] --run .\outputs\runs\sp_gemma4-12b_t0_s1 --out .\reports\explore_reviewers }
Step "score investigator" { & $Py -m evaluation.score --run .\outputs\runs\sp_gemma4-12b_t0_s1 `
    --run $dirs[2] --out .\reports\explore_gemma4-26b }
Write-Host "`nDone. Send me reports\explore_* and the three new outputs\runs folders." -ForegroundColor Green

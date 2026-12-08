# Phase 2a: two-key dismissal (fresh-context reviewer) on top of the finished single-pass runs.
# Run from the ContextSOC root:  powershell -ExecutionPolicy Bypass -File .\scripts\run_phase2a.ps1
# Needs outputs\runs\sp_gemma4-12b_t0_s1 and sp_qwen3.5-9b_t0_s1 from Phase 1. Safe to re-run.
param([string]$Py = "python")
$ErrorActionPreference = 'Stop'
if (-not (Test-Path .\triage\challenge.py)) { throw "Run from the ContextSOC root." }

function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some non-ok rows (kept, scored as escalate)" -ForegroundColor Yellow }
}

foreach ($m in @('gemma4-12b', 'qwen3.5-9b')) {
    $cfg = ".\configs\ch_$m.json"
    $name = (Get-Content $cfg -Raw | ConvertFrom-Json).run_name
    if (Test-Path ".\outputs\runs\$name") {
        Step "resume challenge $m" { & $Py -m triage.run_batch --config $cfg --resume }
    } else {
        Step "challenge $m" { & $Py -m triage.run_batch --config $cfg }
    }
    Step "score $m" {
        & $Py -m evaluation.score --run ".\outputs\runs\sp_$($m)_t0_s1" --run ".\outputs\runs\$name" `
            --run .\outputs\runs\baseline_signature_loo_russellmitchell --out ".\reports\phase2a_$m"
    }
}
Write-Host "`nDone. Send me reports\phase2a_*\report.md and the outputs\runs\ch_* folders." -ForegroundColor Green

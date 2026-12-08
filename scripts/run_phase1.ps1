# Phase 1 sweep: baselines + single-pass LLM on the 91 dev rows, then one combined report.
# Run from the ContextSOC root:  powershell -ExecutionPolicy Bypass -File .\scripts\run_phase1.ps1
# Safe to re-run: finished runs are resumed (nothing re-asked), finished baselines are kept.
param([string]$Py = "python")
$ErrorActionPreference = 'Stop'
if (-not (Test-Path .\triage\run_batch.py)) { throw "Run from the ContextSOC root." }

function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some non-ok rows (kept, scored as escalate)" -ForegroundColor Yellow }
}

if (-not (Test-Path .\outputs\runs\baseline_signature_loo_russellmitchell)) {
    Step "baselines" { & $Py -m evaluation.baselines --scenario russellmitchell }
}

$runs = @()
foreach ($m in @('qwen3-8b', 'qwen3.5-9b', 'gemma4-12b')) {
    $cfg = ".\configs\sp_$m.json"
    $name = (Get-Content $cfg -Raw | ConvertFrom-Json).run_name
    $dir = ".\outputs\runs\$name"
    if (Test-Path $dir) {
        Step "resume $m" { & $Py -m triage.run_batch --config $cfg --resume }
    } else {
        Step "run $m" { & $Py -m triage.run_batch --config $cfg }
    }
    $runs += $dir
}

$args2 = @('-m', 'evaluation.score',
           '--run', '.\outputs\runs\baseline_signature_loo_russellmitchell',
           '--run', '.\outputs\runs\baseline_always_escalate_russellmitchell')
foreach ($r in $runs) { $args2 += @('--run', $r) }
$args2 += @('--out', '.\reports\phase1_dev')
Step "score" { & $Py @args2 }
Write-Host "`nDone. Send me reports\phase1_dev\report.md and the outputs\runs\sp_* folders' score.json + per_row_activity.csv." -ForegroundColor Green

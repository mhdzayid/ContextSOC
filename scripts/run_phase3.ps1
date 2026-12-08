# Phase 3: the pre-registered held-out test on harrison. Run once.
# Run from the ContextSOC root:  powershell -ExecutionPolicy Bypass -File .\scripts\run_phase3.ps1 [-WithQwen]
# Needs data\indexes\harrison.sqlite. Refuses to start if any registered file changed.
param([string]$Py = "python", [switch]$WithQwen)
$ErrorActionPreference = 'Stop'

function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some non-ok rows (kept, scored as escalate)" -ForegroundColor Yellow }
}

Step "pre-registration check" { & $Py -m evaluation.prereg --check }
if (-not (Test-Path .\data\indexes\harrison.sqlite)) { throw "harrison index not built yet" }

if (-not (Test-Path .\outputs\runs\baseline_signature_fit_harrison)) {
    Step "baselines" { & $Py -m evaluation.baselines --scenario harrison `
        --fit-key .\outputs\evalset\evalset_russellmitchell.csv --allow-test-set }
}

$models = @('gemma4-12b')
if ($WithQwen) { $models += 'qwen3.5-9b' }
foreach ($m in $models) {
    foreach ($kind in @('sp', 'ch')) {
        $cfg = ".\configs\test_$($kind)_$m.json"
        $name = (Get-Content $cfg -Raw | ConvertFrom-Json).run_name
        if (Test-Path ".\outputs\runs\$name") {
            Step "resume $kind $m" { & $Py -m triage.run_batch --config $cfg --resume --allow-test-set }
        } else {
            Step "$kind $m" { & $Py -m triage.run_batch --config $cfg --allow-test-set }
        }
    }
}

Step "score primary" { & $Py -m evaluation.score `
    --run .\outputs\runs\baseline_signature_fit_harrison `
    --run .\outputs\runs\baseline_always_escalate_harrison `
    --run .\outputs\runs\test_ch_gemma4-12b_harrison `
    --run .\outputs\runs\test_sp_gemma4-12b_harrison `
    --out .\reports\phase3_harrison_primary }
Step "score reviewer effect" { & $Py -m evaluation.score `
    --run .\outputs\runs\test_sp_gemma4-12b_harrison `
    --run .\outputs\runs\test_ch_gemma4-12b_harrison `
    --out .\reports\phase3_harrison_reviewer_gemma }
if ($WithQwen) {
    Step "score qwen" { & $Py -m evaluation.score `
        --run .\outputs\runs\test_sp_qwen3.5-9b_harrison `
        --run .\outputs\runs\test_ch_qwen3.5-9b_harrison `
        --out .\reports\phase3_harrison_reviewer_qwen }
}
Write-Host "`nDone. Send me reports\phase3_harrison_* and the outputs\runs\test_* folders." -ForegroundColor Green

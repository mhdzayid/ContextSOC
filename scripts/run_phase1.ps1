# Dev sweep: baselines and single-pass models on the 91 russellmitchell alerts.
# powershell -ExecutionPolicy Bypass -File .\scripts\run_phase1.ps1   (resumable)
param([string]$Py = "python")
. "$PSScriptRoot\common.ps1"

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
Write-Host "`nDone. Reports: reports\phase1_dev" -ForegroundColor Green

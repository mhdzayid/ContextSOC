# Dev: add the fresh-context reviewer to the finished single-pass runs.
# powershell -ExecutionPolicy Bypass -File .\scripts\run_phase2a.ps1   (needs run_phase1 first; resumable)
param([string]$Py = "python")
. "$PSScriptRoot\common.ps1"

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
Write-Host "`nDone. Reports: reports\phase2a_*" -ForegroundColor Green

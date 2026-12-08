# Dev only: other reviewer models (gemma4:26b, gpt-oss:20b) and gemma4:26b as investigator.
# powershell -ExecutionPolicy Bypass -File .\scripts\run_reviewer_models.ps1   (resumable)
param([string]$Py = "python")
. "$PSScriptRoot\common.ps1"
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
Write-Host "`nDone. Reports: reports\explore_*" -ForegroundColor Green

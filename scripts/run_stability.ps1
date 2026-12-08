# Step 2: stability of the frozen harrison result (PREREGISTRATION_ADDENDUM_1.md). About 2 hours.
# Run from the ContextSOC root:  powershell -ExecutionPolicy Bypass -File .\scripts\run_stability.ps1
# Safe to re-run: finished runs resume, nothing is re-asked.
param([string]$Py = "python")
$ErrorActionPreference = 'Stop'
function Step($label, [scriptblock]$sb) {
    Write-Host "`n=== $label" -ForegroundColor Cyan
    & $sb
    if ($LASTEXITCODE -gt 1) { throw "$label failed with exit code $LASTEXITCODE" }
    if ($LASTEXITCODE -eq 1) { Write-Host "$label finished with some non-ok rows (kept, scored as escalate)" -ForegroundColor Yellow }
}
Step "pre-registration check" { & $Py -m evaluation.prereg --check }

foreach ($tag in @('rerun', 't07_s1', 't07_s2', 't07_s3', 't07_s4')) {
    foreach ($kind in @('sp', 'ch')) {
        $cfg = ".\configs\stab_$($kind)_$tag.json"
        $name = (Get-Content $cfg -Raw | ConvertFrom-Json).run_name
        if (Test-Path ".\outputs\runs\$name") {
            Step "resume $kind $tag" { & $Py -m triage.run_batch --config $cfg --resume --allow-test-set }
        } else {
            Step "$kind $tag" { & $Py -m triage.run_batch --config $cfg --allow-test-set }
        }
    }
}

$R = ".\outputs\runs"
Step "extra metrics, registered runs" { & $Py -m evaluation.extra_metrics `
    --run "$R\test_ch_gemma4-12b_harrison" --run "$R\test_sp_gemma4-12b_harrison" `
    --run "$R\baseline_signature_fit_harrison" --run "$R\baseline_always_escalate_harrison" `
    --ref "$R\baseline_signature_fit_harrison" --out .\reports\extra_harrison }
Step "reproducibility (temperature 0 re-run)" { & $Py -m evaluation.extra_metrics `
    --stability "$R\test_ch_gemma4-12b_harrison" "$R\test_ch_gemma4-12b_harrison_rerun" `
    --out .\reports\stability_rerun }
Step "sampling stability, with reviewer" { & $Py -m evaluation.extra_metrics `
    --stability "$R\test_ch_gemma4-12b_harrison_t07_s1" "$R\test_ch_gemma4-12b_harrison_t07_s2" `
    "$R\test_ch_gemma4-12b_harrison_t07_s3" "$R\test_ch_gemma4-12b_harrison_t07_s4" `
    --out .\reports\stability_t07_ch }
Step "sampling stability, investigator alone" { & $Py -m evaluation.extra_metrics `
    --stability "$R\test_sp_gemma4-12b_harrison_t07_s1" "$R\test_sp_gemma4-12b_harrison_t07_s2" `
    "$R\test_sp_gemma4-12b_harrison_t07_s3" "$R\test_sp_gemma4-12b_harrison_t07_s4" `
    --out .\reports\stability_t07_sp }
Write-Host "`nDone. Send me the reports\extra_harrison and reports\stability_* folders." -ForegroundColor Green

> Historical experiment notes, kept as written. The run scripts now live in `scripts/` (run them from the repository root, e.g. `.\scripts\run_phase3.ps1`).

# Phase 1: first honest numbers on the dev set

New files (extract into the project root; nothing existing is changed):

```
triage\run_batch.py        AGENT-SAFE batch runner (bundle -> v3 prompt -> Ollama), resumable
evaluation\score.py        EVALUATOR-ONLY per-stratum scorer with 95% intervals and McNemar
evaluation\baselines.py    always-escalate, always-dismiss, signature lookup (leave-one-out / fitted)
evaluation\common.py       shared helpers
configs\sp_*.json          single-pass configs: qwen3:8b, qwen3.5:9b, gemma4:12b (temp 0, seed 1, think off)
tests\test_phase1.py       15 tests: end-to-end runner on a built fixture index with a fake Ollama
run_phase1.ps1             the whole sweep in one command
```

## Commands (PowerShell, project root; `$LASTEXITCODE` 0 after each unless noted)

```
python -m unittest tests.test_phase1 -v
python -m triage.run_batch --config configs\sp_qwen3-8b.json --limit 3
powershell -ExecutionPolicy Bypass -File .\run_phase1.ps1
```

1. Tests: 15 pass. They build a small index and use a fake model, so Ollama is not needed.
2. Smoke run: 3 real alerts on qwen3:8b, written to `outputs\runs\smoke3_sp_qwen3-8b_t0_s1`
   (never mixed with the full run). Expect `status ok` and 8 to 20 s per alert. If a row
   says `call_error`, start Ollama; `context_risk` or `length_limited`, send me the trace.
3. Sweep: baselines, then 91 alerts x 3 models (about 70 minutes), then
   `reports\phase1_dev\report.md`. Interrupting is safe: re-run the same command and it
   resumes where it stopped. Exit code 1 from a run only means some rows were not `ok`;
   they are kept and scored as escalations.

## Rules this phase follows

* The decision rule is fixed for every system: only an explicit benign judgement closes
  an alert. Unknown, inconclusive, invalid output, errors and missing rows escalate.
* Headline mapping is `activity`; the manifest's four-way `verdict` mapping is reported
  next to it.
* Every number is per stratum or per class with its n and a 95% Wilson interval. The
  signature-ambiguous rows (signatures that occur with both labels) are reported
  separately, because a lookup table cannot decide them.
* Prompts are frozen from here on: the single-pass prompt is `investigate_local_v3.py`'s,
  unchanged, and its sha256 is recorded in every run's `config.json`.
* harrison is refused by the runner and the baselines unless `--allow-test-set` is given.

## Baselines already computed on the dev answer key (91 rows; 43 attack, 30 benign scored)

| system | attacks missed | benign closed | ambiguous: attacks missed | ambiguous: benign closed |
|---|---|---|---|---|
| always escalate | 0/43 | 0/30 | 0/13 | 0/16 |
| signature lookup (leave-one-out) | 7/43 = 0.16 [0.08, 0.30] | 15/30 = 0.50 [0.33, 0.67] | 7/13 = 0.54 | 3/16 = 0.19 |
| always dismiss | 43/43 | 30/30 | 13/13 | 16/16 |

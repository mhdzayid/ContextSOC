> Historical experiment notes, kept as written. The run scripts now live in `scripts/` (run them from the repository root, e.g. `.\scripts\run_phase3.ps1`).

# Phase 2a: two-key dismissal

What changed (extract over the Phase 1 files; frozen evalset and ground truth untouched):

```
triage\challenge.py       NEW  reviewer prompt, schema, validator (generic; no scenario facts)
triage\run_batch.py       mode "challenge" added; single_pass behaviour unchanged
evaluation\score.py       per-row CSV also shows challenged / thesis / reviewer activity
tests\test_phase1.py      21 tests (6 new for challenge mode)
configs\ch_*.json         gemma4:12b and qwen3.5:9b, thesis_run = their Phase 1 run
run_phase2a.ps1           both challenge runs + paired reports
```

## Design

1. The investigator's answers are the Phase 1 single-pass answers, reused unchanged.
   The runner refuses a thesis run that differs in model, prompt hash, inputs hash,
   temperature, seed, context or output budget. So the paired comparison
   `sp_X` vs `ch_X` isolates the reviewer.
2. Only proposed dismissals are reviewed (37 of 91 for gemma). Escalations stand.
3. The reviewer runs in a fresh context: same evidence records, plus the proposed
   decision and its cited factual claims. It never sees the investigator's summary
   or explanations.
4. A fixed rule decides: dismiss only if both say benign. Anything else escalates,
   including a reviewer that fails or returns invalid output.

## Commands

```
python -m unittest tests.test_phase1 -v
powershell -ExecutionPolicy Bypass -File .\run_phase2a.ps1
```

About 7 minutes for gemma (37 reviewer calls) and about 10 for qwen3.5. Outputs:
`reports\phase2a_gemma4-12b\report.md`, `reports\phase2a_qwen3.5-9b\report.md`.

## What to read in the result

* attacks missed should fall (the point of the second key)
* benign closed will also fall; how much is the price. If the reviewer vetoes most
  correct closures, it is acting as a blanket "escalate" and the paper's separate
  judge becomes the next step
* the paired McNemar line `sp_X` vs `ch_X`

Caveat to state in any write-up: the reviewer's checklist was written after reading
the dev misses, so dev numbers are optimistic for it. harrison is the real test.

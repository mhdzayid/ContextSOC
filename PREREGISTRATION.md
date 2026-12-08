# Pre-registration: held-out test on harrison

Written before any model, baseline or bundle has been run on harrison. The sha256 of
every file that shapes a test result is in `PREREGISTRATION.json`;
`run_phase3.ps1` refuses to run if any of them changed.

## Test set

`outputs/evalset/evalset_harrison.*`, frozen since 2026-10 (role `test`, seed 20261007):
109 rows; 75 attack-related, 19 benign, 15 unverified (shown, never scored). Sampled
by event with the same procedure as the russellmitchell dev set. Nothing from harrison
was used to build or tune any prompt, rule, reviewer or setting.

## Systems

| id | system | role |
|---|---|---|
| A | `test_ch_gemma4-12b`: gemma4:12b single pass + fresh-context reviewer, dismiss only if both say benign | **primary** |
| B | `test_sp_gemma4-12b`: gemma4:12b single pass, no reviewer | ablation (effect of the reviewer) |
| C | `baseline_signature_fit_harrison`: signature table fitted on all scored russellmitchell rows; unseen or tied -> escalate | main comparator |
| D | `baseline_always_escalate_harrison` | reference |
| E, F | `test_sp_qwen3.5-9b`, `test_ch_qwen3.5-9b` | secondary (does the reviewer depend on the model?) |

All LLM systems: v3 prompt unchanged, think off, temperature 0, seed 1, num_ctx 16384,
one run per configuration. Decision rule for every system: only an explicit benign
activity judgement closes an alert; anything else escalates.

## Outcomes (activity mapping), each with n and a 95% Wilson interval

1. Attacks missed: attack rows dismissed / attack rows.
2. Benign closed: benign rows dismissed / benign rows.
3. The same two on signature-ambiguous rows, if harrison has any (its manifest's
   in-sample signature diagnostic is 0.968, so there may be few).
4. Paired exact McNemar on per-row correctness: A vs C, A vs B, E vs F.
5. Cost: seconds per alert, reviewer calls.

## Expectations from the dev set (stated so the test can contradict them)

On russellmitchell (dev, 43 attack / 30 benign): A missed 3/43 and closed 19/30;
B missed 6/43 and closed 23/30; signature lookup (leave-one-out) missed 7/43 and
closed 15/30. With qwen3.5 the reviewer vetoed 24 of 25 benign or unverified
dismissals. The expectation is A misses no more attacks than C and closes more benign
alerts than C. With 19 benign rows, only a difference of roughly 0.3 or more in the
closed rate is distinguishable from noise; the write-up will say so whichever way it
goes.

## Rules

* One run per configuration. An interrupted run is resumed, never restarted to get a
  different answer.
* Results are reported whatever they show, including if C beats A.
* Any change made after seeing harrison results is post-hoc: it gets a new name, is
  reported separately, and cannot replace these numbers.

## Known limitations, stated in advance

Synthetic testbed data from one dataset family (AIT-LDSv2); one seed; 19 benign test
rows; the reviewer's checklist was written after reading the dev misses (dev numbers
for A are optimistic, which is why the test exists); benign ground truth is limited to
log sources the publisher labelled.

# Pre-registration addendum 1: stability of the frozen harrison result

Written after the registered harrison test (primary result unchanged) and before
any of the runs below. Config hashes: `PREREGISTRATION_ADDENDUM_1.json`.

## Purpose

To measure how stable the registered result is. Nothing is tuned and nothing
replaces the registered numbers. The code, prompts, reviewer and decision rule are
the registered ones (`python -m evaluation.prereg --check` must pass first).

## Runs (gemma4:12b, single pass then reviewer, harrison test set)

| name | temperature | seed | question |
|---|---|---|---|
| `rerun` | 0 | 1 | Does an identical re-run reproduce the registered decisions? |
| `t07_s1` … `t07_s4` | 0.7 | 1–4 | How much do decisions move when the model samples instead of decoding greedily? |

## What will be reported (evaluation.extra_metrics)

* `rerun` against the registered run: alerts whose decision differs.
* `t07_s1..4`: attacks missed and benign closed per run, their range, the number of
  alerts whose decision flips across the four runs (split by label), and the attacks
  missed in every run.
* Seeds are reported per run, never pooled as extra items.

## Rules

* The headline remains the registered seed-1, temperature-0 result.
* All five runs are reported whatever they show. Temperature 0.7 is a robustness
  probe, not a candidate configuration.

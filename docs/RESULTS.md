# Results

All numbers come from `evaluation/score.py` and `evaluation/extra_metrics.py` run on
`results/runs/`; the reports are in `results/reports/`. Every system, baselines included,
dismisses only on an explicit benign judgement; anything else escalates. Brackets are 95%
Wilson intervals; "clustered" means a bootstrap over detector signatures.

## 1. Held-out test: harrison (pre-registered)

109 alerts: 75 attack, 19 benign, 15 unverified (shown, never scored). Registered in
[preregistration/PREREGISTRATION.md](../preregistration/PREREGISTRATION.md) before any
harrison run.

| System | Attacks missed | Benign closed | NPV | Analyst load (all 109) | s/alert (median) |
|---|---|---|---|---|---|
| **A. gemma4:12b + reviewer (primary)** | 3/75 = 0.04 [0.01, 0.11]; clustered [0.00, 0.09] | 9/19 = 0.47 [0.27, 0.68] | 9/12 = 0.75 [0.47, 0.91] | 0.83 | 12.3 |
| B. gemma4:12b alone | 9/75 = 0.12 [0.06, 0.21]; clustered [0.05, 0.23] | 9/19 = 0.47 | 9/18 = 0.50 | 0.74 | 11.5 |
| C. Signature lookup fitted on dev | 21/75 = 0.28 [0.19, 0.39]; clustered [0.04, 0.52] | 12/19 = 0.63 [0.41, 0.81] | 12/33 = 0.36 | 0.64 | 0 |
| D. Escalate everything | 0/75 | 0/19 | n/a | 1.00 | 0 |
| E. qwen3.5:9b alone | 12/75 = 0.16 | 8/19 = 0.42 | | | 10.8 |
| F. qwen3.5:9b + reviewer | 0/75 | 0/19 | | 1.00 | 12.2 |

Paired comparisons (exact McNemar on per-alert correctness, 94 scored alerts):

| Comparison | Only first correct | Only second correct | p |
|---|---|---|---|
| C vs A | 8 | 23 | 0.011 |
| B vs A (effect of the reviewer) | 0 | 6 | 0.031 |
| E vs F | 8 | 12 | 0.50 |

Against the registered expectations: A missed far fewer attacks than C (confirmed). A did
not close more benign alerts than C (9 vs 12, inside the noise band stated in advance).

- Miss-rate difference A - C: -0.24, clustered interval [-0.49, 0.00]; A misses at least
  as many as C in 3.5% of resamples.
- 10 of C's 21 misses are one signature, `ET INFO Observed DNS Query to .biz TLD`.
  Without it: A 3/65, C 11/65.
- C missed all 8 PAM session alerts of the compromise phase; A missed none.
- Only 7 test alerts have signatures seen with both labels, too few to analyse.

## 2. Stability of the registered result (addendum 1)

| Run | A: missed / closed | B: missed / closed |
|---|---|---|
| registered (temperature 0, seed 1) | 3/75, 9/19 | 9/75, 9/19 |
| identical re-run | 3/75, 9/19 (0 of 109 decisions changed) | |
| temperature 0.7, seed 1 | 1/75, 9/19 | 11/75, 13/19 |
| temperature 0.7, seed 2 | 4/75, 8/19 | 9/75, 9/19 |
| temperature 0.7, seed 3 | 3/75, 9/19 | 9/75, 9/19 |
| temperature 0.7, seed 4 | 3/75, 9/19 | 9/75, 9/19 |

Across the four sampled runs of A, 9 of 109 alerts changed decision (3 attack, 3 benign,
3 unverified). One attack (`harrison:aminer:10102`) was missed in all four; without the
reviewer, 8 were.

## 3. Development scenario: russellmitchell

91 alerts: 43 attack, 30 benign, 15 unverified, 3 adjudicated inconclusive.

| System | Attacks missed | Benign closed | Abstained (scored) | Signature-ambiguous: missed / closed |
|---|---|---|---|---|
| Signature lookup (leave-one-out) | 7/43 = 0.16 [0.08, 0.30] | 15/30 = 0.50 | 0/73 | 7/13, 3/16 |
| Escalate everything | 0/43 | 0/30 | 0/73 | 0/13, 0/16 |
| qwen3:8b alone | 0/43 | 0/30 | 71/73 | 0/13, 0/16 |
| qwen3.5:9b alone | 13/43 = 0.30 | 19/30 = 0.63 | 12/73 | 7/13, 11/16 |
| gemma4:12b alone | 6/43 = 0.14 [0.07, 0.27] | 23/30 = 0.77 | 4/73 | 3/13, 16/16 |
| **gemma4:12b + reviewer** | 3/43 = 0.07 [0.02, 0.19] | 19/30 = 0.63 | 7/73 | 3/13, 16/16 |
| qwen3.5:9b + reviewer | 0/43 | 1/30 | 36/73 | 0/13, 1/16 |

On the 29 dev alerts whose signatures occur with both labels, gemma4:12b alone was right
on 17 where the lookup was wrong, and never the reverse (p < 0.0001). Over all 73 scored
alerts it was 17 against 8 (p = 0.11).

## 4. Reviewer variants (dev only, exploratory)

Same investigator answers; only the reviewer model changes
([report](../results/reports/explore_reviewers/report.md)).

| Reviewer | Attacks missed | Benign closed | Note |
|---|---|---|---|
| gemma4:12b (itself) | 3/43 | 19/30 | |
| gemma4:26b | 3/43 | 17/30 | 3 reviewer calls failed while the model loaded; counted as escalations |
| gpt-oss:20b | 3/43 | 20/30 | 1 reviewer answer ran out of tokens |

gpt-oss:20b missed as many attacks as gemma reviewing itself, but not the same three (2 of
its 3 misses are signature-ambiguous alerts, against all 3 for gemma), so the blind spots
are partly model-specific. Across dev and test, the gemma reviewer approved 28 of 32
correct dismissals and 6 of 15 wrong ones.

## 5. Fix 1 (post-hoc, reverted)

Username repair from the raw log line plus raw excerpts on related alerts, with the
prediction recorded first in
[addendum 2](../preregistration/PREREGISTRATION_ADDENDUM_2.md).

| | Registered | After fix 1 |
|---|---|---|
| harrison, A | 3/75 missed, 9/19 closed | 5/75 missed, 10/19 closed (2 alerts worse, 1 better, p = 1.0) |
| harrison, B | 9/75 missed | 12/75 missed |
| dev, A | 3/43, 19/30 | 3/43, 19/30 |

Not adopted; see [ERROR_ANALYSIS.md](ERROR_ANALYSIS.md).

## 6. Cost

RTX 5080 Laptop GPU (16 GB), 16k context, temperature 0. Building an evidence bundle
takes a fraction of a second; the investigator a median 11.5 s (p90 13.5 s). The reviewer
runs only on proposed dismissals (28 of 109 harrison alerts). The harrison set takes 21
minutes without the reviewer and 24 with it. Median investigator prompt: about 9,900 tokens.

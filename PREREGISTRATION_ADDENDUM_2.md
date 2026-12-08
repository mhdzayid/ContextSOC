# Addendum 2: fix 1 (bundle v6), written before running it

**Outcome (added after the run):** prediction 1 not supported. With the reviewer,
harrison went from 3/75 to 5/75 attacks missed (9/19 to 10/19 benign closed; 2 alerts
worse, 1 better, McNemar p = 1.0); dev was unchanged. Fix 1 was reverted; the published
system is the registered v1. Details: docs/ERROR_ANALYSIS.md, section 7.

**Status: post-hoc.** This change was designed after reading the harrison errors
(docs/ERROR_ANALYSIS.md, section 2). Its harrison numbers are reported next to the
registered result and never replace it. The registered result is the code at git tag
`v1-registered`; `evaluation.prereg --check` refers to that state and fails after this
change by design.

## Change

* `aisoc/logindex/fieldfix.py` (new): when a parsed username occurs in the raw log line
  only inside a longer token, show the whole token (`data:jward` -> `www-data:jward`)
  and keep the parsed value as `username_as_parsed`.
* `aisoc/logindex/store.py`: related alerts also carry `raw_excerpt` (first 240
  characters of the raw line) and the repaired username.
* `aisoc/logindex/bundle.py`: the main alert gets the same username repair;
  `BUNDLE_VERSION` 5 -> 6. Retrieval (which records are found) is unchanged.
* Measured reach: the username repair fires on 1 of 91 dev alerts and 1 of 109
  harrison alerts (the two `su` alerts). The raw excerpt reaches every alert with
  related alerts.

## Runs

gemma4:12b, same prompts, reviewer and settings as registered (temperature 0, seed 1):
dev (`fix1_*_dev`) and harrison (`fix1_*_harrison`), single pass then reviewer.

## Predictions (stated before running)

1. Harrison: `aminer:10093`, `10100`, `10102` (the three registered misses) are escalated.
2. Decisions on other alerts may change because every related alert now carries raw
   text; the direction is not predicted. All changes are reported, in both directions.

## Where it really gets tested

On a scenario the system has not seen (planned: wardbeck), under a new registration.

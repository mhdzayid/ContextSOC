# Results

`runs/<run>/` holds one run: `config.json` (settings and hashes of the code and data used),
`results.jsonl` (one decision per alert), `score.json` and `per_row_activity.csv` (scored
against the answer key) and `run_summary.json`. The two registered harrison runs also keep
`traces/`, with the exact prompts and raw model answers for every alert.

`reports/` holds the generated reports quoted in [docs/RESULTS.md](../docs/RESULTS.md).

Run names: `sp_` investigator alone, `ch_` with the reviewer, `test_` the harrison test,
`_rerun` and `_t07_s<k>` stability runs, `fix1_` the reverted fix, `baseline_` rule-only
baselines.

Data-derived content, licensed CC BY-NC-SA 4.0: see [LICENSE-DATA.md](../LICENSE-DATA.md).

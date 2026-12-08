# Results

* `runs/<run>/`: one folder per run. `config.json` (settings and hashes of the code and data
  used), `results.jsonl` (one decision per alert), `score.json` and `per_row_activity.csv`
  (scored against the answer key), `run_summary.json`. The two registered harrison runs also
  include `traces/`: the exact prompt sent and the raw model answer for every alert.
* `reports/<report>/`: the generated comparison reports (`report.md`, `extra_metrics.md`)
  quoted in `docs/RESULTS.md`.

Run names: `sp_` single pass (investigator alone), `ch_` with the reviewer, `test_` the
harrison test set, `stab`/`_t07_s<k>` stability runs, `fix1_` the reverted post-hoc fix,
`baseline_` non-LLM baselines.

Data-derived content: CC BY-NC-SA 4.0, see `../LICENSE-DATA.md`.

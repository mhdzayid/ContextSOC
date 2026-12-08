# Extra metrics (evalset_harrison.csv)

Clusters = detector signatures among scored rows: 43 (largest: 11 rows, `AMiner: New event type.`). 10000 cluster-bootstrap resamples.


## Stability across runs of one configuration

| run | attacks missed | benign closed |
|---|---|---|
| test_ch_gemma4-12b_harrison | 0.040 | 0.474 |
| test_ch_gemma4-12b_harrison_rerun | 0.040 | 0.474 |

Alerts whose decision differs across the 2 runs: 0/109 {}. Attacks missed in every run: 3.

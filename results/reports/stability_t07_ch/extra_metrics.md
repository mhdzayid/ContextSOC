# Extra metrics (evalset_harrison.csv)

Clusters = detector signatures among scored rows: 43 (largest: 11 rows, `AMiner: New event type.`). 10000 cluster-bootstrap resamples.


## Stability across runs of one configuration

| run | attacks missed | benign closed |
|---|---|---|
| test_ch_gemma4-12b_harrison_t07_s1 | 0.013 | 0.474 |
| test_ch_gemma4-12b_harrison_t07_s2 | 0.053 | 0.421 |
| test_ch_gemma4-12b_harrison_t07_s3 | 0.040 | 0.474 |
| test_ch_gemma4-12b_harrison_t07_s4 | 0.040 | 0.474 |

Alerts whose decision differs across the 4 runs: 9/109 {'unverified': 3, 'benign': 3, 'attack': 3}. Attacks missed in every run: 1.

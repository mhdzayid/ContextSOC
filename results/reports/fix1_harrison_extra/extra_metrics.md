# Extra metrics (evalset_harrison.csv)

Clusters = detector signatures among scored rows: 43 (largest: 11 rows, `AMiner: New event type.`). 10000 cluster-bootstrap resamples.

| run | attacks missed | benign closed | NPV | load (all rows) | per 100 alerts: closed (of which attacks) | s/alert median (p90) | reviewer calls |
|---|---|---|---|---|---|---|---|
| fix1_ch_gemma4-12b_harrison | 5/75 = 0.07 [0.03, 0.15] (clustered [0.01, 0.13]) | 10/19 = 0.53 [0.32, 0.73] (clustered [0.23, 0.80]) | 10/15 = 0.67 [0.42, 0.85] | 0.79 | 21.1 (4.6) | 13.5 (18.86) | 33 |
| test_ch_gemma4-12b_harrison | 3/75 = 0.04 [0.01, 0.11] (clustered [0.00, 0.09]) | 9/19 = 0.47 [0.27, 0.68] (clustered [0.19, 0.75]) | 9/12 = 0.75 [0.47, 0.91] | 0.83 | 17.4 (2.8) | 12.3 (17.78) | 28 |

Paired against `baseline_signature_fit_harrison` (same cluster resamples):

| run | missed: difference [clustered 95%] | closed: difference [clustered 95%] |
|---|---|---|
| fix1_ch_gemma4-12b_harrison | -0.213 [-0.478, 0.044] | -0.105 [-0.455, 0.267] |
| test_ch_gemma4-12b_harrison | -0.240 [-0.494, 0.0] | -0.158 [-0.529, 0.226] |

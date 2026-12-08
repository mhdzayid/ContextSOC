# Extra metrics (evalset_harrison.csv)

Clusters = detector signatures among scored rows: 43 (largest: 11 rows, `AMiner: New event type.`). 10000 cluster-bootstrap resamples.

| run | attacks missed | benign closed | NPV | load (all rows) | per 100 alerts: closed (of which attacks) | s/alert median (p90) | reviewer calls |
|---|---|---|---|---|---|---|---|
| test_ch_gemma4-12b_harrison | 3/75 = 0.04 [0.01, 0.11] (clustered [0.00, 0.09]) | 9/19 = 0.47 [0.27, 0.68] (clustered [0.19, 0.75]) | 9/12 = 0.75 [0.47, 0.91] | 0.83 | 17.4 (2.8) | 12.3 (17.78) | 28 |
| test_sp_gemma4-12b_harrison | 9/75 = 0.12 [0.06, 0.21] (clustered [0.05, 0.23]) | 9/19 = 0.47 [0.27, 0.68] (clustered [0.19, 0.75]) | 9/18 = 0.50 [0.29, 0.71] | 0.74 | 25.7 (8.3) | 11.5 (13.52) | 0 |
| baseline_signature_fit_harrison | 21/75 = 0.28 [0.19, 0.39] (clustered [0.04, 0.52]) | 12/19 = 0.63 [0.41, 0.81] (clustered [0.33, 0.90]) | 12/33 = 0.36 [0.22, 0.53] | 0.64 | 35.8 (19.3) | None (None) | 0 |
| baseline_always_escalate_harrison | 0/75 = 0.00 [0.00, 0.05] (clustered [0.00, 0.00]) | 0/19 = 0.00 [0.00, 0.17] (clustered [0.00, 0.00]) | n/a | 1.00 | 0.0 (0.0) | None (None) | 0 |

Paired against `baseline_signature_fit_harrison` (same cluster resamples):

| run | missed: difference [clustered 95%] | closed: difference [clustered 95%] |
|---|---|---|
| test_ch_gemma4-12b_harrison | -0.240 [-0.494, 0.0] | -0.158 [-0.529, 0.226] |
| test_sp_gemma4-12b_harrison | -0.160 [-0.425, 0.108] | -0.158 [-0.529, 0.226] |
| baseline_signature_fit_harrison | +0.000 [0.0, 0.0] | +0.000 [0.0, 0.0] |
| baseline_always_escalate_harrison | -0.280 [-0.524, -0.043] | -0.632 [-0.895, -0.333] |

### test_sp_qwen3.5-9b_harrison
model `qwen3.5:9b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 4 {'ok': 105, 'invalid_output': 4}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 12/75 = 0.16 [0.09, 0.26] |
| benign closed (analyst spared) | 8/19 = 0.42 [0.23, 0.64] |
| attacks missed, signature-ambiguous rows | 3/3 = 1.00 [0.44, 1.00] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 56/75 = 0.75 [0.64, 0.83] |
| abstained (unknown/inconclusive/error) on scored rows | 16/94 = 0.17 [0.11, 0.26] |
| analyst load on scored rows | 74/94 = 0.79 [0.69, 0.86] |
| cost | median 10.8 s/alert, total 1193.3 s; median prompt 9049 / output 566 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 2 | 0 |
| attack_compromise | 44 | 33 | 11 | 1 | 1 |
| attack_compromise_flood | 10 | 10 | 0 | 2 | 0 |
| attack_recon | 12 | 11 | 1 | 2 | 1 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 11 | 4 | 9 | 1 |
| unverified_unexamined | 15 | 9 | 6 | 7 | 1 |

With the **verdict** mapping: attacks missed 12/75 = 0.16 [0.09, 0.26], benign closed 8/19 = 0.42 [0.23, 0.64], abstained 16/94 = 0.17 [0.11, 0.26].

### test_ch_qwen3.5-9b_harrison
model `qwen3.5:9b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 4 {'ok': 105, 'thesis_invalid_output': 4}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 0/75 = 0.00 [0.00, 0.05] |
| benign closed (analyst spared) | 0/19 = 0.00 [0.00, 0.17] |
| attacks missed, signature-ambiguous rows | 0/3 = 0.00 [0.00, 0.56] |
| benign closed, signature-ambiguous rows | 0/4 = 0.00 [0.00, 0.49] |
| attacks explicitly called attack | 61/75 = 0.81 [0.71, 0.89] |
| abstained (unknown/inconclusive/error) on scored rows | 31/94 = 0.33 [0.24, 0.43] |
| analyst load on scored rows | 94/94 = 1.00 [0.96, 1.00] |
| cost | median 12.2 s/alert, total 1466.5 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 2 | 0 |
| attack_compromise | 44 | 44 | 0 | 8 | 1 |
| attack_compromise_flood | 10 | 10 | 0 | 2 | 0 |
| attack_recon | 12 | 12 | 0 | 2 | 1 |
| benign_examined_confusable | 4 | 4 | 0 | 4 | 0 |
| benign_examined_other | 15 | 15 | 0 | 13 | 1 |
| unverified_unexamined | 15 | 15 | 0 | 13 | 1 |

With the **verdict** mapping: attacks missed 0/75 = 0.00 [0.00, 0.05], benign closed 0/19 = 0.00 [0.00, 0.17], abstained 31/94 = 0.33 [0.24, 0.43].

### Paired comparison against test_sp_qwen3.5-9b_harrison
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| test_ch_qwen3.5-9b_harrison | 94 | 8 | 12 | 0.5034 |

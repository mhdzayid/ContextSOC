### test_ch_gemma4-12b_harrison
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 0 {'ok': 109}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 3/75 = 0.04 [0.01, 0.11] |
| benign closed (analyst spared) | 9/19 = 0.47 [0.27, 0.68] |
| attacks missed, signature-ambiguous rows | 1/3 = 0.33 [0.06, 0.79] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 66/75 = 0.88 [0.79, 0.94] |
| abstained (unknown/inconclusive/error) on scored rows | 13/94 = 0.14 [0.08, 0.22] |
| analyst load on scored rows | 82/94 = 0.87 [0.79, 0.93] |
| cost | median 12.3 s/alert, total 1426.3 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 2 | 0 |
| attack_compromise | 44 | 41 | 3 | 4 | 0 |
| attack_compromise_flood | 10 | 10 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 10 | 5 | 7 | 0 |
| unverified_unexamined | 15 | 8 | 7 | 6 | 0 |

With the **verdict** mapping: attacks missed 3/75 = 0.04 [0.01, 0.11], benign closed 9/19 = 0.47 [0.27, 0.68], abstained 13/94 = 0.14 [0.08, 0.22].

### fix1_ch_gemma4-12b_harrison
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 1 {'ok': 108, 'thesis_unparseable': 1}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 5/75 = 0.07 [0.03, 0.15] |
| benign closed (analyst spared) | 10/19 = 0.53 [0.32, 0.73] |
| attacks missed, signature-ambiguous rows | 1/3 = 0.33 [0.06, 0.79] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 64/75 = 0.85 [0.76, 0.92] |
| abstained (unknown/inconclusive/error) on scored rows | 9/94 = 0.10 [0.05, 0.17] |
| analyst load on scored rows | 79/94 = 0.84 [0.75, 0.90] |
| cost | median 13.5 s/alert, total 1517.4 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 7 | 1 | 2 | 0 |
| attack_compromise | 44 | 40 | 4 | 4 | 1 |
| attack_compromise_flood | 10 | 10 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 9 | 6 | 3 | 0 |
| unverified_unexamined | 15 | 7 | 8 | 5 | 0 |

With the **verdict** mapping: attacks missed 5/75 = 0.07 [0.03, 0.15], benign closed 10/19 = 0.53 [0.32, 0.73], abstained 9/94 = 0.10 [0.05, 0.17].

### test_sp_gemma4-12b_harrison
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 0 {'ok': 109}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 9/75 = 0.12 [0.06, 0.21] |
| benign closed (analyst spared) | 9/19 = 0.47 [0.27, 0.68] |
| attacks missed, signature-ambiguous rows | 3/3 = 1.00 [0.44, 1.00] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 63/75 = 0.84 [0.74, 0.91] |
| abstained (unknown/inconclusive/error) on scored rows | 10/94 = 0.11 [0.06, 0.18] |
| analyst load on scored rows | 76/94 = 0.81 [0.72, 0.88] |
| cost | median 11.5 s/alert, total 1236.1 s; median prompt 9865 / output 622 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 6 | 2 | 2 | 0 |
| attack_compromise | 44 | 37 | 7 | 1 | 0 |
| attack_compromise_flood | 10 | 10 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 10 | 5 | 7 | 0 |
| unverified_unexamined | 15 | 5 | 10 | 3 | 0 |

With the **verdict** mapping: attacks missed 9/75 = 0.12 [0.06, 0.21], benign closed 9/19 = 0.47 [0.27, 0.68], abstained 10/94 = 0.11 [0.06, 0.18].

### fix1_sp_gemma4-12b_harrison
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 109/109 rows have a result, non-ok rows 1 {'ok': 108, 'unparseable': 1}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 12/75 = 0.16 [0.09, 0.26] |
| benign closed (analyst spared) | 10/19 = 0.53 [0.32, 0.73] |
| attacks missed, signature-ambiguous rows | 3/3 = 1.00 [0.44, 1.00] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 59/75 = 0.79 [0.68, 0.86] |
| abstained (unknown/inconclusive/error) on scored rows | 7/94 = 0.07 [0.04, 0.15] |
| analyst load on scored rows | 72/94 = 0.77 [0.67, 0.84] |
| cost | median 12.2 s/alert, total 1309.2 s; median prompt 10592 / output 607 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 6 | 2 | 2 | 0 |
| attack_compromise | 44 | 34 | 10 | 2 | 1 |
| attack_compromise_flood | 10 | 10 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 9 | 6 | 3 | 0 |
| unverified_unexamined | 15 | 4 | 11 | 2 | 0 |

With the **verdict** mapping: attacks missed 12/75 = 0.16 [0.09, 0.26], benign closed 10/19 = 0.53 [0.32, 0.73], abstained 7/94 = 0.07 [0.04, 0.15].

### Paired comparison against test_ch_gemma4-12b_harrison
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| fix1_ch_gemma4-12b_harrison | 94 | 2 | 1 | 1.0 |
| test_sp_gemma4-12b_harrison | 94 | 6 | 0 | 0.0312 |
| fix1_sp_gemma4-12b_harrison | 94 | 9 | 1 | 0.0215 |

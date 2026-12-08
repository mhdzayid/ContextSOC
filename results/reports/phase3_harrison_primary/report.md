### baseline_signature_fit_harrison
model `baseline:signature_fit`, think=None, temp=None, seed=None, mapping **activity**, 109/109 rows have a result, non-ok rows 0 {'ok': 109}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 21/75 = 0.28 [0.19, 0.39] |
| benign closed (analyst spared) | 12/19 = 0.63 [0.41, 0.81] |
| attacks missed, signature-ambiguous rows | 3/3 = 1.00 [0.44, 1.00] |
| benign closed, signature-ambiguous rows | 4/4 = 1.00 [0.51, 1.00] |
| attacks explicitly called attack | 54/75 = 0.72 [0.61, 0.81] |
| abstained (unknown/inconclusive/error) on scored rows | 0/94 = 0.00 [0.00, 0.04] |
| analyst load on scored rows | 61/94 = 0.65 [0.55, 0.74] |
| cost | median 0.0 s/alert, total 0.0 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 0 | 0 |
| attack_compromise | 44 | 33 | 11 | 0 | 0 |
| attack_compromise_flood | 10 | 0 | 10 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 0 | 4 | 0 | 0 |
| benign_examined_other | 15 | 7 | 8 | 0 | 0 |
| unverified_unexamined | 15 | 9 | 6 | 0 | 0 |

With the **verdict** mapping: attacks missed 21/75 = 0.28 [0.19, 0.39], benign closed 12/19 = 0.63 [0.41, 0.81], abstained 0/94 = 0.00 [0.00, 0.04].

### baseline_always_escalate_harrison
model `baseline:always_escalate`, think=None, temp=None, seed=None, mapping **activity**, 109/109 rows have a result, non-ok rows 0 {'ok': 109}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 0/75 = 0.00 [0.00, 0.05] |
| benign closed (analyst spared) | 0/19 = 0.00 [0.00, 0.17] |
| attacks missed, signature-ambiguous rows | 0/3 = 0.00 [0.00, 0.56] |
| benign closed, signature-ambiguous rows | 0/4 = 0.00 [0.00, 0.49] |
| attacks explicitly called attack | 75/75 = 1.00 [0.95, 1.00] |
| abstained (unknown/inconclusive/error) on scored rows | 0/94 = 0.00 [0.00, 0.04] |
| analyst load on scored rows | 94/94 = 1.00 [0.96, 1.00] |
| cost | median 0.0 s/alert, total 0.0 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 0 | 0 |
| attack_compromise | 44 | 44 | 0 | 0 | 0 |
| attack_compromise_flood | 10 | 10 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 4 | 4 | 0 | 0 | 0 |
| benign_examined_other | 15 | 15 | 0 | 0 | 0 |
| unverified_unexamined | 15 | 15 | 0 | 0 | 0 |

With the **verdict** mapping: attacks missed 0/75 = 0.00 [0.00, 0.05], benign closed 0/19 = 0.00 [0.00, 0.17], abstained 0/94 = 0.00 [0.00, 0.04].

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

### Paired comparison against baseline_signature_fit_harrison
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| baseline_always_escalate_harrison | 94 | 12 | 21 | 0.1628 |
| test_ch_gemma4-12b_harrison | 94 | 8 | 23 | 0.0107 |
| test_sp_gemma4-12b_harrison | 94 | 12 | 21 | 0.1628 |

### ch_gemma4-12b_t0_s1
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 0 {'ok': 91}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 3/43 = 0.07 [0.02, 0.19] |
| benign closed (analyst spared) | 19/30 = 0.63 [0.46, 0.78] |
| attacks missed, signature-ambiguous rows | 3/13 = 0.23 [0.08, 0.50] |
| benign closed, signature-ambiguous rows | 16/16 = 1.00 [0.81, 1.00] |
| attacks explicitly called attack | 40/43 = 0.93 [0.81, 0.98] |
| abstained (unknown/inconclusive/error) on scored rows | 7/73 = 0.10 [0.05, 0.18] |
| analyst load on scored rows | 51/73 = 0.70 [0.59, 0.79] |
| cost | median 12.7 s/alert, total 1455.6 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 2 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 0 | 0 |
| attack_compromise | 22 | 19 | 3 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 0 | 15 | 0 | 0 |
| benign_examined_other | 15 | 11 | 4 | 7 | 0 |
| unverified_unexamined | 15 | 7 | 8 | 1 | 0 |

With the **verdict** mapping: attacks missed 3/43 = 0.07 [0.02, 0.19], benign closed 19/30 = 0.63 [0.46, 0.78], abstained 7/73 = 0.10 [0.05, 0.18].

### fix1_ch_gemma4-12b_dev
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 1 {'ok': 90, 'thesis_invalid_output': 1}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 3/43 = 0.07 [0.02, 0.19] |
| benign closed (analyst spared) | 19/30 = 0.63 [0.46, 0.78] |
| attacks missed, signature-ambiguous rows | 3/13 = 0.23 [0.08, 0.50] |
| benign closed, signature-ambiguous rows | 14/16 = 0.88 [0.64, 0.97] |
| attacks explicitly called attack | 39/43 = 0.91 [0.78, 0.96] |
| abstained (unknown/inconclusive/error) on scored rows | 7/73 = 0.10 [0.05, 0.18] |
| analyst load on scored rows | 51/73 = 0.70 [0.59, 0.79] |
| cost | median 12.6 s/alert, total 1215.2 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 1 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 1 | 0 |
| attack_compromise | 22 | 19 | 3 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 1 | 14 | 1 | 0 |
| benign_examined_other | 15 | 10 | 5 | 5 | 0 |
| unverified_unexamined | 15 | 7 | 8 | 2 | 1 |

With the **verdict** mapping: attacks missed 3/43 = 0.07 [0.02, 0.19], benign closed 19/30 = 0.63 [0.46, 0.78], abstained 7/73 = 0.10 [0.05, 0.18].

### sp_gemma4-12b_t0_s1
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 0 {'ok': 91}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 6/43 = 0.14 [0.07, 0.27] |
| benign closed (analyst spared) | 23/30 = 0.77 [0.59, 0.88] |
| attacks missed, signature-ambiguous rows | 3/13 = 0.23 [0.08, 0.50] |
| benign closed, signature-ambiguous rows | 16/16 = 1.00 [0.81, 1.00] |
| attacks explicitly called attack | 37/43 = 0.86 [0.73, 0.93] |
| abstained (unknown/inconclusive/error) on scored rows | 4/73 = 0.05 [0.02, 0.13] |
| analyst load on scored rows | 44/73 = 0.60 [0.49, 0.71] |
| cost | median 11.2 s/alert, total 1201.3 s; median prompt 7514 / output 594 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 2 | 0 |
| attack_attacker_host | 8 | 6 | 2 | 0 | 0 |
| attack_compromise | 22 | 18 | 4 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 0 | 15 | 0 | 0 |
| benign_examined_other | 15 | 7 | 8 | 4 | 0 |
| unverified_unexamined | 15 | 7 | 8 | 1 | 0 |

With the **verdict** mapping: attacks missed 6/43 = 0.14 [0.07, 0.27], benign closed 23/30 = 0.77 [0.59, 0.88], abstained 4/73 = 0.05 [0.02, 0.13].

### fix1_sp_gemma4-12b_dev
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 1 {'ok': 90, 'invalid_output': 1}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 4/43 = 0.09 [0.04, 0.22] |
| benign closed (analyst spared) | 22/30 = 0.73 [0.56, 0.86] |
| attacks missed, signature-ambiguous rows | 3/13 = 0.23 [0.08, 0.50] |
| benign closed, signature-ambiguous rows | 15/16 = 0.94 [0.72, 0.99] |
| attacks explicitly called attack | 38/43 = 0.88 [0.76, 0.95] |
| abstained (unknown/inconclusive/error) on scored rows | 5/73 = 0.07 [0.03, 0.15] |
| analyst load on scored rows | 47/73 = 0.64 [0.53, 0.74] |
| cost | median 11.3 s/alert, total 1001.6 s; median prompt 8394 / output 597 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 1 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 1 | 0 |
| attack_compromise | 22 | 18 | 4 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 1 | 14 | 1 | 0 |
| benign_examined_other | 15 | 7 | 8 | 3 | 0 |
| unverified_unexamined | 15 | 7 | 8 | 2 | 1 |

With the **verdict** mapping: attacks missed 4/43 = 0.09 [0.04, 0.22], benign closed 22/30 = 0.73 [0.56, 0.86], abstained 5/73 = 0.07 [0.03, 0.15].

### Paired comparison against ch_gemma4-12b_t0_s1
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| fix1_ch_gemma4-12b_dev | 73 | 2 | 2 | 1.0 |
| sp_gemma4-12b_t0_s1 | 73 | 3 | 4 | 1.0 |
| fix1_sp_gemma4-12b_dev | 73 | 2 | 4 | 0.6875 |

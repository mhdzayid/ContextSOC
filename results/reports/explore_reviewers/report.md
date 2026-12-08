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

### ch_gemma4-12b_rev-gemma4-26b_t0_s1
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 3 {'challenger_call_error': 3, 'ok': 88}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 3/43 = 0.07 [0.02, 0.19] |
| benign closed (analyst spared) | 17/30 = 0.57 [0.39, 0.73] |
| attacks missed, signature-ambiguous rows | 3/13 = 0.23 [0.08, 0.50] |
| benign closed, signature-ambiguous rows | 14/16 = 0.88 [0.64, 0.97] |
| attacks explicitly called attack | 40/43 = 0.93 [0.81, 0.98] |
| abstained (unknown/inconclusive/error) on scored rows | 10/73 = 0.14 [0.08, 0.23] |
| analyst load on scored rows | 53/73 = 0.73 [0.61, 0.82] |
| cost | median 12.7 s/alert, total 1581.6 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 2 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 0 | 0 |
| attack_compromise | 22 | 19 | 3 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 1 | 14 | 1 | 0 |
| benign_examined_other | 15 | 12 | 3 | 9 | 2 |
| unverified_unexamined | 15 | 9 | 6 | 3 | 1 |

With the **verdict** mapping: attacks missed 3/43 = 0.07 [0.02, 0.19], benign closed 17/30 = 0.57 [0.39, 0.73], abstained 10/73 = 0.14 [0.08, 0.23].

### ch_gemma4-12b_rev-gpt-oss-20b_t0_s1
model `gemma4:12b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 1 {'ok': 90, 'challenger_length_limited': 1}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 3/43 = 0.07 [0.02, 0.19] |
| benign closed (analyst spared) | 20/30 = 0.67 [0.49, 0.81] |
| attacks missed, signature-ambiguous rows | 2/13 = 0.15 [0.04, 0.42] |
| benign closed, signature-ambiguous rows | 15/16 = 0.94 [0.72, 0.99] |
| attacks explicitly called attack | 38/43 = 0.88 [0.76, 0.95] |
| abstained (unknown/inconclusive/error) on scored rows | 9/73 = 0.12 [0.07, 0.22] |
| analyst load on scored rows | 50/73 = 0.68 [0.57, 0.78] |
| cost | median 13.4 s/alert, total 1604.7 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 2 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 1 | 0 |
| attack_compromise | 22 | 19 | 3 | 1 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 1 | 14 | 1 | 0 |
| benign_examined_other | 15 | 9 | 6 | 6 | 1 |
| unverified_unexamined | 15 | 7 | 8 | 1 | 0 |

With the **verdict** mapping: attacks missed 3/43 = 0.07 [0.02, 0.19], benign closed 20/30 = 0.67 [0.49, 0.81], abstained 9/73 = 0.12 [0.07, 0.22].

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

### Paired comparison against ch_gemma4-12b_t0_s1
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| ch_gemma4-12b_rev-gemma4-26b_t0_s1 | 73 | 5 | 3 | 0.7266 |
| ch_gemma4-12b_rev-gpt-oss-20b_t0_s1 | 73 | 3 | 4 | 1.0 |
| sp_gemma4-12b_t0_s1 | 73 | 3 | 4 | 1.0 |

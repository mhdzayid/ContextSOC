### sp_qwen3.5-9b_t0_s1
model `qwen3.5:9b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 2 {'ok': 89, 'invalid_output': 2}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 13/43 = 0.30 [0.19, 0.45] |
| benign closed (analyst spared) | 19/30 = 0.63 [0.46, 0.78] |
| attacks missed, signature-ambiguous rows | 7/13 = 0.54 [0.29, 0.77] |
| benign closed, signature-ambiguous rows | 11/16 = 0.69 [0.44, 0.86] |
| attacks explicitly called attack | 27/43 = 0.63 [0.48, 0.76] |
| abstained (unknown/inconclusive/error) on scored rows | 12/73 = 0.16 [0.10, 0.27] |
| analyst load on scored rows | 41/73 = 0.56 [0.45, 0.67] |
| cost | median 11.8 s/alert, total 1396.5 s; median prompt 7015 / output 583 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 2 | 1 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 2 | 0 |
| attack_compromise | 22 | 12 | 10 | 1 | 0 |
| attack_recon | 12 | 9 | 3 | 0 | 0 |
| benign_examined_confusable | 15 | 4 | 11 | 3 | 0 |
| benign_examined_other | 15 | 7 | 8 | 6 | 2 |
| unverified_unexamined | 15 | 8 | 7 | 4 | 0 |

With the **verdict** mapping: attacks missed 13/43 = 0.30 [0.19, 0.45], benign closed 19/30 = 0.63 [0.46, 0.78], abstained 12/73 = 0.16 [0.10, 0.27].

### ch_qwen3.5-9b_t0_s1
model `qwen3.5:9b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 2 {'ok': 89, 'thesis_invalid_output': 2}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 0/43 = 0.00 [0.00, 0.08] |
| benign closed (analyst spared) | 1/30 = 0.03 [0.01, 0.17] |
| attacks missed, signature-ambiguous rows | 0/13 = 0.00 [0.00, 0.23] |
| benign closed, signature-ambiguous rows | 1/16 = 0.06 [0.01, 0.28] |
| attacks explicitly called attack | 34/43 = 0.79 [0.65, 0.89] |
| abstained (unknown/inconclusive/error) on scored rows | 36/73 = 0.49 [0.38, 0.61] |
| analyst load on scored rows | 72/73 = 0.99 [0.93, 1.00] |
| cost | median 15.4 s/alert, total 1801.9 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 1 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 2 | 0 |
| attack_compromise | 22 | 22 | 0 | 7 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 14 | 1 | 13 | 0 |
| benign_examined_other | 15 | 15 | 0 | 14 | 2 |
| unverified_unexamined | 15 | 15 | 0 | 10 | 0 |

With the **verdict** mapping: attacks missed 0/43 = 0.00 [0.00, 0.08], benign closed 1/30 = 0.03 [0.01, 0.17], abstained 36/73 = 0.49 [0.38, 0.61].

### baseline_signature_loo_russellmitchell
model `baseline:signature_loo`, think=None, temp=None, seed=None, mapping **activity**, 91/91 rows have a result, non-ok rows 0 {'ok': 91}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 7/43 = 0.16 [0.08, 0.30] |
| benign closed (analyst spared) | 15/30 = 0.50 [0.33, 0.67] |
| attacks missed, signature-ambiguous rows | 7/13 = 0.54 [0.29, 0.77] |
| benign closed, signature-ambiguous rows | 3/16 = 0.19 [0.07, 0.43] |
| attacks explicitly called attack | 36/43 = 0.84 [0.70, 0.92] |
| abstained (unknown/inconclusive/error) on scored rows | 0/73 = 0.00 [0.00, 0.05] |
| analyst load on scored rows | 51/73 = 0.70 [0.59, 0.79] |
| cost | median 0.0 s/alert, total 0.0 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 7 | 1 | 0 | 0 |
| attack_compromise | 22 | 16 | 6 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 12 | 3 | 0 | 0 |
| benign_examined_other | 15 | 3 | 12 | 0 | 0 |
| unverified_unexamined | 15 | 9 | 6 | 0 | 0 |

With the **verdict** mapping: attacks missed 7/43 = 0.16 [0.08, 0.30], benign closed 15/30 = 0.50 [0.33, 0.67], abstained 0/73 = 0.00 [0.00, 0.05].

### Paired comparison against sp_qwen3.5-9b_t0_s1
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| ch_qwen3.5-9b_t0_s1 | 73 | 18 | 13 | 0.4731 |
| baseline_signature_loo_russellmitchell | 73 | 10 | 12 | 0.8318 |

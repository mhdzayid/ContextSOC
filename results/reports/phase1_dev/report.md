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

### baseline_always_escalate_russellmitchell
model `baseline:always_escalate`, think=None, temp=None, seed=None, mapping **activity**, 91/91 rows have a result, non-ok rows 0 {'ok': 91}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 0/43 = 0.00 [0.00, 0.08] |
| benign closed (analyst spared) | 0/30 = 0.00 [0.00, 0.11] |
| attacks missed, signature-ambiguous rows | 0/13 = 0.00 [0.00, 0.23] |
| benign closed, signature-ambiguous rows | 0/16 = 0.00 [0.00, 0.19] |
| attacks explicitly called attack | 43/43 = 1.00 [0.92, 1.00] |
| abstained (unknown/inconclusive/error) on scored rows | 0/73 = 0.00 [0.00, 0.05] |
| analyst load on scored rows | 73/73 = 1.00 [0.95, 1.00] |
| cost | median 0.0 s/alert, total 0.0 s; median prompt None / output None tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 0 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 0 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 0 | 0 |
| attack_compromise | 22 | 22 | 0 | 0 | 0 |
| attack_recon | 12 | 12 | 0 | 0 | 0 |
| benign_examined_confusable | 15 | 15 | 0 | 0 | 0 |
| benign_examined_other | 15 | 15 | 0 | 0 | 0 |
| unverified_unexamined | 15 | 15 | 0 | 0 | 0 |

With the **verdict** mapping: attacks missed 0/43 = 0.00 [0.00, 0.08], benign closed 0/30 = 0.00 [0.00, 0.11], abstained 0/73 = 0.00 [0.00, 0.05].

### sp_qwen3-8b_t0_s1
model `qwen3:8b`, think=False, temp=0, seed=1, mapping **activity**, 91/91 rows have a result, non-ok rows 2 {'ok': 89, 'invalid_output': 2}

| metric | value [95% CI] |
|---|---|
| attacks missed (dismissed) | 0/43 = 0.00 [0.00, 0.08] |
| benign closed (analyst spared) | 0/30 = 0.00 [0.00, 0.11] |
| attacks missed, signature-ambiguous rows | 0/13 = 0.00 [0.00, 0.23] |
| benign closed, signature-ambiguous rows | 0/16 = 0.00 [0.00, 0.19] |
| attacks explicitly called attack | 2/43 = 0.05 [0.01, 0.15] |
| abstained (unknown/inconclusive/error) on scored rows | 71/73 = 0.97 [0.91, 0.99] |
| analyst load on scored rows | 73/73 = 1.00 [0.95, 1.00] |
| cost | median 8.7 s/alert, total 794.2 s; median prompt 7001 / output 449 tokens |

| stratum | n | escalated | dismissed | abstained | non-ok |
|---|---|---|---|---|---|
| adjudicated_attack | 1 | 1 | 0 | 1 | 0 |
| adjudicated_inconclusive | 3 | 3 | 0 | 3 | 0 |
| attack_attacker_host | 8 | 8 | 0 | 8 | 1 |
| attack_compromise | 22 | 22 | 0 | 20 | 0 |
| attack_recon | 12 | 12 | 0 | 12 | 0 |
| benign_examined_confusable | 15 | 15 | 0 | 15 | 0 |
| benign_examined_other | 15 | 15 | 0 | 15 | 0 |
| unverified_unexamined | 15 | 15 | 0 | 15 | 1 |

With the **verdict** mapping: attacks missed 0/43 = 0.00 [0.00, 0.08], benign closed 0/30 = 0.00 [0.00, 0.11], abstained 71/73 = 0.97 [0.91, 0.99].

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

### Paired comparison against baseline_signature_loo_russellmitchell
| run | rows | only first correct | only this correct | McNemar p |
|---|---|---|---|---|
| baseline_always_escalate_russellmitchell | 73 | 15 | 7 | 0.1338 |
| sp_qwen3-8b_t0_s1 | 73 | 15 | 7 | 0.1338 |
| sp_qwen3.5-9b_t0_s1 | 73 | 12 | 10 | 0.8318 |
| sp_gemma4-12b_t0_s1 | 73 | 8 | 17 | 0.1078 |

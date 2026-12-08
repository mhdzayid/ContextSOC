# Reproducing the results

Commands are for PowerShell, run from the repository root. Python 3.11 or later.

## 1. Tests (no data, no GPU)

```
python -m pip install -r requirements.txt
python -m unittest discover -s tests -t .
```

## 2. Data

From Zenodo, download the AIT Log Data Set V2.0 archives `russellmitchell.zip` (7.1 GB)
and `harrison.zip` (16.8 GB) from [record 5789064](https://zenodo.org/records/5789064), and
the AIT Alert Data Set files for both scenarios from
[record 8263181](https://zenodo.org/records/8263181). Put the alert files in `data\ait_ads\`
as `<scenario>_wazuh.json` and `<scenario>_aminer.json`.

For each scenario (`russellmitchell`, then `harrison`):

```
python -m groundtruth.extract_dataset --zip <path>\<s>.zip --scenario <s> --md5 <md5 from Zenodo>
python -m aisoc.assets --servers data\ait_lds\<s>\processing\config\servers.yaml --out data\context\<s>\assets.yaml
python -m groundtruth.build_groundtruth --scenario <s>
python -m groundtruth.build_evalset --scenario <s> --out-dir outputs\evalset_rebuilt
python -m aisoc.logindex.build --scenario <s>
```

Every command must exit 0 (`echo $LASTEXITCODE`). Expected counts:

| | russellmitchell | harrison |
|---|---|---|
| alerts after normalisation | 26,003 | 504,298 |
| ground truth: attack | 10,913 | 472,036 |
| unlabelled, examined source | 63 | 283 |
| unlabelled, unexamined source | 14,896 | 31,897 |
| unlabelled, attacker host | 131 | 82 |
| events | 18,315 | 485,888 |
| eval set | 91: 43 attack, 30 benign, 3 inconclusive, 15 unverified | 109: 75 attack, 19 benign, 15 unverified |
| assets.yaml | 21 hosts, attacker removed | 26 hosts, attacker removed |

The rebuilt `.csv` and `.agent_inputs.jsonl` files must equal the committed ones in
`outputs\evalset\` apart from line endings. No output from this means they do:

```
git diff --no-index --ignore-cr-at-eol outputs\evalset\evalset_harrison.csv outputs\evalset_rebuilt\evalset_harrison.csv
```

(repeat for the other three files).

## 3. Runs

Install [Ollama](https://ollama.com) and `ollama pull gemma4:12b` (and `qwen3.5:9b`,
`qwen3:8b` for the dev comparisons). Then:

```
python -m evaluation.prereg --check
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase1.ps1      # dev: baselines and models
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase2a.ps1     # dev: reviewer
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase3.ps1      # harrison test (registered)
powershell -ExecutionPolicy Bypass -File .\scripts\run_stability.ps1   # re-run and sampled seeds
```

On a 16 GB laptop GPU the harrison test (both systems) takes about 45 minutes and all
runs together about a day. Runs write to `outputs\runs\`, reports to `reports\`. The published ones are
in `results\`.

## 4. Your own alerts

Arbitrary alerts have no answer key, so these runs give decisions and evidence, not scores.

```
python -m triage.make_inputs --scenario russellmitchell --sample 20 --seed 7 --out my_inputs\rm_sample20.agent_inputs.jsonl
python -m triage.run_batch --config configs\custom_example.json
```

`make_inputs` also filters by `--ids`, `--start`/`--end`, `--source` and `--signature`.

# Data pipeline: raw dataset → ground truth → evaluation sets

Windows, Python 3.11. **Run every command from the project root** (the folder that
contains this file). All relative paths resolve from the current working directory,
and every script prints the absolute paths it actually used.

## Run order (PowerShell, from the project root)

```
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -t .
# copy the 4 AIT-ADS alert files into data\ait_ads\ (exact names: <scenario>_wazuh.json, <scenario>_aminer.json)
.\.venv\Scripts\python.exe -m groundtruth.extract_dataset --zip "<path>\russellmitchell.zip" --scenario russellmitchell --md5 <md5 from Zenodo>
.\.venv\Scripts\python.exe -m groundtruth.extract_dataset --zip "<path>\harrison.zip" --scenario harrison --md5 <md5 from Zenodo>
.\.venv\Scripts\python.exe -m aisoc.assets --servers data\ait_lds\russellmitchell\processing\config\servers.yaml --out data\context\russellmitchell\assets.yaml
.\.venv\Scripts\python.exe -m aisoc.assets --servers data\ait_lds\harrison\processing\config\servers.yaml --out data\context\harrison\assets.yaml
.\.venv\Scripts\python.exe -m groundtruth.build_groundtruth --scenario russellmitchell
.\.venv\Scripts\python.exe -m groundtruth.build_groundtruth --scenario harrison
.\.venv\Scripts\python.exe -m groundtruth.build_evalset --scenario russellmitchell
.\.venv\Scripts\python.exe -m groundtruth.build_evalset --scenario harrison
Get-FileHash outputs\evalset\*.csv, outputs\evalset\*.jsonl -Algorithm SHA256
```

After each command `echo $LASTEXITCODE` must print `0`. Compare every count and hash with
**Expected results** below; stop at the first difference. The generated files are then the
frozen reference: **do not edit them**.

## Folder layout

```
ContextSOC\                          project root
  requirements.txt                   PyYAML only
  README_PIPELINE.md                 this file
  aisoc\                             AGENT-SAFE: never reads labels, rules or ground truth
    normalise.py                     alert files -> one Alert record (used by agent AND evaluator)
    assets.py                        raw servers.yaml -> sanitised asset inventory for the agent
  groundtruth\                       EVALUATOR-ONLY: the agent must never import this
    _io.py                           shared path, line-reading and check helpers
    extract_dataset.py               scenario zip -> data\ait_lds\<scenario>\
    build_groundtruth.py             alerts + labels -> per-alert ground-truth status
    build_evalset.py                 ground truth -> answer key + agent inputs
    overrides.csv                    analyst adjudications (reason + evidence required)
  tests\test_pipeline.py             python -m unittest discover -s tests -t . -v
  data\                              you create; git-ignored
    ait_ads\                         the 4 AIT-ADS alert files (you copy them here)
    ait_lds\<scenario>\              written by extract_dataset
    context\<scenario>\assets.yaml   written by aisoc.assets (agent-visible)
  outputs\                           git-ignored
    groundtruth\                     groundtruth_<s>.csv + .summary.json   (evaluator-only)
    evalset\                         evalset_<s>.csv (evaluator-only answer key)
                                     evalset_<s>.agent_inputs.jsonl (what the agent sees)
                                     evalset_<s>.manifest.json
```

## Agent context (run once per scenario, after extraction)

The raw `servers.yaml` names the attacker host and carries testbed metadata, so the agent
must only ever read the sanitised copy:

```
.\.venv\Scripts\python.exe -m aisoc.assets --servers data\ait_lds\russellmitchell\processing\config\servers.yaml --out data\context\russellmitchell\assets.yaml
```

Expect 21 hosts retained (26 for harrison), `host removed : attacker_0`, and `PASS`.

`normalise.py` lives in `aisoc\`, not `groundtruth\`, because the agent needs it at
runtime. If it lived in the evaluator package, the agent would have to import the
package that reads labels. `tests\test_pipeline.py` fails if anything in `aisoc\` imports
`groundtruth`.

## Download integrity

`extract_dataset` prints the zip's MD5 before extracting. Compare it with the MD5 shown for
that file on the Zenodo record page, or pass it with `--md5 <value>` and a mismatch stops the
run (exit 1). Use the original Zenodo scenario zips. The earlier `*_subset.zip` and
`*_logs.zip` files each hold only half of a scenario, so each one alone correctly fails the
completeness check.

## Exit codes (all scripts)

| code | meaning |
|---|---|
| 0 | all critical checks passed |
| 1 | a critical check failed; outputs are marked FAILED and must not be used |
| 2 | missing input, bad argument, or refused overwrite |

In PowerShell, check with `echo $LASTEXITCODE` straight after a command.
Existing outputs are never overwritten silently: re-running refuses (exit 2) unless you
pass `--overwrite`. What `--overwrite` then does differs by script:

- `build_groundtruth`, `build_evalset`, `aisoc.assets`: the previous file is kept as
  `<name>.<timestamp>.bak`.
- `extract_dataset`: files are re-extracted **in place, with no backup**. They are copies of
  the zip, which can always be extracted again; nothing else is deleted.

## Ground-truth statuses

| status | meaning | used in evaluation as |
|---|---|---|
| `attack` | matched line(s) carry publisher labels | attack (publisher) |
| `unlabelled_examined` | matched in one of the 8 sources the labelling rules examined; no label | benign (publisher convention; strongest benign label) |
| `unlabelled_unexamined` | source never examined by any labelling rule | `unverified`: **not scored** (the publisher established nothing) |
| `unlabelled_attacker_host` | unexamined, but involves the attacker host's IP | attack (attacker-IP rule); reported separately |
| `ambiguous` | identical text on several lines, labels disagree | excluded |
| `unmatched` | should be findable in an examined source but is not | excluded |

## What the evaluation scores

Two different questions are kept apart:

- **Primary: `eval_label`.** Was the activity behind the alert attack-related? Values are
  `attack`, `benign`, `inconclusive` (scored) and `unverified` (not scored). The agent's
  four-way answer maps onto it: `malicious_true_positive` -> attack,
  `benign_true_positive` / `false_positive` -> benign, `inconclusive` -> inconclusive.
- **Secondary: `disposition`.** Did the *detector* correctly describe what happened (benign
  true positive vs false positive)? The script leaves it empty on every row. It is never
  derived from `eval_label`, and it is not needed for the primary evaluation.

### Annotating dispositions (optional, later)

Only needed to report benign-true-positive vs false-positive performance.

- Never edit the generated answer key. Annotate in a separate file,
  `annotations\dispositions_<scenario>.csv`, with columns
  `alert_id, disposition, rationale, evidence, annotator, date`.
- Judge from the alert's exact meaning, its triggering log line and the surrounding raw logs,
  **not** from the agent's retrieval output, which would let the system shape its own grading.
- Where the evidence cannot settle it, leave `disposition` blank and write why in
  `rationale`. Do not force a judgement. Leave `unverified` rows out.
- **Annotate harrison only after prompts and retrieval are frozen.** Reading its alerts and
  answers earlier would compromise it as held-out test data. russellmitchell (dev) can be
  annotated at any time.

The `in-sample shortcut diagnostic` lines in the evalset output are fitted on the same rows
they are measured on. They show how separable a set is, not how a baseline would perform.

Report every metric **per stratum**. Never pool them into a single accuracy.
russellmitchell is the **dev** scenario (iterate freely). harrison is the **held-out test**
scenario: run it once, and do not tune prompts on it.

## Expected results

Measured on 2026-10-12 under Python 3.11.16 and 3.13, with identical outputs from both.
The input was the same AIT-ADS alert files plus the labelled logs. Counts must match
yours exactly. Hashes are listed where they must match too.

**extract_dataset**: `label files present - 8 label files` and `[PASS] no adversary-side
files written`. File and MB totals depend on `--logs` and are not fixed.

**build_groundtruth**: 11 checks, all PASS, 0 warnings. One check confirms that the
labelling rules and the label files name the **same set** of 8 examined sources. Of the DNS
mappings, russellmitchell has 6 on the client leg and 12 on the forwarded leg, which needs a
logged `forwarded <name> to <upstream>` line (`mapping_method` says which).

| | russellmitchell | harrison |
|---|---|---|
| alerts after normalisation | 26,003 | 504,298 |
| fast.log twins dropped / orphans kept | 9,186 / 0 | 67,384 / 27 |
| duplicates merged (wazuh / aminer) | 9,791 / 164 | 21,709 / 18 |
| attack | 10,913 | 472,036 |
| unlabelled_examined | 63 | 283 |
| unlabelled_unexamined | 14,896 | 31,897 |
| unlabelled_attacker_host | 131 | 82 |
| ambiguous / unmatched | 0 / 0 | 0 / 0 |
| DNS median skew | 0.207 s | 0.497 s |
| runtime / peak memory (measured here) | ~5 s | ~65 s / 2.4 GB |

The ground-truth CSV hash depends on which UNexamined logs you extracted, because it
records where unexamined alerts were located. So compare its counts, not its hash.

**build_evalset**: these files are fully determined by the alert files, the ground-truth
statuses and labels, the event grouping, `overrides.csv`, the record order and the seed. They
do NOT depend on which unexamined logs you extracted. With the same inputs the hashes must
match exactly.

| | russellmitchell (dev) | harrison (test) |
|---|---|---|
| events (all alerts grouped) | 18,315 | 485,888 |
| events selected | 91: 43 attack, 30 benign, 3 inconclusive, 15 unverified | 109: 75 attack, 19 benign, 15 unverified |
| warnings | 1 (`wpscan x5`, the WPScan user agent in raw logs) | 2 (`wpscan x3`; in-sample signature diagnostic 0.968) |

Full SHA-256 values, as `Get-FileHash` prints them:

| file | SHA-256 |
|---|---|
| `evalset_russellmitchell.csv` | `441AD2518B5AA7BC3F696AD2D529DF1205CC414A6758F48EE1EA81690B05A060` |
| `evalset_russellmitchell.agent_inputs.jsonl` | `7F7FDC95CF0788D6192C4CA7CF946BA5CB295002642279ECB4F8EEE9F0AADE55` |
| `evalset_harrison.csv` | `083D893E8A335929B9640F8F9866E66CC47AADE6DB44061FE2277C2712ED65BD` |
| `evalset_harrison.agent_inputs.jsonl` | `06A4B759EBD570AC53A41C1EEC3F52D28010FC5D04299E937CD40B9D253882A4` |

If a count differs, do not continue. Send the `.summary.json` or `.manifest.json` of that
step.

## Review log

External reviews of this pipeline (GPT, 12 Oct, two rounds) and what changed. Rows marked
**test** have a regression test that fails on the code before the fix; the others are
documentation or definition changes, checked by reading, not by a test.

| Finding | Fix | Evidence |
|---|---|---|
| Unexamined events were scored as benign | `unverified`, not scored | test |
| Activity label vs detector correctness conflated | Scoring defined (manifest `scoring`, this README) | definition |
| Edited alert files passed the consistency check | sha256 check against the ground-truth summary | test |
| fast/eve twin key ignored addresses, then ports, protocol and sensor | Full connection identity + sensor in the key | 2 tests; no real-data change |
| DNS fallback accepted any packet with the resolver's address | Forwarded leg needs a logged `forwarded <name> to <upstream>` | 2 tests; no real-data change |
| DNS ties picked the first candidate | Disagreeing candidates make the alert `ambiguous` | test |
| One flow's different DNS questions were merged into one event | Events are per transaction; disagreeing groups excluded | test; +148 / +387 events |
| `.gz` rotations failed the independent re-read | Re-read decompresses | test |
| Examined-source check compared counts only | Compares the sets | by reading |
| Runbook said dispositions were pre-filled; hashes abbreviated; "depends only on counts"; backups promised for every script | Corrected here and in the runbook | by reading |
| 0.954 / 0.968 presented like a baseline result | Renamed "in-sample shortcut diagnostic" | by reading |


# ContextSOC

**Local, pre-registered LLM triage for SOC alerts.** A 12B model running on a laptop GPU
reads a security alert, gathers the surrounding logs, and decides whether a human needs
to look. A second, independent model pass must agree before any alert is closed.

On a held-out scenario it had never seen, with the test written down before it ran:

| System (harrison test set: 75 attack, 19 benign alerts) | Attacks missed | Benign alerts closed | Closures that were benign (NPV) |
|---|---|---|---|
| **ContextSOC: gemma4:12b + fresh-context reviewer** | **3 / 75 = 0.04** [0.01, 0.11] | 9 / 19 = 0.47 [0.27, 0.68] | 9 / 12 = 0.75 |
| Same model, no reviewer | 9 / 75 = 0.12 [0.06, 0.21] | 9 / 19 = 0.47 | 9 / 18 = 0.50 |
| Signature lookup learned on the dev scenario | 21 / 75 = 0.28 [0.19, 0.39] | 12 / 19 = 0.63 | 12 / 33 = 0.36 |
| Escalate everything | 0 / 75 | 0 / 19 | n/a |

95% Wilson intervals in brackets. Paired exact McNemar test against the signature lookup:
p = 0.011; reviewer against no reviewer: 6 attacks caught, 0 lost, p = 0.031. About 12 s
per alert on an RTX 5080 Laptop GPU (16 GB). Fully local: no cloud models, no API calls.

All numbers, caveats and per-category tables: [docs/RESULTS.md](docs/RESULTS.md).
Why the remaining attacks are missed: [docs/ERROR_ANALYSIS.md](docs/ERROR_ANALYSIS.md).

---

## The problem

A security operations centre (SOC) receives far more alerts than analysts can read, and
most are harmless. Closing harmless alerts automatically saves work; closing a real attack
lets it continue unseen. So a triage system has to be judged on two numbers together:
how many attacks it lets through, and how much work it actually removes. A system that
escalates everything misses nothing and saves nothing.

## How it works

```mermaid
flowchart LR
    subgraph BUILD["Build, once per scenario (no AI)"]
        L["AIT-LDSv2 logs<br/>25.5M lines"] --> IDX["Log index<br/>SQLite, entities, no labels"]
        A["AIT-ADS alerts<br/>Wazuh · Suricata · AMiner"] --> N["Normalised alerts"]
    end
    subgraph TRIAGE["Triage, per alert (about 12 s)"]
        N --> B["Evidence bundle<br/>trigger line, nearby events,<br/>related alerts, cutoff alert + 1 h"]
        IDX --> B
        B --> I["Investigator<br/>gemma4:12b, JSON, cites evidence IDs"]
        I -->|"malicious / unknown / error"| ESC["ESCALATE to analyst"]
        I -->|"benign"| R["Reviewer<br/>fresh context, sees evidence and claims,<br/>not the investigator's reasoning"]
        R -->|"benign"| DIS["DISMISS"]
        R -->|"malicious / unknown / error"| ESC
    end
    subgraph EVAL["Evaluate (labels never reach the agent)"]
        GT["Ground truth from<br/>publisher log labels"] --> S["Scorer · baselines ·<br/>pre-registered test"]
        ESC --> S
        DIS --> S
    end
```

1. **Evidence, not guesses.** For each alert, `aisoc/logindex/bundle.py` pulls the exact log
   line that fired it, nearby events on the same host, other events and alerts that share an
   IP, user or process, and the same account on other hosts. Nothing later than one hour
   after the alert is used, and the bundle is capped at 24,000 characters.
2. **Investigator.** gemma4:12b (via Ollama) judges two things separately: did the rule fire
   correctly, and was the activity malicious, benign or unknown. Every claim must cite
   evidence records by ID; the output is forced into a JSON schema and validated.
3. **Reviewer, only for proposed dismissals.** A second call, in a fresh context, sees the
   same evidence and the proposed decision with its cited claims, but not the investigator's
   reasoning. It checks grounding, basis, actor, context and coverage
   ([triage/challenge.py](triage/challenge.py)).
4. **A fixed rule decides.** An alert is closed only if both say benign. Unknown, any
   disagreement, invalid output or a failed call all escalate.
5. **Everything is recorded:** the exact prompts, raw answers, timings and hashes of the code
   and data that produced each decision.

## What the results show

* **Rule names mislead across environments.** 10 of the signature lookup's 21 misses are a
  single signature, DNS queries to `.biz`. On the dev scenario these were benign; on
  harrison, `.biz` is the attacker's exfiltration domain. The model escalated all ten,
  judging the queries from the surrounding evidence rather than the rule name.
* **A fresh-context second opinion cuts misses without costing closures here.** Misses fell
  from 9 to 3 while benign closures stayed at 9/19. In four further runs with sampling
  turned on, the reviewer version missed 1, 4, 3 and 3 of 75, against 11, 9, 9 and 9 for
  the model alone with the same seeds.
* **It only works with a capable model.** With qwen3.5:9b, the same reviewer blocked
  almost every dismissal on both scenarios, which is the same as escalating everything.
  qwen3:8b abstained (unknown or invalid output) on 71 of 73 scored dev alerts.
* **The result reproduces.** An identical re-run gave the same decision on all 109 alerts.

## What it still misses, and why

The three missed attacks are the session set-up that follows one privilege escalation
(`su` from the web-server account `www-data` to the user `jward`, logged in the same
second). The system escalated the `su` alert itself. The three follow-on events (a new
login session, a new login parameter combination, a user service starting) each look like
routine session activity; they are malicious only in combination with that earlier alert. ContextSOC judges
each alert on its own, with no memory of what it already escalated.

A post-hoc fix that made the related `su` alert more readable (repairing a username that
Wazuh's parser had truncated to `data:jward`, and adding raw log text to related alerts) was
tested with its prediction recorded beforehand. It did not help (5/75 missed) and was
reverted. The gap is correlation, not readability: see
[docs/ERROR_ANALYSIS.md](docs/ERROR_ANALYSIS.md).

## How the evaluation was kept honest

* **Labels are never visible to the agent.** Agent code (`aisoc/`, `triage/`) and evaluator
  code (`groundtruth/`, `evaluation/`) are separate packages; a unit test fails if `aisoc/`
  imports the ground-truth code, and `triage/` imports neither. The log index never reads
  the dataset's label files.
* **Unlabelled is not benign.** Alerts from logs the dataset publishers never labelled are
  reported as "unverified" and never scored as benign.
* **Dev and test are different scenarios.** Prompts and the reviewer were developed on
  russellmitchell (91 alerts) and tested once on harrison (109 alerts).
* **Pre-registered.** [PREREGISTRATION.md](PREREGISTRATION.md) fixed the primary system,
  comparators, metrics and expectations, with the sha256 of 19 files, before harrison was
  run. `python -m evaluation.prereg --check` verifies those files are unchanged. Later runs
  are declared in addenda before they ran.
* **Baselines first.** Every result sits next to "escalate everything" and a signature lookup,
  so an LLM only counts where it beats a free rule.
* **Uncertainty reported, not hidden.** Wilson intervals, exact McNemar tests, and a cluster
  bootstrap over detector signatures. The clustered 95% interval for the miss-rate difference
  against the signature lookup is [-0.49, 0.00]: the advantage holds, including with the
  `.biz` signature removed (3/65 against 11/65 missed), but the evidence is moderate.

## Quick start

Requirements: Windows with PowerShell (the run scripts), Python 3.11 or 3.12, and for model
runs [Ollama](https://ollama.com) with `ollama pull gemma4:12b`.

**1. Run the tests (no data, no GPU, under a minute)**

```
python -m pip install -r requirements.txt
python -m unittest tests.test_pipeline tests.test_logindex tests.test_dns_ranking tests.test_phase1 tests.test_extra_metrics tests.test_make_inputs tests.test_publish_tools test_investigate_v3
```

They include a full pipeline run against a small built index with a fake model server.

**2. Reproduce the published numbers (about half a day, mostly downloads)**

Download from Zenodo: the AIT Log Data Set V2.0 archives `russellmitchell.zip` (7.1 GB)
and `harrison.zip` (16.8 GB), and the AIT Alert Data Set alert files for both scenarios.
Then, from the repository root:

```
# data preparation (details and expected counts: docs/pipeline.md)
python -m groundtruth.extract_dataset --zip "<path>\russellmitchell.zip" --scenario russellmitchell --md5 <md5 from Zenodo>
python -m groundtruth.extract_dataset --zip "<path>\harrison.zip" --scenario harrison --md5 <md5 from Zenodo>
python -m aisoc.assets --servers data\ait_lds\russellmitchell\processing\config\servers.yaml --out data\context\russellmitchell\assets.yaml
python -m aisoc.assets --servers data\ait_lds\harrison\processing\config\servers.yaml --out data\context\harrison\assets.yaml
python -m groundtruth.build_groundtruth --scenario russellmitchell
python -m groundtruth.build_groundtruth --scenario harrison
python -m aisoc.logindex.build --scenario russellmitchell
python -m aisoc.logindex.build --scenario harrison

# check the frozen eval sets and the registered code
python -m evaluation.prereg --check

# the main results
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase1.ps1     # dev: baselines + 3 models
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase2a.ps1    # dev: reviewer
powershell -ExecutionPolicy Bypass -File .\scripts\run_phase3.ps1     # harrison: the registered test
```

The eval sets in `outputs/evalset/` are the frozen references. To verify them, rebuild with
`python -m groundtruth.build_evalset --scenario <s> --out-dir outputs\evalset_rebuilt` and
compare the sha256 of the `.csv` and `.agent_inputs.jsonl` files (the harrison files and the
russellmitchell answer key are also listed in `PREREGISTRATION.json`).

**3. Triage alerts of your own choice (decisions, not scores)**

```
python -m triage.make_inputs --scenario russellmitchell --sample 20 --seed 7 --out my_inputs\rm_sample20.agent_inputs.jsonl
python -m triage.run_batch --config configs\custom_example.json
```

`make_inputs` also takes `--ids`, `--start/--end`, `--source` and `--signature`. Arbitrary
alerts have no answer key, so these runs produce decisions and evidence traces, not scores.

## Repository layout

```
aisoc/            agent side: alert normaliser, log index and evidence bundles, knowledge layer (off)
triage/           batch runner, reviewer, input builder, transport-failure re-queue
evaluation/       scorer, extra metrics, baselines, pre-registration check (evaluator side)
groundtruth/      dataset extraction, ground truth, eval-set builder (evaluator side)
configs/          one JSON config per experiment
scripts/          PowerShell run scripts for each experiment
tests/            unit and end-to-end tests with small fixtures
outputs/evalset/  frozen dev and test sets (alert IDs, agent inputs, answer keys, manifests)
results/          scores, per-alert decisions and reports for every run; traces for the test runs
docs/             results, error analysis, data pipeline, log index, experiment notes
legacy/           earlier single-alert experiment scripts, kept for history
investigate_local_v3.py   the frozen investigator prompt and output schema
```

## Limitations

**Observed**

* Synthetic testbed data (AIT-LDSv2), two scenarios from one dataset family, one held-out
  test. Transfer to production SOC traffic is untested.
* 19 benign alerts in the test set, so closure rates are imprecise; the test set is
  attack-heavy (80% of labelled alerts), so NPV will not carry over to a benign-heavy queue.
* 3 of 12 closures on the test set were attacks. This is not safe for unattended
  auto-closing; even with zero errors, about 60 closures would be needed to put the 95%
  upper bound on the closure error rate below 5% (rule of three).
* Alert-level triage only: no memory across alerts and no incident grouping (the cause of
  the remaining misses).
* The reviewer is the same model as the investigator, so some blind spots are shared: it
  approved 28 of 32 correct dismissals and 6 of 15 wrong ones across dev and test.
* The reviewer's checklist was written after reading the dev-set misses; harrison is the
  only unbiased measurement of it.

**Untested**

* Robustness to prompt injection through attacker-controlled log fields (URLs, user
  agents, DNS names, usernames).
* Other model families as investigator; larger models than fit on a 16 GB GPU.
* Real analyst use: whether the saved evidence and reasoning speed up review.

**Claims this project does not make:** that it misses "under 5%" of attacks (the 95% upper
bound is 11%); that it is safe to auto-close; that it would perform the same on other
networks or real traffic; that it replaces analysts.

## Roadmap (version 2)

1. **Case context and incident triage:** tell the model what the system already escalated
   on the same host or user, group alerts into incidents, and report incident-level scores.
2. **A fresh pre-registered scenario** (wardbeck) to validate every change.
3. **Prompt-injection stress test** on the frozen system: attacker-controlled log fields,
   2×2 design (field defences on/off × reviewer on/off).
4. **MCP server** exposing the log index read-only, with the time cutoff enforced server-side
   and typed results (records, empty, not searched, capped, error).
5. **Scored ATT&CK mapping and Sigma rules** for the quiet attack steps.

## Relation to prior work

The task and several design ideas follow *From Investigation Failures to Reliable SOC
Agents: Understanding and Improving LLM-Based Alert Triage* (Tsegai, Kantchelian, Yao, Gao;
arXiv:2610.10608), which uses the same datasets: separate-context challenge of a committed
decision, and a higher evidence bar for dismissal. Differences: fully local models, a
held-out scenario, labels limited to publisher-labelled sources, pre-registration, and
rule-only baselines. Notes on reproducing and comparing: [docs/ALERT_BENCH_NOTES.md](docs/ALERT_BENCH_NOTES.md).

## Data, licences and citation

* **Code:** MIT ([LICENSE](LICENSE)).
* **Data-derived files** (`outputs/evalset/`, `results/`): derived from AIT-LDSv2
  (CC BY-NC-SA 4.0) and AIT-ADS (CC BY 4.0), distributed under CC BY-NC-SA 4.0
  ([LICENSE-DATA.md](LICENSE-DATA.md)). The raw datasets are not included; download them
  from Zenodo.

If you use the data, cite the dataset authors:

* M. Landauer, F. Skopik, M. Frank, W. Hotwagner, M. Wurzenberger, A. Rauber.
  *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems.* IEEE TDSC
  20(4), 2023. doi:10.1109/TDSC.2022.3201582. Data: doi:10.5281/zenodo.5789064.
* M. Landauer, F. Skopik, M. Wurzenberger. *Introducing a New Alert Data Set for Multi-Step
  Attack Analysis.* CSET 2024. doi:10.1145/3675741.3675748. Data: zenodo.org/records/8263181.

## Development note

Built with the help of AI coding assistants. Every experiment was run, and every number
above produced, on the author's own hardware; the traces behind them are in `results/`.

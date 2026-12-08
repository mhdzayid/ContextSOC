# ContextSOC

ContextSOC is a prototype of the alert-triage step in an AI-assisted SOC. It takes alerts
from the detectors (Wazuh, Suricata, AMiner), gathers the related log evidence, and uses two
LLM roles: an **investigator** that judges each alert, and a **reviewer** that must agree
before any alert is closed. Everything else goes to an analyst.

It is built and tested on two public datasets from the AIT Austrian Institute of Technology:
**AIT-LDSv2** (the raw logs of a simulated company network under attack) and **AIT-ADS** (the
alerts raised on those logs). Both roles run locally on a laptop GPU (gemma4:12b via Ollama),
with no cloud calls.

## Why an AI SOC

Attackers now use AI to automate reconnaissance, phishing and exploit development, and
attacks move faster than people can triage them. CrowdStrike's *Agentic SOC Guide* reports
that AI-enabled adversaries increased attacks by 89% year over year, and that the fastest
eCrime breakout time in 2025 was 27 seconds (citing its 2026 Global Threat Report). Its
argument: a SOC that runs at human speed cannot keep up, so AI agents should take over the
high-volume work, starting with alert triage, while analysts stay in command.

ContextSOC is a small, measured version of that first step: an AI triage agent with the
safeguards the guide asks for.

| The guide's principle | In ContextSOC |
|---|---|
| Automate triage: add context to alerts and suppress false positives, while humans validate escalations | An evidence bundle per alert; benign alerts can be closed (9 of 19 on the test), and anything uncertain goes to an analyst |
| Keep humans in command: bounded autonomy, recommending kept apart from acting | The system only recommends dismiss or escalate and never acts on hosts; a dismissal needs two independent model calls to agree |
| Every decision explainable and traceable to its data | Each finding cites evidence records, and every prompt and answer is saved in `results/` |
| Rule-based automation for deterministic tasks, agents for context-dependent ones | A signature lookup is the rules baseline: fine on familiar alerts, but on a new network it missed 21 of 75 attacks, against 3 for the model |
| Measure fewer missed detections and fewer false positives | Attacks missed and benign alerts closed are the two headline metrics, on a held-out scenario |
| Protect the AI itself, for example against prompt injection | Not yet tested; on the roadmap |
| Investigation and correlation also have high automation potential | The 3 remaining misses are a correlation problem; incident grouping is version 2 |

The guide describes a whole platform: many cooperating agents, threat intelligence and
automated response across real enterprise data. ContextSOC covers one step, alert triage,
with two model roles, on a simulated network, running on a laptop.

Source: CrowdStrike, [*The Agentic SOC Guide: A Four-Step Journey to AI-Powered Security
Operations*](https://www.crowdstrike.com/en-us/resources/guides/agentic-soc-guide-journey-to-ai-powered-secops/), 2026.
## Result

Tested once on a held-out scenario, with the test design registered before the run:

| harrison test: 75 attacks, 19 benign | Attacks missed | Benign closed | Closures that were benign |
|---|---|---|---|
| **gemma4:12b + reviewer** | **3/75** (4%, 95% CI 1-11%) | 9/19 | 9/12 |
| gemma4:12b alone | 9/75 | 9/19 | 9/18 |
| signature lookup learned on the dev scenario | 21/75 | 12/19 | 12/33 |
| escalate everything | 0/75 | 0/19 | - |

Against the signature lookup: p = 0.011 (exact McNemar). The reviewer caught 6 attacks and
lost none (p = 0.031). About 12 s per alert on an RTX 5080 Laptop GPU. Full tables:
[docs/RESULTS.md](docs/RESULTS.md).

## How it works

```mermaid
flowchart LR
    L[(Log index)] --> B
    A[Alert] --> B[Evidence bundle]
    B --> I[Investigator<br/>gemma4:12b]
    I -->|malicious or unknown| E[Escalate]
    I -->|benign| R[Reviewer<br/>fresh context]
    R -->|benign| D[Dismiss]
    R -->|anything else| E
```

1. The defender logs are indexed in SQLite. For each alert, the evidence bundle holds the
   line that fired it, nearby events sharing an IP, user or process, related alerts and the
   same account on other hosts, up to one hour after the alert and 24,000 characters.
2. The investigator answers in a fixed JSON schema and cites the evidence records it relies on.
3. Proposed dismissals go to a reviewer: a new call that sees the evidence and the cited
   claims but not the investigator's reasoning.
4. Unknown, disagreement, invalid output or a failed call all escalate.

Details: [docs/DESIGN.md](docs/DESIGN.md).

## Evaluation

- Dataset: AIT-LDSv2 logs with AIT-ADS alerts. Prompts and the reviewer were developed on
  russellmitchell (91 alerts) and tested once on harrison (109).
- The agent code never sees labels. Alerts from log sources the publishers never labelled
  are reported as unverified, never scored as benign.
- The system, comparisons and expected results were registered before the test, with
  hashes of the files that shape the result. `python -m evaluation.prereg --check`
  confirms they are unchanged.
- Every result sits next to rule-only baselines, with Wilson intervals, exact McNemar tests
  and a bootstrap over detector signatures. Clustered by signature, the miss-rate
  difference against the lookup is -0.24 [-0.49, 0.00]: the advantage holds, but only
  moderately.

## Run it

```
python -m pip install -r requirements.txt
python -m unittest discover -s tests -t .
```

The tests need no data or GPU. Reproducing the numbers needs the two datasets (about 24 GB)
and [Ollama](https://ollama.com): see [docs/REPRODUCE.md](docs/REPRODUCE.md), which also shows
how to triage alerts of your choice.

## Layout

```
aisoc/             alert normaliser, asset inventory, log index, evidence bundles
triage/            batch runner, reviewer, input builder
evaluation/        scorer, baselines, extra metrics, pre-registration check
groundtruth/       dataset extraction, ground truth, eval sets (evaluator only)
investigate_local_v3.py   investigator prompt and schema
configs/ scripts/ tests/
outputs/evalset/   frozen dev and test sets
results/           every run and report behind the numbers
preregistration/   the registration and its addenda
```

## Limitations

- **3 of 75 test attacks were missed**, so 3 of the 12 alerts it closed were attacks: not
  safe for unattended auto-closing. All three are the login session that followed a
  privilege escalation (`su` from the web-server account `www-data` to a user). The system
  escalated the `su` alert itself, but it judges each alert alone, so the follow-on events
  looked like an ordinary login. Making the `su` alert easier to read did not help (5/75
  missed) and was reverted; what is missing is cross-alert correlation
  ([docs/ERROR_ANALYSIS.md](docs/ERROR_ANALYSIS.md)).
- Synthetic testbed data: two scenarios from one dataset family, one held-out test.
- Only 19 benign test alerts, and the test set is 80% attacks, so closure rates are
  imprecise and the share of safe closures will not carry over to a benign-heavy queue.
- The reviewer is the same model as the investigator and shares some blind spots. Its
  checklist was written after reading the dev misses, so harrison is its only clean test.
- Untested: prompt injection through attacker-controlled log fields, other model families,
  use by real analysts.

## Scope

ContextSOC covers triage only: gathering evidence, judging the alert and deciding whether to
dismiss or escalate. Detection, response and case management are out of scope.

Threat intelligence is deliberately left out of this version. The datasets come from a
simulated network, so their IP addresses, domains and hosts are not real-world
infrastructure: reputation feeds and indicator lookups would return nothing meaningful, and
any match would be coincidence. On real traffic, threat-intel enrichment (IP and domain
reputation, known indicators, campaign context) is likely one of the most useful additions,
and it would fit in as one more source in the evidence bundle.

## Next

1. Case context and incident grouping, so a follow-on event is judged with the alert that
   came before it.
2. A new registered test on a third scenario (wardbeck).
3. A prompt-injection test on attacker-controlled fields.
4. The log index as a read-only MCP server with the time cutoff enforced server-side.

## Related work

The task and the separate-context review follow Tsegai et al., *From Investigation Failures
to Reliable SOC Agents* (arXiv:2610.10608), on the same datasets. This project uses local
models, a held-out scenario, only publisher-labelled sources and rule-only baselines; why
the baseline matters is in [docs/DESIGN.md](docs/DESIGN.md#why-every-result-has-a-signature-baseline).

## Data and licence

Code: MIT ([LICENSE](LICENSE)). Files derived from the datasets (`outputs/evalset/`,
`results/`): CC BY-NC-SA 4.0 ([LICENSE-DATA.md](LICENSE-DATA.md)). The raw datasets are not
included. Please cite:

- M. Landauer, F. Skopik, M. Frank, W. Hotwagner, M. Wurzenberger, A. Rauber. *Maintainable
  Log Datasets for Evaluation of Intrusion Detection Systems.* IEEE TDSC 20(4), 2023.
  [doi:10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582)
- M. Landauer, F. Skopik, M. Wurzenberger. *Introducing a New Alert Data Set for Multi-Step
  Attack Analysis.* CSET 2024. [doi:10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748)

Built with the help of AI coding assistants. Every experiment ran on the author's laptop;
the traces are in `results/`.

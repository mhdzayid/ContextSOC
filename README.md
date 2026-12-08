# ContextSOC

ContextSOC is a prototype of the alert-triage step in an AI-assisted SOC. It takes alerts
from the detectors (Wazuh, Suricata, AMiner), gathers the related log evidence, and uses two
LLM roles: an **investigator** that judges each alert, and a **reviewer** that must agree
before any alert is closed. Everything else goes to an analyst.

It is built and tested on two public datasets from the AIT Austrian Institute of Technology:
**AIT-LDSv2** (the raw logs of a simulated company network under attack) and **AIT-ADS** (the
alerts raised on those logs). Few public alert datasets exist, and most are outdated,
oversimplified, drawn from a single source or missing ground truth. These two give realistic SOC
conditions (alerts from three different detectors, multi-step attacks hidden among false
positives caused by simulated normal users) together with the raw logs and line-level labels
needed to check every decision. Both roles run locally on a laptop GPU (gemma4:12b via Ollama),
with no cloud calls.

## Why an AI SOC

Attackers now use AI to automate reconnaissance, phishing and exploit development, and
attacks move faster than people can triage them. CrowdStrike's *Agentic SOC Guide* reports
that AI-enabled adversaries increased attacks by 89% year over year, and that the fastest
eCrime breakout time in 2025 was 27 seconds (citing its 2026 Global Threat Report). A SOC
that runs at human speed cannot keep up, so the guide argues for AI agents that take over
high-volume work while analysts stay in command.

ContextSOC follows three points from the guide:

- **Triage first.** The guide names alert triage as the first task to automate: AI adds
  context and filters out false positives, analysts check what is escalated. ContextSOC
  gathers the evidence for each alert, closes only what two model calls agree is benign, and
  sends everything else to an analyst.
- **Explainable, recommending, not acting.** Every decision cites the evidence behind it,
  every prompt and answer is saved, and the system only recommends; it never acts on a host.
- **Rules where rules work.** The guide keeps rule-based automation for predictable tasks.
  ContextSOC's results show the limit: a signature lookup handled familiar alerts but missed
  21 of 75 attacks on a new network, against 3 for the model.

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

**Other models tried.** gemma4:12b was the only model that both caught attacks and closed
benign alerts:

- **qwen3:8b** answered "unknown" or gave invalid output on 71 of 73 dev alerts, so it
  escalated almost everything.
- **qwen3.5:9b** missed 12 of 75 test attacks on its own. As a reviewer it blocked nearly
  every dismissal (0 of 19 benign test alerts closed), which is no better than escalating
  everything.
- **gemma4:26b and gpt-oss:20b** as reviewers (dev set only) missed the same number of
  attacks as gemma4:12b reviewing itself (3 of 43) and closed about as many benign alerts
  (17 and 20 of 30), so the larger, slower models gave no clear gain.

## How it works
![ContextSOC workflow](docs/WORKFLOW.jpeg)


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

## Scope and next steps

An AI SOC should help analysts do three things: close the noise, connect related alerts
into incidents, and escalate what matters with the evidence attached. Noise here means both
false positives and true positives on harmless activity.

Version 1 covers closing and escalating, one alert at a time. Even without correlation, it
closed 9 of the 19 benign alerts on the test while missing 3 of 75 attacks. It leans towards
escalating on purpose. A needless escalation costs analyst time, but a missed attack lets an
attacker operate undetected, which is why false negatives are treated as the more dangerous
error in security ([Check Point](https://www.checkpoint.com/jp/cyber-hub/cyber-security/understanding-false-negatives-in-cybersecurity/)).

I am now working on the other two:

1. **Correlation.** Judging each alert together with the alerts around it, grouped into
   incidents. The 3 missed attacks had occured because of this.
2. **A better balance on false positives.** Closing more benign alerts without missing more
   attacks.

Each change will be tested on the six remaining scenarios of the same dataset the system has not seen yet.

Threat intelligence is left out for now. The datasets come from a simulated network, so
their IP addresses and domains are not real-world infrastructure and reputation lookups
would return nothing meaningful. In a real deployment, though, threat intelligence is one
of the main building blocks of an agentic SOC.

## Data and licence

Code: MIT ([LICENSE](LICENSE)). Files derived from the datasets (`outputs/evalset/`,
`results/`): CC BY-NC-SA 4.0 ([LICENSE-DATA.md](LICENSE-DATA.md)). The raw datasets are not
included. Please cite:

- M. Landauer, F. Skopik, M. Frank, W. Hotwagner, M. Wurzenberger, A. Rauber. *Maintainable
  Log Datasets for Evaluation of Intrusion Detection Systems.* IEEE TDSC 20(4), 2023.
  [doi:10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582)
- M. Landauer, F. Skopik, M. Wurzenberger. *Introducing a New Alert Data Set for Multi-Step
  Attack Analysis.* CSET 2024. [doi:10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748)


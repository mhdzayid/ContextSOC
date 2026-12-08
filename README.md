# ContextSOC

Local LLM triage for SOC alerts. For each alert, a 12B model on a laptop GPU reads the
surrounding logs and decides whether an analyst needs to see it. An alert is closed only if
a second, independent model call agrees it is benign.

Tested once on a held-out scenario, with the test design registered before the run:

| harrison test: 75 attacks, 19 benign | Attacks missed | Benign closed | Closures that were benign |
|---|---|---|---|
| **gemma4:12b + reviewer** | **3/75** (4%, 95% CI 1-11%) | 9/19 | 9/12 |
| gemma4:12b alone | 9/75 | 9/19 | 9/18 |
| signature lookup learned on the dev scenario | 21/75 | 12/19 | 12/33 |
| escalate everything | 0/75 | 0/19 | - |

Against the signature lookup: p = 0.011 (exact McNemar). The reviewer caught 6 attacks and
lost none (p = 0.031). About 12 s per alert on an RTX 5080 Laptop GPU, with no cloud calls.
Full tables: [docs/RESULTS.md](docs/RESULTS.md).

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

## What it still misses

The three missed attacks are the login session that follows a privilege escalation
(`su` from `www-data` to a user). The system escalated the `su` alert itself, but judges
each alert alone, so the follow-on events looked like an ordinary login. A fix that made the
related `su` alert easier to read did not help (5/75 missed) and was reverted. The gap is
cross-alert correlation: [docs/ERROR_ANALYSIS.md](docs/ERROR_ANALYSIS.md).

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

- Synthetic testbed data: two scenarios from one dataset family, one held-out test.
- Only 19 benign test alerts, and the test set is 80% attacks, so closure rates are
  imprecise and the share of safe closures will not carry over to a benign-heavy queue.
- 3 of 12 closures on the test were attacks: not safe for unattended auto-closing.
- The reviewer is the same model as the investigator and shares some blind spots. Its
  checklist was written after reading the dev misses, so harrison is its only clean test.
- Untested: prompt injection through attacker-controlled log fields, other model families,
  use by real analysts.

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

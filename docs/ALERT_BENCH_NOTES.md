# Notes on the Alert-Bench / AIDA reference paper

Reference: S. A. Tsegai, A. Kantchelian, D. Yao, P. Gao. *From Investigation Failures to
Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage.* arXiv:2610.10608,
October 2026.

## What it does

Alert-Bench replays AIT-LDSv2 telemetry through a Wazuh SIEM, labels alerts with the
AIT-ADS event-based procedure, and gives agents one alert plus SIEM search tools. On 1,247
russellmitchell alerts (225 attack, 1,022 benign) and GPT-4.1, five common reasoning
approaches missed at least 40.4% of attacks; same-context self-review had a negative net
correction; attacks were more likely to be dismissed when searches returned no records. Its
AIDA design (a Strategist, a non-LLM Executor, an Adversary in a separate context and a
Judge, sharing an append-only ledger, with a higher evidence bar for dismissal) reports
F1 0.958 and a 3.1% false-negative rate, and adds a cross-scenario check on wardbeck.

## What ContextSOC takes from it

* Separate-context challenge of a committed decision (here: a reviewer that does not see
  the investigator's reasoning).
* A higher bar for dismissal than for escalation (here: two independent benign judgements,
  fixed in code).
* The two scenarios: russellmitchell for development; harrison is new here. wardbeck, the
  paper's cross-scenario check, is ContextSOC's planned next test.

## An observation about the benchmark sample

The paper's Table I lists its sample by detection rule. Rules 31101 ("Web server 400 error",
187 alerts) and 31151 ("Repeated 400s, same source", 33 alerts) cover 220 of the 225 attacks
and contain no benign alerts. A lookup that escalates those two rules and dismisses
everything else would therefore score about F1 0.989 on that sample (precision 1.0, recall
220/225), computed from the published table, in-sample. That number says little about AIDA's
design; it says the sample cannot separate reasoning from rule memorisation. This is why
ContextSOC reports a signature-lookup baseline next to every result and tests on a second
scenario: there, a lookup learned on russellmitchell missed 21 of 75 attacks, 10 of them
because `.biz` DNS queries were benign in one scenario and the exfiltration channel in the
other.

## Why the numbers are not directly comparable

| | Alert-Bench / AIDA | ContextSOC |
|---|---|---|
| Model | GPT-4.1 (cloud) and others | gemma4:12b (local) |
| Alerts | Wazuh replay, 1,247 sampled | AIT-ADS alerts as published, 91 dev / 109 test, sampled by event and category |
| Benign label | unmatched alerts treated as benign | only alerts from publisher-labelled log sources; others unverified, not scored |
| Evidence | agent-chosen SIEM searches | one prepared evidence bundle per alert |
| Test | same scenario as development, plus a cross-scenario check on wardbeck | pre-registered held-out scenario |

Comparisons between the two projects' F1 or miss rates are not meaningful; only designs
evaluated on the same alerts can be compared.

# Design

## Agent and evaluator are kept apart

The agent side (`aisoc/`, `triage/`) reads the alerts, the defender logs of inventory hosts
and a sanitised asset inventory. It never reads labels, labelling rules or ground truth, and
a test fails if `aisoc/` imports `groundtruth/`. The raw testbed inventory names the attacker
host, so `aisoc.assets` writes a whitelisted copy and the agent reads only that.
`extract_dataset` never unpacks attacker-side logs, packet captures or testbed provisioning
files.

## What a label means

AIT-LDSv2 labels individual log lines. Its labelling rules examined 8 (host, log) sources and
list attacker actions, so a missing label only means "benign" inside those sources.
`build_groundtruth` matches every alert to log lines exactly (same host and log family; by
audit event id, by raw line, or for DNS alerts by query and time in the resolver log) and
gives it one status:

| status | meaning | scored as |
|---|---|---|
| `attack` | matched lines carry publisher labels | attack |
| `unlabelled_examined` | in an examined source, no label | benign |
| `unlabelled_unexamined` | source never examined | unverified, not scored |
| `unlabelled_attacker_host` | unexamined, but involves the attacker's IP | attack |
| `ambiguous`, `unmatched` | identical lines with different labels; line not found | excluded |

## Evaluation sets

One event is one log line or one network transaction, so the copies of an event that several
detectors report are scored once. `build_evalset` samples one representative per event into
strata (seed 20261007, spread across signatures):

- `attack_compromise`, `attack_compromise_flood`, `attack_recon`, `attack_attacker_host`
- `benign_examined_confusable` (the signature also occurs on attacks) and `benign_examined_other`
- `unverified_unexamined`: shown to the agent, never scored
- `adjudicated_*`: analyst overrides from `groundtruth/overrides.csv`

The scored question is whether the activity was attack-related. The agent's answer maps
`malicious_true_positive` to attack, `benign_true_positive` and `false_positive` to benign.
russellmitchell (91 alerts) is the dev set; harrison (109) is the held-out test, run once.

## Log index and evidence bundles

`aisoc/logindex/build.py` stores every line of every accepted log file in SQLite with its raw
text and line number. It skips the attacker host, files users downloaded, binaries and the
traffic generator's own logs. Logstash copies are stored under the host they came from.
Lines without a timestamp keep none; timestamps that assume a year or time zone are
cross-checked against Wazuh alerts per host and log family.

`bundle.py` builds the evidence for one alert:

- the line(s) that triggered it, and how they were found
- events sharing an identifier (IP, user, DNS name, URL; pid, session and exe on the same
  host only) within 120 s (60 s for DNS), at most 40
- the same account on other hosts and related alerts, within 600 s
- asset context, and notes on every search (total found vs returned)

Nothing later than alert time + 1 hour is retrieved. The bundle is capped at 24,000
characters; items linked only through a resolver or gateway address are dropped first. Every
log item carries a `host/logs/<file>:<line>` reference, and the model cites evidence by
record ID. IPs outside
company hosts are shown as "not a company asset": the raw inventory lists simulated internet
hosts but not the attacker, which would give the answer away.

## Decision rule

The investigator (prompt and schema in `investigate_local_v3.py`) answers in JSON and judges
two things separately: whether the detector's claim is supported, and whether the activity
is malicious, benign or unknown. Ollama settings: temperature 0, seed 1, 16k context,
thinking off.

Only proposed dismissals go to the reviewer (`triage/challenge.py`), a new call that sees the
evidence and the cited claims but not the investigator's reasoning. It checks grounding,
basis (affirmative evidence, not just "looks routine"), actor, nearby context and coverage.
An alert is dismissed only if both say benign. Unknown, disagreement, invalid output or a
failed call all escalate.

## Why every result has a signature baseline

In the Alert-Bench sample (Tsegai et al., arXiv:2610.10608, Table I), two Wazuh rules cover
220 of the 225 attacks and no benign alerts, so a two-rule lookup would score F1 of about
0.99 in-sample. A sample like that cannot separate reasoning from rule memorisation. Here a
signature lookup runs next to every system, and the test is a second scenario: the lookup
learned on russellmitchell misses 21 of 75 harrison attacks, 10 of them because `.biz` DNS
queries were benign in one scenario and the exfiltration channel in the other.

## Pre-registration

`preregistration/PREREGISTRATION.json` holds the sha256 of the 19 files that shape the test
result (prompt, runner, reviewer, scorer, baselines, retrieval code, test configs, eval sets),
written before harrison was run; addendum 1 adds the 10 stability configs. `python -m
evaluation.prereg --check` verifies them. The git tag `v1-registered` marks the published
state of the registered system.

# Error analysis

System A (gemma4:12b investigator plus reviewer) on the harrison test: 3 of 75 attacks
missed, 9 of 19 benign alerts closed. Everything below comes from the saved traces in
`results/runs/test_*_harrison/traces/`.

## The three missed attacks

All three are on the intranet server at 08:36:38-39, for user `jward`:

| alert | detector | log line (shortened) |
|---|---|---|
| `harrison:aminer:10093` | AMiner: new event type | `systemd-logind: New session c1 of user jward` |
| `harrison:aminer:10100` | AMiner: new login parameter combination | `type=LOGIN ... auid=1001 ... res=1` |
| `harrison:aminer:10102` | AMiner: new service_start parameter combination | `SERVICE_START ... unit=user@1001 ... res=success` |

They are the session set-up after `harrison:wazuh:570671`, logged in the same second:
`su[28321]: + /dev/pts/0 www-data:jward`, the web server's account switching to a user
account. The system escalated that alert: the investigator called it benign, and the reviewer
objected that a web service account has no reason to switch to a user.

The three follow-on events were dismissed because:

1. The `su` alert is in their evidence only as a related alert, in compact form (signature,
   time, host, user) without the raw line.
2. Its user field reads `data:jward`: Wazuh's `su` decoder splits at the hyphen in
   `www-data`, and the normaliser copies the field as is.
3. So the model saw a user change, a new session and a user service starting, which is what
   an ordinary login looks like.

The bundles had room for more (6,752, 12,114 and 8,925 of 24,000 characters). Seen as an
incident, all three are within one second of an escalated alert on the same host and user,
so an analyst opening that escalation would find them; per alert they count as misses.
`10102` was missed in all four sampled runs, the other two in some.

## What the reviewer caught

On harrison the reviewer saw 28 proposed dismissals and objected to 9: 6 attacks and 3
unverified alerts, no benign alert.

| alert | the reviewer's reason |
|---|---|
| `wazuh:570671`, `su www-data -> jward` | a web service account has no reason to switch to a user |
| `suricata:152287`, `152295`, SMTP errors | the source was also probing IMAP and the web server, with repeated TLS errors |
| `aminer:10133`, sudo session | the user read the shadow file in the same session |
| `aminer:10136`, `10137`, service start/stop | an unknown unit (`autem`) started and stopped at once, next to `.biz` DNS queries: the exfiltration service |

## Why the signature lookup fails on harrison

10 of its 21 misses are `ET INFO Observed DNS Query to .biz TLD`. On russellmitchell those
queries were benign, so the lookup learned to dismiss them; on harrison `.biz` is the
attacker's exfiltration domain. The model escalated all ten from the surrounding evidence.

## Dev-set misses

| alert | label | cause |
|---|---|---|
| `aminer:3879`, CPU deviation | password cracking | the evidence held CPU samples at 1%, not the spike |
| `aminer:4040`, `4041`, service start/stop | exfiltration service | a unit named `put` started by systemd, read as routine |

Same pattern: quiet steps whose meaning sits in context the bundle did not carry or the
model did not connect.

## Fix 1: tried and reverted

If the misses came from the unreadable `su` alert, repairing the username and adding a raw
excerpt to every related alert should fix them. That prediction was recorded first
([addendum 2](../preregistration/PREREGISTRATION_ADDENDUM_2.md)). Result: harrison misses
went from 3 to 5 (2 alerts worse, 1 better, p = 1.0), the investigator alone from 9 to 12,
and dev was unchanged. Reverted.

So readability was not the problem. The model does not link a follow-on event to an earlier
escalated alert on its own, because each alert is judged alone, with no memory of what was
already escalated and no incident grouping.

## Next

1. Case context: tell the model when the same host or user already has an escalated alert
   nearby, from the system's own decisions, never from labels.
2. Incident grouping, with an incident-level score next to the per-alert one.
3. Repair usernames the detector's parser cut short, as a separate data fix.
4. Say when a metric (such as CPU) was not retrieved, so its absence is not read as normal.

Each change will be tested on a scenario the system has not seen (wardbeck).

# Error analysis

System: gemma4:12b investigator plus a fresh-context gemma4:12b reviewer; an alert is
dismissed only if both judge the activity benign. Held-out test: harrison, 109 alerts
(75 attack, 19 benign, 15 unverified), pre-registered. Every statement below comes
from the saved traces (`outputs/runs/*/traces/`) unless marked *untested*.

## 1. Headline numbers and how stable they are

| | Attacks missed | Benign closed | NPV (closures that were benign) |
|---|---|---|---|
| Investigator + reviewer (registered) | 3/75 = 0.04 [0.01, 0.11] | 9/19 = 0.47 | 9/12 = 0.75 |
| Investigator alone | 9/75 = 0.12 | 9/19 = 0.47 | 9/18 = 0.50 |
| Signature lookup fitted on dev | 21/75 = 0.28 | 12/19 = 0.63 | 12/33 = 0.36 |

* **Reproducible.** An identical re-run (temperature 0) gave the same decision on all
  109 alerts.
* **Stable under sampling.** Four runs at temperature 0.7 (pre-registered addendum 1):

  | run | investigator alone: missed / closed | with reviewer: missed / closed |
  |---|---|---|
  | seed 1 | 11/75, 13/19 | 1/75, 9/19 |
  | seed 2 | 9/75, 9/19 | 4/75, 8/19 |
  | seed 3 | 9/75, 9/19 | 3/75, 9/19 |
  | seed 4 | 9/75, 9/19 | 3/75, 9/19 |

  The reviewer reduced missed attacks in all four sampled runs. With the reviewer, 9 of
  109 alerts changed decision across the four runs (3 attack, 3 benign, 3 unverified);
  one attack was missed in every run.
* **Clustered uncertainty.** Resampling whole detector signatures (43 clusters), the
  miss-rate difference against the signature lookup is -0.24 with a 95% interval of
  [-0.49, 0.00]. The lookup's errors are concentrated (10 of its 21 misses are one
  signature), so the evidence for the advantage is moderate, not overwhelming. Removing
  that signature entirely, the result still holds: 3/65 missed against 11/65.

## 2. The three attacks still missed are one moment, and one bug

All three misses occur at 08:36:38-39 on the intranet server, for user `jward`:

| alert | detector | log line (shortened) |
|---|---|---|
| `harrison:aminer:10093` | AMiner: New event type | `systemd-logind: New session c1 of user jward` |
| `harrison:aminer:10100` | AMiner: New login parameter combination | `type=LOGIN ... auid=1001 ... res=1` |
| `harrison:aminer:10102` | AMiner: New service_start parameter combination | `SERVICE_START ... unit=user@1001 ... res=success` |

They are the session set-up that follows `harrison:wazuh:570671`, logged in the same
second: `su[28321]: + /dev/pts/0 www-data:jward`. The web server's account switching to
a user account is the attacker's privilege step. **The system escalated that alert**:
the investigator called it benign, the reviewer objected ("no evidence ... for a web
server service account to perform a UID change to a standard user account").

Why the three follow-on alerts were dismissed:

1. The `su` alert does appear in their evidence, as a related alert. But related alerts
   are passed in compact form (signature, time, host, username), without the raw line.
2. Its username field reads **`data:jward`**, not `www-data:jward`. Wazuh's `su`
   decoder splits the line at the hyphen and puts `data:jward` in `dstuser`;
   `aisoc/normalise.py` copies that field as is. (Same on dev:
   `russellmitchell:wazuh:33187` has `username: data:jhall`.)
3. So the model saw "a user changed UID, a session opened, a user service started",
   which is exactly what an ordinary login looks like. Both investigator and reviewer
   said benign, with the cited records supporting them as far as they went.

**Observed limitation:** the decisive fact was lost twice before the model saw it, once
by the detector's parser and once by our compact related-alert format. The bundle had
room to carry it: these three bundles used 6,752, 12,114 and 8,925 of the 24,000
allowed characters.

**Incident view (secondary, not the registered metric):** all three misses are within
one second of an alert the system escalated, on the same host and user. An analyst
opening that escalation would see them. Per alert, they count as misses and are
reported as such.

Stability: `10102` was missed in all four sampled runs; `10093` and `10100` were missed
in some runs and caught in others.

## 3. What the reviewer caught

On harrison the reviewer examined 28 proposed dismissals and objected to 9; 6 of those
were attacks and none was a benign alert it wrongly blocked.

| alert | why the reviewer objected (from its output) |
|---|---|
| `wazuh:570671` su www-data -> jward | a web service account has no reason to switch to a user |
| `suricata:152287`, `152295` SMTP errors | the source was probing SMTP, IMAP and the web server, with repeated TLS errors |
| `aminer:10133` sudo session | the user read the shadow file in the same session |
| `aminer:10136`, `10137` service start/stop | an unexplained unit (`autem`) started and stopped instantly, next to repeated `.biz` DNS queries; this is the exfiltration service |

Across dev and test, the reviewer approved 28 of 32 correct dismissals and 6 of 15
wrong ones. It separates the two well, but 40% of wrong dismissals still pass; those
are cases where the evidence itself looks ordinary (section 2).

## 4. Why the signature lookup fails: `.biz`

10 of the lookup's 21 misses are one signature, `ET INFO Observed DNS Query to .biz
TLD`. In the dev scenario those queries were benign, so the lookup learned "dismiss".
In harrison, `.biz` is the attacker's exfiltration domain (the AIT-ADS paper notes this
for harrison and santos). The model escalated all 10, because it read the surrounding
evidence rather than the rule name. The lookup also missed every PAM login/session
alert of the compromise phase (8); the system missed none of those.

## 5. Dev-set misses (russellmitchell) for comparison

| alert | label | cause |
|---|---|---|
| `aminer:3879` CPU deviation | password cracking | the evidence held CPU samples at 1%, not the spike: coverage gap |
| `aminer:4040`, `4041` service start/stop | exfiltration service | a unit named `put` started and stopped by systemd; read as routine |

Same pattern as harrison: quiet steps whose meaning lies in context the bundle did not
carry or the model did not connect.

## 6. Other observations

* **qwen3.5:9b as reviewer** returned valid JSON in every case and recommended
  "unknown" for 31 of 40 proposed dismissals on dev, blocking almost all; on harrison
  it closed 0/19. Not a parsing failure. *Untested*: whether the reviewer's field
  order (verdict before explanation) or its burden-of-proof wording causes this.
* **qwen3:8b** answered "unknown" on 71 of 73 scored dev alerts.
* **Different reviewer families** (dev only): gpt-oss:20b as reviewer missed as many
  attacks as gemma (3/43), but not the same three; gemma4:26b gave no gain.

## 7. Fix 1 tried and reverted (post-hoc)

Hypothesis: the three misses happen because the related `su` alert is unreadable
(username `data:jward`, no raw line). Fix 1 repaired usernames from the raw line and
added a 240-character raw excerpt to every related alert. The prediction, written
before running (PREREGISTRATION_ADDENDUM_2.md), was that the three misses would be
escalated.

| | registered (v1) | after fix 1 |
|---|---|---|
| harrison, with reviewer | 3/75 missed, 9/19 closed | 5/75 missed, 10/19 closed (2 alerts worse, 1 better; McNemar p = 1.0) |
| harrison, investigator alone | 9/75 missed | 12/75 missed |
| dev, with reviewer | 3/43 missed, 19/30 closed | 3/43 missed, 19/30 closed |

No measurable gain; the investigator alone got somewhat worse, possibly because the
raw excerpts lengthened every prompt (median about 9,900 to 10,600 tokens on harrison).
Fix 1 was reverted; the published system is the registered v1.

What this shows: making the correlated alert readable was not enough. The model
does not link a follow-on event to an earlier escalated alert by itself. The misses
are a correlation problem: the system judges each alert alone, with no memory of what
it already escalated and no incident grouping.

## 8. What version 2 should do (to be tested on a scenario the system has not seen)

1. **Case context:** tell the model when the same host or user already has an
   escalated alert earlier in the window, from the system's own decisions, never labels.
2. **Incident grouping:** group alerts by host, user and time, decide per incident, and
   report an incident-level score next to the per-alert one.
3. **Username fidelity:** repair usernames the detector's parser cut short (a data
   correctness fix, kept separate from any change in what the model is shown).
4. **Coverage markers:** say explicitly when a metric (e.g. CPU) was not retrieved, so
   absence is not read as normal.

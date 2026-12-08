# Log index and evidence bundles (v10)

The investigator's view of the defender logs. Code in `aisoc/logindex/`, agent-safe:
it reads only `data\ait_lds\<s>\gather\<host>\logs\**` for hosts in the sanitised
inventory, plus the AIT-ADS alert files. It never reads `labels\`, `rules\`,
`dataset.yaml`, the raw `servers.yaml` or any ground truth. `tests\test_pipeline.py`
fails if anything under `aisoc\` imports `groundtruth`.

Prerequisites: the data pipeline steps up to `aisoc.assets`, i.e. `data\ait_lds\<s>\`,
`data\context\<s>\assets.yaml` and `data\ait_ads\` exist. No new dependencies.

## Run (PowerShell, from the project root)

```
.\.venv\Scripts\python.exe -m unittest discover -s tests -t .
.\.venv\Scripts\python.exe -m aisoc.logindex.build --scenario russellmitchell --plan | Out-File -Encoding utf8 plan_rm.txt
.\.venv\Scripts\python.exe -m aisoc.logindex.build --scenario russellmitchell
.\.venv\Scripts\python.exe -m aisoc.logindex.bundle --scenario russellmitchell --sample 5
```

An index built by v9 (schema 4) is updated in place, without a rebuild:

```
.\.venv\Scripts\python.exe -m aisoc.logindex.migrate --scenario russellmitchell --dry-run
.\.venv\Scripts\python.exe -m aisoc.logindex.migrate --scenario russellmitchell
```

Read-only timing of startup and of each retrieval step (works before and after migration):

```
.\.venv\Scripts\python.exe -m aisoc.logindex.profile_retrieval --scenario russellmitchell --legacy-scan --alert-ids russellmitchell:suricata:14,russellmitchell:aminer:3879
```

| step | writes | exit codes |
|---|---|---|
| `build --plan` | nothing; lists hosts, log families, files, MB, and every rejected path with its reason | 0 |
| `build` | `data\indexes\russellmitchell.sqlite` and `.coverage.json` | 0 pass, 1 critical check failed (kept as `.failed`), 2 usage / refused overwrite |
| `bundle` | `outputs\bundles\russellmitchell\<alert_id>.json` + `summary.json` | 0, 2 |
| `migrate` | adds `host_families`, recomputes `ts_verification`, sets schema 5; one transaction | 0 done / already 5, 1 check failed (rolled back), 2 usage / locked |
| `profile_retrieval` | nothing (opens the index read-only) | 0, 2 |

An existing index or a non-empty bundle folder is never replaced without `--overwrite`
(the old index is kept as `.bak`). The index is built as `.partial` and renamed only
when complete. A schema-4 (v9) index is refused with the migrate command; older ones must be
rebuilt. Only russellmitchell (dev). Do not build bundles for harrison yet.

## What is not read (reported by `--plan` and stored in the index metadata)

- host directories not in the inventory (the attacker), files outside `<host>\logs\`,
  paths that resolve outside `logs\`, binary files;
- **downloaded artifacts**: anything under `<host>\logs\downloads\` (e.g. the ownCloud
  manual PDFs and `world.txt` the simulated employees downloaded), and document, archive
  or image files anywhere (recognised by name or leading bytes, so a PDF with no NUL byte
  in its first 8 KB is still caught). Originals are left in place; unfamiliar plain-text
  logs elsewhere are still indexed;
- **testbed simulation logs**: the user-simulation state machines (`sm.log`, and any
  file whose content looks like one). They describe the traffic generator (seeds,
  states, planned activities), not the network, so they are never evidence.

## What the index holds

- **Every line** of every accepted file: raw text, 1-based line number (same convention
  as the evaluator: split on `\n` only, `.gz` read transparently), host, log family.
  Lines with non-UTF-8 bytes are stored as their original bytes and read back exactly.
- **Forwarded records.** The monitoring host stores Beats records forwarded by Logstash
  without a filter (`logstash\<host.name>\<date>-<dataset>.log`). Each is the collector's
  copy of an event on another host, so it is indexed under the **source host** named in
  the record, with the **embedded line's own time**; collector host and collection time
  (`@timestamp`, which can be hours later) are separate columns. The embedded line is
  parsed like the original. Where a direct copy of the same line exists, the forwarded
  copy is not counted again.
- **A timestamp where one can be read**, with the method used. Methods that rely on an
  assumption (`syslog_year`: no year; `*_naive_utc`: no zone) are checked against Wazuh
  alerts carrying the same unique line, **per host and log family, direct and forwarded
  copies separately**: one host's clock agreeing says nothing about another's. Impossible
  dates (Feb 30) are left empty, not normalised.
- **Lines without a timestamp keep none.** Command output in Apache error logs, permission
  errors, wget progress: such a line is never given the time of the line before it
  (the real intranet error log jumps from 23 Jan to 24 Jan inside such a run). When it is
  retrieved it carries `time: unknown` and the `neighbouring_timestamps` of the nearest
  timestamped lines in the same file. These are context, not bounds: buffered output
  and several writers to one file can break file order, so no exact-text candidate is
  excluded on that assumption (untimestamped candidates are ranked after timed ones),
  and the time window and cutoff cannot be applied to such lines. Explicit times inside output are parsed: wget headers
  (`--2022-01-24 03:59:22--  URL`, method `wget_naive_utc`, with the URL as an
  identifier) and Suricata `fast.log` (`01/20/2022-13:47:10.511567`,
  `suricata_fast_naive_utc`). The fast.log assumption is checked against the Suricata
  alerts for the same signature and connection, whose timestamps are UTC.
- **Sensor statistics** (`suricata\stats.log` counter tables) are indexed but never shown
  in bundles; block-aware parsing is deferred.
- **Occurrences.** An occurrence is (time, n-th such line in its file). Copies of the same
  occurrence in other files (a rotation overlap, or the collector's forwarded copy at the
  same time) are one occurrence, listed with `also_at`, the direct copy preferred.
  Identical lines inside one file stay separate, and a forwarded record at a different
  time is its own occurrence.
- **Source host vs collector.** Each alert records the sensor's host and, separately, the
  host where the event happened (for `/var/log/logstash/<host.name>/...` the named host).
  The alert's own line is searched on both; an alert quoting the collector's JSON wrapper
  is matched through the wrapper's own hash.
- **Search identifiers**: IP, user, DNS name and domain, audit event id, session, login
  uid, pid, exe, command line, URL, user agent, VPN user; each distinct value stored once.
- **All normalised alerts**, and the sha256 of the inventory and alert files used.
- **Host/family map** (`host_families`, schema 5): every (host, log family) present in the
  events, with row and forwarded-row counts, taken from the events themselves, so a
  forwarded record counts under its source host and its embedded line's family. Before
  v10 the bundle code derived this on first use with `SELECT DISTINCT host, family FROM
  events`, which walks the `(host, msg_hash)` index and fetches every row out of order:
  0.4 s on the 327k-row sample, 349.5 s on the full 25.5 M-row index (first bundle).
  Reading the table takes about 0.1 ms.
- **fast.log pairing for the zone check.** A `fast.log` line and a Suricata alert are the
  same packet only with the same sensor, signature and connection *and the same
  sub-second time* (to 2 ms, modulo one second), unique on both sides. The fraction is
  unchanged by any zone offset, so the check does not assume the zone it tests. v9 keyed
  on the connection alone and checked uniqueness on the alert side only, so a 5-tuple
  re-used on another day (fixed ports) could pair a line with an alert days away.

## What a bundle contains

`alert` (the indexed copy), `trigger` (the alert's own line(s) and how they were found:
`exact_unique`, `exact_multiple`, `audit_event`, `name_and_client_match`, `name_match`,
`url_and_client_match`, `url_match`, `not_found`, `web_server_log_not_searched`, `none`),
`related_events`, `same_account_other_hosts`, `related_alerts`, `asset_context`,
`retrieval_notes` (every search with totals vs returned) and `budget`. Every log item
carries a reference `host/logs/<file>:<line>`.

Rules the bundle builder enforces:

- **Inputs only select alerts.** Each input row must be `{alert_id, alert}`, with no
  unknown field, matching inner and outer ids, the index's scenario, and an alert equal
  field for field (nested fields included) to the alert indexed from the AIT-ADS files.
  The bundle then uses the indexed copy. The inventory must be the one the index was
  built with (sha256).
- **Host-local identifiers stay local.** pid, audit session, login uid, exe and audit
  event id are matched only on the alert's own host; IPs, users, DNS names and URLs may
  match on the alert's host and its peers.
- **Adjacent context.** Untimestamped lines directly next to a trigger line in the same
  file (up to 3 before, 15 after, stopping at the first timestamped line) are attached
  as `trigger_context`, each with its own reference and position. Position only:
  adjacency does not show the same process or incident.
- **Roles matter.** A DNS client match requires the alert's source IP in the *client*
  role (not the same IP appearing as an answer); likewise the HTTP client.
- **Client before name.** DNS and HTTP triggers search for lines naming both the query
  (or URL) and the alert's client first, so the client's own record cannot fall outside
  a cap; each trigger line says how it matched (`name_and_client` / `name_only`,
  `url_and_client` / `url_only`). Web lines are only searched on a company host that has
  web logs; otherwise the trigger is `web_server_log_not_searched`, and the note says only
  that lookup was skipped: the sensor's records, identifier searches and related alerts
  still run.
- **Infrastructure addresses are context, not links.** An IP of an inventory host in the
  `dnsservers` or `firewall` group (a resolver, the gateway, the internet DNS server)
  appears in every client's traffic. Lines and alerts whose *only* shared identifier is
  such an address are searched separately, counted apart (`total_by_link`), listed after
  the others, dropped first by the budget, and marked `link: infrastructure_ip_only`.
  Items without a `link` field share a non-infrastructure identifier; related alerts
  carry `matched_on` (`host`, `ip`, `user`). Every related item is a candidate relation,
  never a confirmed incident link.
- **Zone vs clock.** The timestamp note gives, per host/family, the cross-check status
  and whether the zone is written in the line (`explicit`: ISO offset, `+0000`, epoch) or
  assumed. An explicit zone removes the zone assumption but does not show the host clock
  was right, so families are flagged as `zone_explicit_clock_not_cross_checked`
  or `zone_assumed_and_not_cross_checked` separately.
- **Declared cutoff.** Nothing after alert time + 3,600 s is retrieved; the alert's own
  line must lie within ±300 s.
- **Hard budget.** Measured on the compact ASCII JSON the model would receive, budget
  and timing fields included (token counts are chars/4 estimates). Infrastructure-only,
  then far-off items are dropped, then long lines are excerpted
  (600, then 200 characters, reference kept); if it still does not fit, the bundle is
  marked `budget.status = "oversized"`.
- **Inventory scope.** Every IP outside company-operated hosts is `not a company asset`
  (see below). An account is a company account only if a company asset record lists
  it, or a company VPN account if it is a VPN user; otherwise `affiliation: unknown`.

Starting settings (to be measured, not tuned): windows ±120 s (±60 s DNS), related
alerts ±600 s, caps 5 trigger / 40 related / 10 alerts (+10 / +5 infrastructure-only),
budget 24,000 characters. `summary.json` reports startup steps separately from the
per-alert seconds.

**Why the inventory scope.** The testbed inventory lists simulated internet hosts
(external users, other organisations' mail servers, employees' home machines) but not
the attacker. Shown as-is, "in the inventory as an internet host" vs "not in the
inventory" separated the dev events perfectly (7/7 benign vs 6/6 attack). Remaining,
weaker asymmetry: monitored external hosts have indexed logs, the attacker has none.

## Measured on the sandbox sample (not your full extraction)

44 files, 48 MB → 327,328 lines, 175 MB index. The sample has no Suricata `eve.json` or
`fast.log` and no mail logs, so Suricata-side retrieval and the fast.log pairing change
were checked by tests only, not on real data.

- Migration of the v9 sample index: 0.8 s; verification rows unchanged (no fast.log).
  A dry run and a run with a reader holding the file both left it at schema 4.
- 91 dev bundles, v10 vs v9 on the same index: triggers, trigger lines, `also_at`,
  adjacent context, account events, ambiguity notes and de-duplication identical; the
  3 web triggers renamed. In the 3 DNS alerts whose pivots include the internet DNS
  server (192.168.231.254), the 72 lines v9 listed only through that address (upstream
  `forwarded <other name> to 192.168.231.254`) are now infrastructure-only; none of them
  contains the alert's DNS name or client IP; in two of them 18 identifier-linked lines
  that those matches had crowded out are now included. 7 bundles at the budget edge keep one
  related event fewer (the furthest in time, out of ~7,700 matches) because of the new
  labels. Related alerts: same sets except ties at Δt = 0, now broken by stored order.
- Startup 0.02 s in total; per bundle max 0.05 s; all 91 within budget (max ~5,980
  estimated tokens).

Tests: 85 (64 in `test_logindex.py`; 14 new in v10 and the web-wording test updated: host/family map vs the old
query incl. forwarded rows, no full scan during bundling, migration success / dry run /
rollback / lock, host-local exclusion, fast.log pairing cases, zone notes, infrastructure labels and budget
order, startup timing, read-only profiler), passing on Python 3.11.16, 3.12.3 and
3.13.15. Windows behaviour is untested here.

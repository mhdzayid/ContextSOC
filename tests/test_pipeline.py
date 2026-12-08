"""Behaviour and failure-path tests. Standard library only.

    python -m unittest discover -s tests -v        (run from the project root)

A tiny synthetic scenario is built in a temporary folder whose path contains
spaces. Every expected status is known in advance, so these tests check that
outputs are CORRECT, not merely that the scripts exit cleanly.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from aisoc.normalise import NormaliseError, load_scenario, parse_iso_utc
from groundtruth import build_evalset, build_groundtruth
from groundtruth._io import iter_lines, location_family, log_family

ROOT = Path(__file__).resolve().parents[1]
SCEN = "testscen"

L_SU = "Jan 24 04:37:40 intranet-server su[1]: Successful su for jhall by www-data"
L_OK = "Jan 24 04:00:00 intranet-server sshd[2]: Accepted password for bob from 10.0.0.5"
L_DNS = "Jan 24 04:05:00 dnsmasq[7]: query[A] aGVsbG8.x.biz from 10.0.0.5"


def wazuh(ts, loc, agent, full_log=None, **data):
    r = {"@timestamp": ts, "location": loc, "agent": {"ip": agent},
         "rule": {"id": "100", "level": 3, "description": f"rule for {loc}"}}
    if full_log is not None:
        r["full_log"] = full_log
    if data:
        r["data"] = data
    return json.dumps(r)


def aminer(ts, res, agent, raw, name="AMiner: New event type.", training=False):
    return json.dumps({"AnalysisComponent": {"AnalysisComponentName": name,
                                             "AnalysisComponentType": "NewMatchPathDetector",
                                             "TrainingMode": training},
                       "LogData": {"Timestamps": [ts], "RawLogData": [raw],
                                   "LogResources": [res], "LogLinesCount": 1},
                       "AMiner": {"ID": agent}})


def make_fixture(base: Path) -> None:
    ads = base / "data" / "ait_ads"
    lds = base / "data" / "ait_lds" / SCEN
    ads.mkdir(parents=True)
    w = [
        # 0 attack: labelled line 2 of intranet auth.log
        wazuh("2022-01-24T04:37:40.000000Z", "/var/log/auth.log", "10.0.0.4", L_SU),
        # 1 unlabelled_examined: line 1, no label
        wazuh("2022-01-24T04:00:00.000000Z", "/var/log/auth.log", "10.0.0.4", L_OK),
        # 2 unlabelled_unexamined: mail host, never examined
        wazuh("2022-01-24T04:01:00.000000Z", "/var/log/mail.log", "10.0.0.9",
              "Jan 24 04:01:00 mail dovecot: imap-login: Login: user=<bob>"),
        # 3 unlabelled_attacker_host: unexamined, carries the attacker IP
        wazuh("2022-01-24T04:02:00.000000Z", "/var/log/mail.log", "10.0.0.9",
              "Jan 24 04:02:00 mail dovecot: imap-login: Disconnected: rip=10.9.9.9"),
        # 4 unmatched: examined source, text absent
        wazuh("2022-01-24T04:03:00.000000Z", "/var/log/auth.log", "10.0.0.4",
              "Jan 24 04:03:00 intranet-server sshd[9]: line that is not in the file"),
        # 5 attack via DNS mapping (eve record, no full_log)
        json.dumps({"@timestamp": "2022-01-24T04:05:00.200000Z",
                    "location": "/var/log/suricata/eve.json", "agent": {"ip": "10.0.0.1"},
                    "rule": {"level": 3},
                    "data": {"alert": {"signature": "ET INFO DNS Query to .biz TLD",
                                       "signature_id": 2027757},
                             "dns": {"query": [{"rrname": "aGVsbG8.x.biz"}]},
                             "src_ip": "10.0.0.5", "src_port": 5353, "dest_ip": "10.0.0.1",
                             "dest_port": 53, "proto": "UDP", "flow_id": 11}}),
        # 6 fast.log twin of 5 -> dropped
        json.dumps({"@timestamp": "2022-01-24T04:05:00.200000Z",
                    "location": "/var/log/suricata/fast.log", "agent": {"ip": "10.0.0.1"},
                    "full_log": "01/24/2022-04:05:00.200000  [**] [1:2027757:1] ET INFO DNS "
                                "Query to .biz TLD [**] [Classification: Misc] [Priority: 3] "
                                "{UDP} 10.0.0.5:5353 -> 10.0.0.1:53"}),
        # 7 fast.log orphan -> kept
        json.dumps({"@timestamp": "2022-01-24T04:06:00.100000Z",
                    "location": "/var/log/suricata/fast.log", "agent": {"ip": "10.0.0.1"},
                    "full_log": "01/24/2022-04:06:00.100000  [**] [1:2230010:1] SURICATA TLS "
                                "invalid record [**] [Classification: Decode] [Priority: 3] "
                                "{TCP} 3.3.3.3:443 -> 10.0.0.5:5000"}),
    ]
    (ads / f"{SCEN}_wazuh.json").write_text("\n".join(w) + "\n", encoding="utf-8")
    a = [
        aminer(1643035060.0, "/var/log/auth.log", "10.0.0.4", L_SU),           # attack
        aminer(1643035060.0, "/var/log/auth.log", "10.0.0.4", L_SU,
               training=True),                                                   # dropped
        aminer(1643000000.0, "/var/log/user.log", "10.0.0.9", "Jan 24 HORDE fail"),
        aminer(1643000000.0, "/var/log/syslog", "10.0.0.9", "Jan 24 HORDE fail"),   # dup -> merged
        aminer(1643000000.0, "/var/log/syslog", "10.0.0.9", "Jan 24 HORDE fail",
               name="AMiner: Other detector."),                                  # NOT merged
    ]
    (ads / f"{SCEN}_aminer.json").write_text("\n".join(a) + "\n", encoding="utf-8")

    (lds / "processing" / "config").mkdir(parents=True)
    (lds / "processing" / "config" / "servers.yaml").write_text(
        "intranet_server: {hostname: intranet-server, ipv4_addresses: [10.0.0.4]}\n"
        "mail: {hostname: mail, ipv4_addresses: [10.0.0.9]}\n"
        "inet-firewall: {hostname: inet-firewall, ipv4_addresses: [10.0.0.1]}\n"
        "attacker_0: {hostname: attacker-0, groups: [attacker], ipv4_addresses: [10.9.9.9]}\n",
        encoding="utf-8")
    (lds / "dataset.yaml").write_text("name: t\nstart: '2022-01-24T00:00:00'\n"
                                      "end: '2022-01-25T00:00:00'\n", encoding="utf-8")
    (lds / "rules").mkdir()
    (lds / "rules" / "r.yaml").write_text(
        "- id: a\n  index: [auth-intranet_server]\n- id: b\n  index:\n"
        "    - dnsmasq-inet-firewall\n    - pcap-attacker_0\n", encoding="utf-8")
    for rel, lines, labels in (
            ("intranet_server/logs/auth.log", [L_OK, L_SU],
             [{"line": 2, "labels": ["attacker_change_user", "escalate"]}]),
            ("inet-firewall/logs/dnsmasq.log", [L_DNS], [{"line": 1, "labels": ["dnsteal"]}])):
        g, lab = lds / "gather" / rel, lds / "labels" / rel
        g.parent.mkdir(parents=True, exist_ok=True)
        lab.parent.mkdir(parents=True, exist_ok=True)
        g.write_text("\n".join(lines) + "\n", encoding="utf-8")
        lab.write_text("\n".join(json.dumps(x) for x in labels) + "\n", encoding="utf-8")
    (base / "groundtruth").mkdir()
    (base / "groundtruth" / "overrides.csv").write_text(
        "alert_id,eval_label,reason,evidence\n", encoding="utf-8")


def run(fn, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fn(argv)
        except SystemExit as e:
            rc = e.code
    return rc, buf.getvalue()


class Units(unittest.TestCase):
    def test_agent_package_never_imports_evaluator_code(self):
        for p in (ROOT / "aisoc").rglob("*.py"):   # includes subpackages
            src = p.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"^\s*(from|import)\s+groundtruth", src, re.M), p.name)

    def test_iso_timestamps(self):
        self.assertEqual(parse_iso_utc("2022-01-24T04:00:00.250000Z"), (1642996800.25, True))
        self.assertEqual(parse_iso_utc("2022-01-24T08:00:00+0400")[0], 1642996800.0)
        self.assertEqual(parse_iso_utc("2022-01-24T04:00:00.1234567Z")[0], 1642996800.123456)
        self.assertFalse(parse_iso_utc("2022-01-24T04:00:00")[1])

    def test_line_numbering_ignores_lone_carriage_return(self):
        with tempfile.TemporaryDirectory(prefix="cr test ") as d:
            p = Path(d) / "x.log"
            p.write_bytes(b"one\rstill one\r\ntwo\nthree")
            self.assertEqual(list(iter_lines(p)), [(1, "one\rstill one"), (2, "two"), (3, "three")])

    def test_log_families(self):
        self.assertEqual(log_family("apache2/intranet.x.com-access.log.2"), ("apache2", "*access*"))
        self.assertEqual(location_family("/var/log/apache2/intranet-access.log"), ("apache2", "*access*"))
        self.assertEqual(log_family("auth.log.1"), ("", "auth.log"))
        self.assertEqual(log_family("logstash/intranet-server/2022-01-24-system.cpu.log"),
                         ("logstash/intranet-server", "system.cpu.log"))
        self.assertIsNone(location_family("C:/not/var/log"))


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="AI SOC test ")
        self.base = Path(self.tmp.name)
        make_fixture(self.base)
        self.args = ["--scenario", SCEN, "--alerts-dir", str(self.base / "data/ait_ads"),
                     "--lds-dir", str(self.base / "data/ait_lds"),
                     "--out-dir", str(self.base / "out gt")]

    def tearDown(self):
        self.tmp.cleanup()

    def test_normalise_counts_and_duplicates(self):
        alerts, rep = load_scenario(self.base / "data/ait_ads", SCEN)
        self.assertEqual(rep.suricata_fast_twinned, 1)
        self.assertEqual(rep.suricata_fast_orphan, 1)
        self.assertEqual(rep.aminer_training, 1)
        self.assertEqual(rep.merged_aminer, 1)         # same detector, same line, 2 files
        self.assertEqual(rep.reconcile(), [])
        ids = {a.alert_id for a in alerts}
        self.assertIn(f"{SCEN}:suricata:7", ids)        # orphan survives
        self.assertNotIn(f"{SCEN}:suricata:6", ids)     # twin dropped
        self.assertIn(f"{SCEN}:aminer:4", ids)          # other detector NOT merged

    def test_malformed_record_fails_loudly(self):
        f = self.base / "data/ait_ads" / f"{SCEN}_wazuh.json"
        f.write_text(f.read_text(encoding="utf-8") + "{not json\n", encoding="utf-8")
        with self.assertRaises(NormaliseError) as cm:
            load_scenario(self.base / "data/ait_ads", SCEN)
        self.assertIn(":9:", str(cm.exception))         # reports the line number
        _, rep = load_scenario(self.base / "data/ait_ads", SCEN, max_invalid=1)
        self.assertEqual(rep.wazuh_invalid, 1)
        rc, out = run(build_groundtruth.main, self.args)
        self.assertEqual(rc, 1, out)

    def test_ground_truth_statuses_are_correct(self):
        rc, out = run(build_groundtruth.main, self.args)
        self.assertEqual(rc, 0, out)
        with open(self.base / "out gt" / f"groundtruth_{SCEN}.csv", encoding="utf-8") as fh:
            st = {r["alert_id"]: r for r in csv.DictReader(fh)}
        expect = {f"{SCEN}:wazuh:0": "attack", f"{SCEN}:wazuh:1": "unlabelled_examined",
                  f"{SCEN}:wazuh:2": "unlabelled_unexamined",
                  f"{SCEN}:wazuh:3": "unlabelled_attacker_host",
                  f"{SCEN}:wazuh:4": "unmatched", f"{SCEN}:suricata:5": "attack",
                  f"{SCEN}:suricata:7": "unlabelled_unexamined",
                  f"{SCEN}:aminer:0": "attack"}
        for aid, want in expect.items():
            self.assertEqual(st[aid]["gt_status"], want, aid)
        self.assertEqual(st[f"{SCEN}:wazuh:0"]["labelled_refs"],
                         "gather/intranet_server/logs/auth.log:2")
        self.assertEqual(st[f"{SCEN}:suricata:5"]["mapping_method"], "dns_client_leg")
        self.assertIn("dnsteal", st[f"{SCEN}:suricata:5"]["labels"])

    def test_label_beyond_gather_file_fails(self):
        lab = self.base / "data/ait_lds" / SCEN / "labels/intranet_server/logs/auth.log"
        lab.write_text(lab.read_text(encoding="utf-8") + '{"line": 99, "labels": ["x"]}\n',
                       encoding="utf-8")
        rc, out = run(build_groundtruth.main, self.args)
        self.assertEqual(rc, 1, out)
        self.assertIn("beyond the 2-line gather file", out)

    def test_existing_output_is_not_overwritten(self):
        self.assertEqual(run(build_groundtruth.main, self.args)[0], 0)
        rc, out = run(build_groundtruth.main, self.args)
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED", out)
        rc, out = run(build_groundtruth.main, self.args + ["--overwrite"])
        self.assertEqual(rc, 0)
        self.assertTrue(list((self.base / "out gt").glob("*.bak")))

    def test_missing_input_is_a_usage_error(self):
        rc, out = run(build_groundtruth.main, self.args[:4] + [
            "--lds-dir", str(self.base / "nowhere"), "--out-dir", str(self.base / "o")])
        self.assertEqual(rc, 2)
        self.assertIn("missing", out)

    def test_evalset_separates_answer_key_from_agent_inputs(self):
        self.assertEqual(run(build_groundtruth.main, self.args)[0], 0)
        ev = ["--scenario", SCEN, "--gt-dir", str(self.base / "out gt"),
              "--alerts-dir", str(self.base / "data/ait_ads"),
              "--overrides", str(self.base / "groundtruth/overrides.csv"),
              "--out-dir", str(self.base / "out ev")]
        rc, out = run(build_evalset.main, ev)
        self.assertEqual(rc, 0, out)
        recs = [json.loads(x) for x in
                (self.base / "out ev" / f"evalset_{SCEN}.agent_inputs.jsonl")
                .read_text(encoding="utf-8").splitlines()]
        self.assertTrue(recs)
        for r in recs:
            self.assertEqual(set(r), {"alert_id", "alert"})
            blob = json.dumps(r)
            for leak in ("gt_status", "stratum", "eval_label", "labelled_refs",
                         "attacker_change_user", "dnsteal"):
                self.assertNotIn(leak, blob)
        # the unmatched alert must not be in any stratum
        with open(self.base / "out ev" / f"evalset_{SCEN}.csv", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertNotIn(f"{SCEN}:wazuh:4", {r["alert_id"] for r in rows})

    # ---- regression tests for the external review of 2026-10-12 ----------

    def _append(self, rel, lines):
        f = self.base / rel
        f.write_text(f.read_text(encoding="utf-8") + "".join(x + "\n" for x in lines),
                     encoding="utf-8")

    def _gt(self):
        rc, out = run(build_groundtruth.main, self.args + ["--overwrite"])
        self.assertEqual(rc, 0, out)
        with open(self.base / "out gt" / f"groundtruth_{SCEN}.csv", encoding="utf-8") as fh:
            return {r["alert_id"]: r for r in csv.DictReader(fh)}

    def test_fast_record_with_different_endpoints_is_not_a_twin(self):
        # An eve alert for flow 10.0.0.88 whose own fast copy is missing, plus a
        # fast alert for a DIFFERENT flow (10.0.0.77) in the same millisecond with
        # the same signature. Matching on time + signature alone lets the eve
        # record "absorb" the unrelated fast record, which then vanishes.
        ts = "2022-01-24T04:05:00.200000Z"
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            json.dumps({"@timestamp": ts, "location": "/var/log/suricata/eve.json",
                        "agent": {"ip": "10.0.0.1"}, "rule": {"level": 3},
                        "data": {"alert": {"signature": "ET INFO DNS Query to .biz TLD",
                                           "signature_id": 2027757},
                                 "src_ip": "10.0.0.88", "dest_ip": "10.0.0.1"}}),
            json.dumps({"@timestamp": ts, "location": "/var/log/suricata/fast.log",
                        "agent": {"ip": "10.0.0.1"},
                        "full_log": "01/24/2022-04:05:00.200000  [**] [1:2027757:1] ET INFO "
                                    "DNS Query to .biz TLD [**] [Classification: Misc] "
                                    "[Priority: 3] {UDP} 10.0.0.77:5353 -> 10.0.0.1:53"})])
        alerts, rep = load_scenario(self.base / "data/ait_ads", SCEN)
        self.assertEqual((rep.suricata_fast_twinned, rep.suricata_fast_orphan), (1, 2))
        self.assertIn(f"{SCEN}:suricata:9", {a.alert_id for a in alerts})   # 10.0.0.77 kept

    def _dns_alert(self, ts, name, src, dst):
        return json.dumps({"@timestamp": ts, "location": "/var/log/suricata/eve.json",
                           "agent": {"ip": "10.0.0.1"}, "rule": {"level": 3},
                           "data": {"alert": {"signature": "DNS test", "signature_id": 1},
                                    "dns": {"query": [{"rrname": name}]},
                                    "src_ip": src, "dest_ip": dst}})

    def test_dns_resolver_address_alone_is_not_forwarding(self):
        # External review case: the resolver log has an ATTACK-labelled query
        # from client 10.0.0.5; the alert is a different client (10.0.0.66)
        # asking the resolver (10.0.0.1) the same name. The resolver's address
        # is an endpoint of every client query, so it proves nothing about
        # forwarding and must not carry 10.0.0.5's label across.
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            self._dns_alert("2022-01-24T04:05:00.300000Z", "aGVsbG8.x.biz",
                            "10.0.0.66", "10.0.0.1")])
        st = self._gt()
        self.assertEqual(st[f"{SCEN}:suricata:8"]["gt_status"], "unlabelled_unexamined")
        self.assertEqual(st[f"{SCEN}:suricata:8"]["mapping_method"], "dns_unmapped")

    def test_dns_forwarded_leg_needs_a_logged_forward_to_that_upstream(self):
        d = f"data/ait_lds/{SCEN}"
        self._append(f"{d}/gather/inet-firewall/logs/dnsmasq.log", [
            "Jan 24 04:10:00 dnsmasq[7]: query[A] y.example from 10.0.0.5",
            "Jan 24 04:10:00 dnsmasq[7]: forwarded y.example to 9.9.9.9"])
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            self._dns_alert("2022-01-24T04:10:00.100000Z", "y.example", "10.0.0.1", "9.9.9.9"),
            self._dns_alert("2022-01-24T04:10:00.200000Z", "y.example", "10.0.0.1", "8.8.8.8"),
            self._dns_alert("2022-01-24T04:10:00.300000Z", "y.example", "10.0.0.66", "8.8.8.8")])
        st = self._gt()
        self.assertEqual(st[f"{SCEN}:suricata:8"]["mapping_method"], "dns_forwarded_leg")
        self.assertEqual(st[f"{SCEN}:suricata:8"]["gt_status"], "unlabelled_examined")
        for i in (9, 10):   # not the logged upstream / neither client nor resolver
            self.assertEqual(st[f"{SCEN}:suricata:{i}"]["gt_status"], "unlabelled_unexamined")

    def test_one_flow_with_two_dns_questions_is_two_events(self):
        # Two different questions in ONE flow; the earlier one is ordinary,
        # the later one hits the attack-labelled resolver line. Grouping them
        # would show the agent the ordinary question and score it as attack.
        self._append(f"data/ait_lds/{SCEN}/gather/inet-firewall/logs/dnsmasq.log",
                     ["Jan 24 04:05:00 dnsmasq[7]: query[A] ordinary.example from 10.0.0.5"])
        rec = lambda ts, q: json.dumps({
            "@timestamp": ts, "location": "/var/log/suricata/eve.json", "agent": {"ip": "10.0.0.1"},
            "rule": {"level": 3}, "data": {"alert": {"signature": "DNS test", "signature_id": 7},
                                           "dns": {"query": [{"rrname": q}]}, "flow_id": 77,
                                           "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"}})
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            rec("2022-01-24T04:05:00.050000Z", "ordinary.example"),
            rec("2022-01-24T04:05:00.150000Z", "aGVsbG8.x.biz")])
        st = self._gt()
        self.assertEqual(st[f"{SCEN}:suricata:8"]["gt_status"], "unlabelled_examined")
        self.assertEqual(st[f"{SCEN}:suricata:9"]["gt_status"], "attack")
        rc, out = self._evalset()
        self.assertEqual(rc, 0, out)
        ev = self.base / "out ev"
        with open(ev / f"evalset_{SCEN}.csv", encoding="utf-8") as fh:
            key = {r["alert_id"]: r for r in csv.DictReader(fh)}
        shown = {json.loads(x)["alert_id"]: json.loads(x)["alert"] for x in
                 (ev / f"evalset_{SCEN}.agent_inputs.jsonl").read_text(encoding="utf-8").splitlines()}
        for aid, a in shown.items():
            if a["extra"].get("dns_query") == "ordinary.example":
                self.assertEqual(key[aid]["eval_label"], "benign", aid)
            if a["extra"].get("dns_query") == "aGVsbG8.x.biz" and aid.endswith(":9"):
                self.assertEqual(key[aid]["eval_label"], "attack", aid)
        self.assertIn(f"{SCEN}:suricata:8", shown)
        self.assertIn(f"{SCEN}:suricata:9", shown)

    def test_fast_record_with_different_ports_is_not_a_twin(self):
        ts = "2022-01-24T04:07:00.500000Z"
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            json.dumps({"@timestamp": ts, "location": "/var/log/suricata/eve.json",
                        "agent": {"ip": "10.0.0.1"}, "rule": {"level": 3},
                        "data": {"alert": {"signature": "TLS test", "signature_id": 2230010},
                                 "src_ip": "10.0.0.88", "src_port": 1111, "dest_ip": "10.0.0.1",
                                 "dest_port": 443, "proto": "TCP"}}),
            json.dumps({"@timestamp": ts, "location": "/var/log/suricata/fast.log",
                        "agent": {"ip": "10.0.0.1"},
                        "full_log": "01/24/2022-04:07:00.500000  [**] [1:2230010:1] TLS test "
                                    "[**] [Classification: Decode] [Priority: 3] {TCP} "
                                    "10.0.0.88:2222 -> 10.0.0.1:443"})])
        alerts, rep = load_scenario(self.base / "data/ait_ads", SCEN)
        self.assertIn(f"{SCEN}:suricata:9", {a.alert_id for a in alerts})   # port 2222 kept

    def test_compressed_rotation_passes_independent_verification(self):
        import gzip
        for root in ("gather", "labels"):
            f = self.base / f"data/ait_lds/{SCEN}/{root}/intranet_server/logs/auth.log"
            f.with_name("auth.log.gz").write_bytes(gzip.compress(f.read_bytes()))
            f.unlink()
        rc, out = run(build_groundtruth.main, self.args)
        self.assertEqual(rc, 0, out)
        with open(self.base / "out gt" / f"groundtruth_{SCEN}.csv", encoding="utf-8") as fh:
            st = {r["alert_id"]: r for r in csv.DictReader(fh)}
        self.assertEqual(st[f"{SCEN}:wazuh:0"]["gt_status"], "attack")
        self.assertEqual(st[f"{SCEN}:wazuh:0"]["labelled_refs"],
                         "gather/intranet_server/logs/auth.log.gz:2")

    def test_dns_tie_with_disagreeing_labels_is_ambiguous(self):
        d = f"data/ait_lds/{SCEN}"
        same = "Jan 24 04:20:00 dnsmasq[7]: query[A] z.example from 10.0.0.5"
        self._append(f"{d}/gather/inet-firewall/logs/dnsmasq.log", [same, same])  # lines 2, 3
        self._append(f"{d}/labels/inet-firewall/logs/dnsmasq.log",
                     ['{"line": 2, "labels": ["dnsteal"]}'])
        self._append(f"data/ait_ads/{SCEN}_wazuh.json", [
            self._dns_alert("2022-01-24T04:20:00.300000Z", "z.example", "10.0.0.5", "10.0.0.1")])
        st = self._gt()
        self.assertEqual(st[f"{SCEN}:suricata:8"]["gt_status"], "ambiguous")
        self.assertEqual(st[f"{SCEN}:suricata:8"]["n_line_matches"], "2")

    def _evalset(self):
        return run(build_evalset.main, [
            "--scenario", SCEN, "--gt-dir", str(self.base / "out gt"),
            "--alerts-dir", str(self.base / "data/ait_ads"),
            "--overrides", str(self.base / "groundtruth/overrides.csv"),
            "--out-dir", str(self.base / "out ev"), "--overwrite"])

    def test_alert_file_changed_after_ground_truth_is_rejected(self):
        self.assertEqual(run(build_groundtruth.main, self.args)[0], 0)
        f = self.base / "data/ait_ads" / f"{SCEN}_wazuh.json"
        f.write_text(f.read_text(encoding="utf-8").replace("Accepted password for bob",
                                                           "Accepted password for eve"),
                     encoding="utf-8")   # same IDs, different content
        rc, out = self._evalset()
        self.assertEqual(rc, 1, out)
        self.assertIn("alert files changed", out)

    def test_unexamined_events_are_unverified_and_not_scored(self):
        self.assertEqual(run(build_groundtruth.main, self.args)[0], 0)
        rc, out = self._evalset()
        self.assertEqual(rc, 0, out)
        with open(self.base / "out ev" / f"evalset_{SCEN}.csv", encoding="utf-8") as fh:
            rows = {r["alert_id"]: r for r in csv.DictReader(fh)}
        r = rows[f"{SCEN}:wazuh:2"]                      # mail host, never examined
        self.assertEqual((r["eval_label"], r["scored"]), ("unverified", "no"))
        self.assertTrue(all(x["disposition"] == "" for x in rows.values()))
        self.assertTrue(all(x["eval_label"] != "benign" or x["examined_source"] == "1"
                            or x["label_source"] == "analyst_override" for x in rows.values()))

    def test_tampered_ground_truth_is_rejected(self):
        self.assertEqual(run(build_groundtruth.main, self.args)[0], 0)
        gt = self.base / "out gt" / f"groundtruth_{SCEN}.csv"
        gt.write_text(gt.read_text(encoding="utf-8").replace("unmatched", "attack"),
                      encoding="utf-8")
        rc, out = run(build_evalset.main, [
            "--scenario", SCEN, "--gt-dir", str(self.base / "out gt"),
            "--alerts-dir", str(self.base / "data/ait_ads"),
            "--overrides", str(self.base / "groundtruth/overrides.csv"),
            "--out-dir", str(self.base / "out ev")])
        self.assertEqual(rc, 1, out)
        self.assertIn("unchanged since its run", out)


if __name__ == "__main__":
    unittest.main()

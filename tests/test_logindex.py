"""Tests for the defender-log index and evidence bundles. Standard library + PyYAML.

    python -m unittest discover -s tests -t . -v      (from the project root)

A small synthetic scenario is built in a temporary folder whose path contains
spaces. Expected line numbers, matches and refusals are known in advance.
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from aisoc.logindex import build, bundle
from aisoc.logindex.lines import family, iter_raw, location_family
from aisoc.logindex.parsers import FileContext, kind_of, parse_line, pivots
from aisoc.logindex.store import LogStore
from groundtruth._io import iter_lines, location_family as gt_location_family, log_family

SCEN = "ixscen"
YEAR = 2022


def q(db_path, sql, one=False):
    """Run one query and close the connection (an open handle blocks cleanup on Windows)."""
    con = sqlite3.connect(db_path)
    try:
        cur = con.execute(sql)
        return cur.fetchone() if one else cur.fetchall()
    finally:
        con.close()


def run(fn, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fn(argv)
        except SystemExit as e:
            rc = e.code
    return rc, buf.getvalue()


AUTH = [
    "Jan 24 04:00:00 intranet-server sshd[2]: Accepted password for bob from 10.0.0.5 port 4422 ssh2",
    "Jan 24 04:37:40 intranet-server su[11]: Successful su for jhall by www-data",
    "Jan 24 04:37:40 intranet-server su[11]: pam_unix(su:session): session opened for user jhall by (uid=33)",
    "Jan 24 04:38:00 intranet-server sudo:    jhall : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    "Jan 24 04:39:00 intranet-server CRON[5]: pam_unix(cron:session): session opened for user root by (uid=0)",
    "Jan 24 04:39:00 intranet-server CRON[5]: pam_unix(cron:session): session opened for user root by (uid=0)",
    "no timestamp here at all",
]


CAROL = ("Jan 24 04:37:45 intranet-server sshd[77]: Accepted password for carol from 10.0.0.8"
         " port 1 ssh2")                       # exists ONLY as a forwarded copy
PDF = (b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
       + b"stream text without any NUL byte\n" * 400)
APACHE_ERR = [
    "[Sun Jan 23 06:25:03.376337 2022] [mpm_prefork:notice] [pid 449] AH00163: Apache/2.4.29"
    " (Ubuntu) OpenSSL/1.1.1 configured -- resuming normal operations",
    "[Sun Jan 23 06:25:03.376375 2022] [core:notice] [pid 449] AH00094: Command line:"
    " '/usr/sbin/apache2'",
    "TERM environment variable not set.",
    "No LSB modules are available.",
    "--2022-01-24 03:59:22--  https://github.com/ait-aecid/wphashcrack/archive/refs/tags/v0.1.tar.gz",
    "Resolving github.com (github.com)... 140.82.121.3",
    "Connecting to github.com (github.com)|140.82.121.3|:443... connected.",
    "HTTP request sent, awaiting response... 302 Found",
    "Location: https://codeload.github.com/ait-aecid/wphashcrack/tar.gz/refs/tags/v0.1 [following]",
    "--2022-01-24 03:59:22--  https://codeload.github.com/ait-aecid/wphashcrack/tar.gz/refs/tags/v0.1",
    "Resolving codeload.github.com (codeload.github.com)... 140.82.121.9",
]
CPU = json.dumps({"@timestamp": "2022-01-24T04:20:00.000Z", "host": {"name": "intranet-server"},
                  "event": {"dataset": "system.cpu"}, "system": {"cpu": {"total": {"pct": 0.97}}}})
CAROL_WRAP = json.dumps({"@timestamp": "2022-01-24T06:36:06.000Z",
                         "message": "Jan 24 04:37:45 intranet-server sshd[77]: Accepted password"
                                    " for carol from 10.0.0.8 port 1 ssh2",
                         "host": {"name": "intranet-server"},
                         "event": {"dataset": "system.auth", "module": "system"},
                         "log": {"file": {"path": "/var/log/auth.log"}, "offset": 1}})
BADBYTE = "Jan 24 04:50:00 intranet-server sshd[9]: Invalid user \udcff from 10.0.0.9 port 2"


def wazuh(ts, loc, agent, full_log, **data):
    r = {"@timestamp": ts, "location": loc, "agent": {"ip": agent}, "full_log": full_log,
         "rule": {"id": "5501", "level": 3, "description": f"rule for {loc}"}}
    if data:
        r["data"] = data
    return json.dumps(r)


def make_fixture(base: Path, shift_s: int = 0) -> None:
    lds = base / "data" / "ait_lds" / SCEN / "gather"
    ctx = base / "data" / "context" / SCEN
    ads = base / "data" / "ait_ads"
    for d in (lds, ctx, ads):
        d.mkdir(parents=True)
    (ctx / "assets.yaml").write_text(
        "intranet_server: {hostname: intranet-server, ipv4_addresses: [10.0.0.4],"
        " groups: [servers]}\n"
        "inet-firewall: {hostname: inet-firewall, ipv4_addresses: [10.0.0.1]}\n"
        "remote_employee_2: {hostname: re2, ipv4_addresses: [10.0.0.5], username: jhall,"
        " openvpn_user: jhall}\n"
        "monitoring: {hostname: monitoring, ipv4_addresses: [10.0.0.35], groups: [servers]}\n"
        "webserver: {hostname: webserver, ipv4_addresses: [10.0.0.68], groups: [servers]}\n"
        "ext_user_0: {hostname: ext-user-0, ipv4_addresses: [10.0.0.99],"
        " groups: [ext_user, internet]}\n"
        "internal_employee_0: {hostname: internal-employee-0, ipv4_addresses: [10.0.0.70],"
        " groups: [employee, intranet], username: mmorgan}\n", encoding="utf-8")
    logs = lds / "intranet_server" / "logs"
    (logs / "apache2").mkdir(parents=True)
    (logs / "audit").mkdir()
    # auth.log: CRLF on one line, a lone \r inside another, no newline at the end
    # line 1 ends CRLF; line 7 has a lone \r inside and no final newline
    raw = (AUTH[0] + "\r\n" + "\n".join(AUTH[1:6]) + "\n" + AUTH[6] + "\rpart").encode()
    (logs / "auth.log").write_bytes(raw)
    (logs / "audit" / "audit.log").write_text(
        "type=SYSCALL msg=audit(1643000000.123:77): pid=900 ppid=1 auid=4294967295 uid=33"
        " ses=4294967295 comm=\"cat\" exe=\"/bin/cat\" key=\"apacheexecve\"\n"
        "type=PROCTITLE msg=audit(1643000000.123:77): proctitle=636174002F6574632F706173737764\n",
        encoding="utf-8")
    with gzip.open(logs / "apache2" / "intranet.x.com-access.log.2.gz", "wb") as fh:
        fh.write(b'10.0.0.5 - - [24/Jan/2022:04:30:00 +0000] "GET /x?q=\\"a HTTP/1.1" 404 10'
                 b' "-" "WPScan v3.8"\n'
                 b'10.0.0.5 - - [24/Jan/2022:04:30:01 +0000] "GET /y HTTP/1.1" 200 10 "-" "curl"\n'
                 b'bad \xff byte line\n')
    fw = lds / "inet-firewall" / "logs"
    fw.mkdir(parents=True)
    others = "".join(f"Jan 24 04:05:00 dnsmasq[7]: query[A] aGVsbG8.x.biz from 10.0.1.{i}\n"
                     for i in range(120))
    (fw / "dnsmasq.log").write_text(
        others +
        "Jan 24 04:05:00 dnsmasq[7]: forwarded aGVsbG8.x.biz to 10.9.0.1\n"
        "Jan 24 04:05:00 dnsmasq[7]: reply aGVsbG8.x.biz is 1.2.3.4\n"
        "Jan 24 04:05:00 dnsmasq[7]: reply aGVsbG8.x.biz is 10.0.0.5\n"
        "Jan 24 04:05:30 dnsmasq[7]: query[A] aGVsbG8.x.biz from 10.0.0.5\n", encoding="utf-8")
    (fw / "wtmp").write_bytes(b"\x00\x01\x02binary")
    (lds / "intranet_server" / "configs").mkdir()
    (lds / "intranet_server" / "configs" / "apache2.conf").write_text("x\n", encoding="utf-8")
    (lds / "attacker_0" / "logs").mkdir(parents=True)
    (lds / "attacker_0" / "logs" / "attack.log").write_text("secret\n", encoding="utf-8")
    # testbed user-simulation logs: one by name, one by content
    (lds / "ext_user_0" / "logs").mkdir(parents=True)
    (lds / "ext_user_0" / "logs" / "sm.log").write_text(
        '{"level": "info", "message": "Created state machine", "run": "r", "seed": 1}\n',
        encoding="utf-8")
    (lds / "internal_employee_0" / "logs" / "downloads").mkdir(parents=True)
    # downloaded artifacts: a PDF whose first 8 KB contain no NUL byte, and plain text
    (lds / "internal_employee_0" / "logs" / "downloads" / "ownCloud_Manual.pdf").write_bytes(PDF)
    (lds / "internal_employee_0" / "logs" / "downloads" / "world.txt").write_text(
        "hello world\n", encoding="utf-8")
    # the same PDF bytes outside downloads/ and without a .pdf name: caught by its header
    (lds / "webserver" / "logs" / "manual").parent.mkdir(parents=True, exist_ok=True)
    (lds / "webserver" / "logs" / "manual").write_bytes(PDF)
    # an unfamiliar but legitimate text log: must still be indexed
    (lds / "webserver" / "logs" / "myapp").mkdir(parents=True, exist_ok=True)
    (lds / "webserver" / "logs" / "myapp" / "odd.trace").write_text(
        "2022-01-24 04:00:01 worker started\n", encoding="utf-8")
    (lds / "internal_employee_0" / "logs" / "activity.json").write_text(
        '{"current_state": "initial", "message": "Executing transition a -> b"}\n',
        encoding="utf-8")
    # collector copies forwarded by Logstash (raw Beats records, no filter)
    mon = lds / "monitoring" / "logs" / "logstash" / "intranet-server"
    mon.mkdir(parents=True)

    def beat(collected, line):
        return json.dumps({"@timestamp": collected, "message": line,
                           "host": {"name": "intranet-server"},
                           "event": {"dataset": "system.auth", "module": "system"},
                           "log": {"file": {"path": "/var/log/auth.log"}, "offset": 1}})
    (mon / "2022-01-24-system.cpu.log").write_text(CPU + "\n", encoding="utf-8")
    (mon / "2022-01-24-apache.error.log").write_text(json.dumps(
        {"@timestamp": "2022-01-24T05:00:10.000Z", "message": APACHE_ERR[2],
         "host": {"name": "intranet-server"}, "event": {"dataset": "apache.error"},
         "log": {"file": {"path": "/var/log/apache2/error.log"}}}) + "\n", encoding="utf-8")
    (mon / "2022-01-24-system.auth.log").write_text(
        beat("2022-01-24T06:36:01.681Z", AUTH[1]) + "\n" + CAROL_WRAP + "\n", encoding="utf-8")
    # a pid 11 on ANOTHER host, unrelated to the su session (pid 11) on intranet_server
    (lds / "webserver" / "logs").mkdir(parents=True, exist_ok=True)
    (lds / "webserver" / "logs" / "auth.log").write_text(
        "Jan 24 04:37:41 webserver sshd[11]: Accepted password for mallory from 10.7.7.7"
        " port 1 ssh2\n", encoding="utf-8")
    # a line with a non-UTF-8 byte, and an alert carrying it
    (logs / "auth.log.1").write_bytes(BADBYTE.encode("utf-8", "surrogateescape") + b"\n"
                                      + AUTH[0].encode() + b"\n")
    # Apache error log with wget output (first lines of the real intranet error.log.2)
    (logs / "apache2" / "error.log.2").write_text("\n".join(APACHE_ERR) + "\n", encoding="utf-8")
    # Suricata fast.log and stats.log on the firewall
    (fw / "suricata").mkdir()
    (fw / "suricata" / "fast.log").write_text(
        "01/24/2022-04:05:00.100000  [**] [1:2027757:1] ET INFO DNS Query to .biz TLD [**]"
        " [Classification: Misc] [Priority: 3] {UDP} 10.0.0.5:5353 -> 10.0.0.1:53\n"
        "01/24/2022-04:06:00.000000  [**] [1:2230010:1] SURICATA TLS invalid record [**]"
        " [Classification: Decode] [Priority: 3] {TCP} 3.3.3.3:443 -> 10.0.0.5:5000\n",
        encoding="utf-8")
    (fw / "suricata" / "stats.log").write_text(
        "-" * 40 + "\nDate: 1/24/2022 -- 04:05:00 (uptime: 0d, 00h 00m 30s)\n" + "-" * 40 + "\n"
        "decoder.pkts                                  | Total                     | 2\n",
        encoding="utf-8")
    (lds / "unlisted_host" / "logs").mkdir(parents=True)
    (lds / "unlisted_host" / "logs" / "auth.log").write_text("x\n", encoding="utf-8")

    def iso(sec):
        from datetime import datetime, timezone
        return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")

    base_t = 1642996800   # 2022-01-24T04:00:00Z
    offs = [0, 2260, 2260, 2280]   # line times of AUTH[0..3]
    w = [wazuh(iso(base_t + o + shift_s), "/var/log/auth.log", "10.0.0.4",
               AUTH[i].replace("\r", "")) for i, o in enumerate(offs)]
    # a 5th and 6th pair for the min_pairs threshold: the repeated CRON line is
    # NOT unique, so it must be skipped, not paired
    w.append(wazuh(iso(base_t + 2340 + shift_s), "/var/log/auth.log", "10.0.0.4", AUTH[5]))
    w.append(wazuh("2022-01-24T04:30:00.000000Z", "/var/log/apache2/intranet-access.log",
                   "10.0.0.4", '10.0.0.5 - - [24/Jan/2022:04:30:00 +0000] "GET /x?q=\\"a HTTP/1.1"'
                   ' 404 10 "-" "WPScan v3.8"', srcip="10.0.0.5"))
    w.append(json.dumps({"@timestamp": "2022-01-24T04:05:00.100000Z",
                         "location": "/var/log/suricata/eve.json", "agent": {"ip": "10.0.0.1"},
                         "rule": {"level": 3},
                         "data": {"alert": {"signature": "ET INFO DNS Query to .biz TLD",
                                            "signature_id": 2027757},
                                  "dns": {"query": [{"rrname": "aGVsbG8.x.biz"}]},
                                  "src_ip": "10.0.0.5", "src_port": 5353, "dest_ip": "10.0.0.1",
                                  "dest_port": 53, "proto": "UDP", "flow_id": 11}}))
    w.append(wazuh("2022-01-24T04:53:20.123000Z", "/var/log/audit/audit.log", "10.0.0.4",
                   "type=SYSCALL msg=audit(1643000000.123:77): pid=900 ppid=1 auid=4294967295"
                   " uid=33 ses=4294967295 comm=\"cat\" exe=\"/bin/cat\" key=\"apacheexecve\""
                   " type=PROCTITLE msg=audit(1643000000.123:77): proctitle=636174"))
    w.append(wazuh("2022-01-24T04:37:45.000000Z", "/var/log/auth.log", "10.0.0.4", CAROL))
    w.append(wazuh("2022-01-24T04:50:00.000000Z", "/var/log/auth.log", "10.0.0.4", BADBYTE))
    (ads / f"{SCEN}_wazuh.json").write_text("\n".join(w) + "\n", encoding="utf-8")
    def am(ts, raw, res, agent):
        return json.dumps(
            {"AnalysisComponent": {"AnalysisComponentName": "AMiner: New value",
                                   "AnalysisComponentType": "NewMatchPathValueDetector"},
             "LogData": {"Timestamps": [ts], "RawLogData": [raw], "LogResources": [res],
                         "LogLinesCount": 1}, "AMiner": {"ID": agent}})
    (ads / f"{SCEN}_aminer.json").write_text("\n".join([
        am(1642996762.0, APACHE_ERR[5], "file:///var/log/apache2/error.log", "10.0.0.4"),
        # raised by the monitoring host's detector on the collector's CPU file
        am(1642998000.0, CPU, "file:///var/log/logstash/intranet-server/system.cpu.log",
           "10.0.0.35"),
        # quotes the collector's wrapper line of the forwarded carol record
        am(1642999065.0, CAROL_WRAP,
           "file:///var/log/logstash/intranet-server/system.auth.log", "10.0.0.35"),
        # a line whose direct copy has no timestamp; a forwarded copy exists at 05:00:10
        am(1643000400.0, APACHE_ERR[2], "file:///var/log/apache2/error.log", "10.0.0.4"),
    ]) + "\n", encoding="utf-8")


class Base(unittest.TestCase):
    shift_s = 0

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ix test ")
        self.base = Path(self._tmp.name)
        make_fixture(self.base, self.shift_s)
        d = self.base / "data"
        self.args = ["--scenario", SCEN, "--lds-dir", str(d / "ait_lds"),
                     "--context-dir", str(d / "context"), "--alerts-dir", str(d / "ait_ads"),
                     "--out-dir", str(d / "indexes")]
        self.db_path = d / "indexes" / f"{SCEN}.sqlite"

    def tearDown(self):
        self._tmp.cleanup()

    def built(self):
        rc, out = run(build.main, self.args)
        self.assertEqual(rc, 0, out)
        return out


class LineConvention(unittest.TestCase):
    def test_line_numbers_match_the_evaluator_exactly(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "a.log"
            p.write_bytes(b"one\r\ntwo\rstill two\n\xff bad\nlast no newline")
            g = Path(t) / "b.log.1.gz"
            with gzip.open(g, "wb") as fh:
                fh.write(b"x\ny\r\n")
            for f in (p, g):
                self.assertEqual(list(iter_raw(f)), list(iter_lines(f)), f.name)
            self.assertEqual([n for n, _ in iter_raw(p)], [1, 2, 3, 4])

    def test_families_match_the_evaluator(self):
        for rel in ("apache2/intranet.x.com-access.log.2", "auth.log.1", "audit/audit.log",
                    "logstash/intranet-server/2022-01-24-system.cpu.log", "horde/h-error.log.3.gz",
                    "dnsmasq.log", "exim4/mainlog.1"):
            d, b = log_family(rel)
            self.assertEqual(family(rel), f"{d}|{b}", rel)
        for loc in ("/var/log/apache2/intranet-access.log", "/var/log/auth.log",
                    "file:///var/log/audit/audit.log", "/opt/x.log", None):
            g = gt_location_family(loc)
            self.assertEqual(location_family(loc), f"{g[0]}|{g[1]}" if g else None, loc)


class Parsers(unittest.TestCase):
    def p(self, rel, text, year=YEAR):
        return parse_line(kind_of(family(rel)), text, FileContext(year))

    def test_unparseable_line_keeps_no_timestamp(self):
        ts, method, _ = self.p("auth.log", "no timestamp here at all")
        self.assertIsNone(ts)
        self.assertIsNone(method)

    def test_impossible_date_is_not_invented(self):
        ts, _, _ = self.p("auth.log", "Feb 30 10:00:00 h sshd[1]: x")
        self.assertIsNone(ts)

    def test_invalid_ip_is_not_an_entity(self):
        _, _, e = self.p("auth.log", "Jan 24 04:00:00 h x[1]: 999.1.1.1 10.0.0.300 1.2.3.4")
        self.assertEqual([v for t, _, v in e if t == "ip"], ["1.2.3.4"])

    def test_sudo_and_su_actor_and_target(self):
        _, _, e = self.p("auth.log", AUTH[3])
        self.assertIn(("user", "actor", "jhall"), e)
        self.assertIn(("user", "target", "root"), e)
        self.assertIn(("cmdline", "", "/bin/cat /etc/shadow"), e)
        _, _, e = self.p("auth.log", AUTH[1])
        self.assertIn(("user", "target", "jhall"), e)
        self.assertIn(("user", "actor", "www-data"), e)

    def test_audit_epoch_hex_proctitle_and_unset_ids(self):
        ts, method, e = self.p("audit/audit.log", "type=PROCTITLE msg=audit(1643000000.123:77):"
                                                  " proctitle=636174002F6574632F706173737764")
        self.assertEqual(method, "audit_epoch")
        self.assertAlmostEqual(ts, 1643000000.123, places=3)
        self.assertIn(("cmdline", "", "cat /etc/passwd"), e)
        _, _, e = self.p("audit/audit.log", "type=SYSCALL msg=audit(1.0:1): auid=4294967295 ses=4294967295 pid=5")
        piv = pivots("audit", e)
        self.assertNotIn("auid", [t for t, _, _ in piv])
        self.assertNotIn("ses", [t for t, _, _ in piv])
        self.assertIn(("pid", "", "5"), piv)

    def test_apache_access_with_escaped_quote_and_offset(self):
        ts, method, e = self.p("apache2/x-access.log",
                               '10.0.0.5 - - [24/Jan/2022:06:30:00 +0200] "GET /x?q=\\"a HTTP/1.1" 404 10 "-" "UA"')
        self.assertEqual(method, "apache_offset")
        self.assertEqual(ts, 1642996800 + 1800)          # 04:30Z
        self.assertIn(("http_status", "", "404"), e)
        self.assertIn(("user_agent", "", "UA"), e)

    def test_dnsmasq_roles(self):
        _, _, q = self.p("dnsmasq.log", "Jan 24 04:05:00 dnsmasq[7]: query[A] a.x.biz from 10.0.0.5")
        _, _, f = self.p("dnsmasq.log", "Jan 24 04:05:00 dnsmasq[7]: forwarded a.x.biz to 10.9.0.1")
        self.assertIn(("ip", "client", "10.0.0.5"), q)
        self.assertIn(("ip", "upstream", "10.9.0.1"), f)
        self.assertIn(("dns_domain", "", "x.biz"), q)
        self.assertNotIn("pid", [t for t, _, _ in pivots("dnsmasq", q)])

    def test_year_rollover_inside_a_file(self):
        ctx = FileContext(2021)
        k = kind_of(family("auth.log"))
        a = parse_line(k, "Dec 31 23:59:59 h x: a", ctx)
        b = parse_line(k, "Jan  1 00:00:01 h x: b", ctx)
        self.assertEqual(b[0] - a[0], 2)
        self.assertEqual(b[1], "syslog_year_rollover")


class Build(Base):
    def test_plan_lists_and_rejects_without_building(self):
        rc, out = run(build.main, self.args + ["--plan"])
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.db_path.exists())
        self.assertIn("attacker_0/", out)
        self.assertIn("unlisted_host/", out)
        self.assertIn("binary", out)

    def test_every_line_indexed_with_evaluator_line_numbers(self):
        self.built()
        rows = q(self.db_path, "SELECT e.line_no, e.raw FROM events e JOIN source_files f"
                 " ON f.file_id = e.file_id WHERE f.rel_path"
                 " = 'intranet_server/logs/auth.log' ORDER BY e.line_no")
        p = self.base / "data/ait_lds" / SCEN / "gather/intranet_server/logs/auth.log"
        self.assertEqual(rows, list(iter_lines(p)))
        paths = {r[0] for r in q(self.db_path, "SELECT rel_path FROM source_files")}
        self.assertEqual(paths, {"intranet_server/logs/auth.log",
                                 "intranet_server/logs/auth.log.1",
                                 "intranet_server/logs/audit/audit.log",
                                 "intranet_server/logs/apache2/intranet.x.com-access.log.2.gz",
                                 "inet-firewall/logs/dnsmasq.log",
                                 "monitoring/logs/logstash/intranet-server/2022-01-24-system.auth.log",
                                 "monitoring/logs/logstash/intranet-server/2022-01-24-system.cpu.log",
                                 "monitoring/logs/logstash/intranet-server/2022-01-24-apache.error.log",
                                 "webserver/logs/auth.log",
                                 "webserver/logs/myapp/odd.trace",
                                 "intranet_server/logs/apache2/error.log.2",
                                 "inet-firewall/logs/suricata/fast.log",
                                 "inet-firewall/logs/suricata/stats.log"})
        ts_none = q(self.db_path, "SELECT COUNT(*) FROM events e JOIN source_files f ON"
                                  " f.file_id = e.file_id WHERE e.ts IS NULL AND f.rel_path IN"
                                  " ('intranet_server/logs/auth.log', 'intranet_server/logs/"
                                  "apache2/intranet.x.com-access.log.2.gz')", one=True)[0]
        self.assertEqual(ts_none, 2)    # the no-timestamp line and the bad-byte line

    def test_existing_index_is_not_overwritten(self):
        self.built()
        rc, out = run(build.main, self.args)
        self.assertEqual(rc, 2, out)
        rc, out = run(build.main, self.args + ["--overwrite"])
        self.assertEqual(rc, 0, out)
        self.assertTrue(any(p.name.endswith(".bak") for p in self.db_path.parent.iterdir()))

    def test_missing_inventory_is_a_usage_error(self):
        (self.base / "data/context" / SCEN / "assets.yaml").unlink()
        rc, _ = run(build.main, self.args)
        self.assertEqual(rc, 2)

    def test_timestamps_verified_per_host_and_copy(self):
        self.built()
        v = {(r[0], r[1], r[2], r[3]): r[4:] for r in q(
            self.db_path, "SELECT host, family, source, copy, pairs, within_1s, nonunique,"
                          " status FROM ts_verification")}
        direct = v[("intranet_server", "|auth.log", "wazuh", "direct")]
        self.assertEqual(direct, (5, 5, 1, "verified"))   # repeated CRON line skipped
        fwd = v[("intranet_server", "|auth.log", "wazuh", "forwarded")]
        self.assertEqual(fwd[:2], (2, 2))     # su copy + carol: event time, not collection time

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlink_escaping_logs_is_rejected(self):
        outside = self.base / "outside.log"
        outside.write_text("Jan 24 04:00:00 h x: secret\n", encoding="utf-8")
        link = self.base / "data/ait_lds" / SCEN / "gather/intranet_server/logs/evil.log"
        link.symlink_to(outside)
        rc, out = run(build.main, self.args)
        self.assertEqual(rc, 0, out)
        self.assertIn("resolves outside logs/", out)
        n = q(self.db_path, "SELECT COUNT(*) FROM events WHERE raw LIKE '%secret%'", one=True)[0]
        self.assertEqual(n, 0)


class ShiftedClock(Base):
    shift_s = 3600      # alerts one hour off: a wrong time-zone assumption

    def test_wrong_zone_assumption_is_reported(self):
        out = self.built()
        r = q(self.db_path, "SELECT within_1s, pairs, status FROM ts_verification WHERE"
                            " host='intranet_server' AND family='|auth.log' AND source='wazuh'"
                            " AND copy='direct'", one=True)
        self.assertEqual(r, (1, 5, "mismatch"))    # only the unshifted bad-byte line agrees
        self.assertNotIn("[FAIL]", out)


class Bundles(Base):
    def setUp(self):
        super().setUp()
        self.built()
        self.inputs = self.base / "inputs.jsonl"
        from aisoc.normalise import load_scenario
        alerts, _ = load_scenario(self.base / "data/ait_ads", SCEN)
        self.alerts = {a.alert_id: a.to_dict() for a in alerts}
        self.inputs.write_text("\n".join(json.dumps({"alert_id": k, "alert": v})
                                         for k, v in self.alerts.items()) + "\n", encoding="utf-8")
        self.store = LogStore(self.db_path)
        self.inv, self.ip2host = build.load_inventory(self.base / "data/context" / SCEN / "assets.yaml")

    def tearDown(self):
        self.store.close()
        super().tearDown()

    def b(self, needle):
        aid = next(k for k, v in self.alerts.items() if needle in (v.get("raw_log") or "")
                   or needle in json.dumps(v.get("extra")))
        return bundle.build_bundle(self.store, self.inv, self.ip2host, self.alerts[aid])

    def test_su_alert_finds_its_line_and_the_session(self):
        b = self.b("Successful su for jhall")
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        self.assertEqual(b["trigger"]["events"][0]["ref"], "intranet_server/logs/auth.log:2")
        refs = [e["ref"] for e in b["related_events"]["events"]]
        self.assertIn("intranet_server/logs/auth.log:3", refs)     # same su pid 11
        self.assertEqual(b["asset_context"]["accounts"]["jhall"],
                         {"affiliation": "company account", "vpn_account": True,
                          "company_workstations": ["remote_employee_2"]})
        self.assertEqual(b["trigger"]["total"], 1)        # forwarded copy not counted twice
        self.assertTrue(any(n["search"] == "deduplication" for n in b["retrieval_notes"]))

    def test_dns_alert_lists_the_clients_query_first(self):
        b = self.b("aGVsbG8.x.biz")
        # 120 other clients asked first; the alert's own client must still be found
        self.assertEqual(b["trigger"]["status"], "name_and_client_match")
        self.assertIn("from 10.0.0.5", b["trigger"]["events"][0]["text"])

    def test_audit_alert_joins_records_by_event_id(self):
        b = self.b("apacheexecve")
        self.assertEqual(b["trigger"]["status"], "audit_event")
        self.assertEqual(len(b["trigger"]["events"]), 2)
        self.assertNotIn("4294967295", json.dumps(b["related_events"]["pivots"]))

    def test_repeated_line_is_reported_as_ambiguous(self):
        b = self.b("CRON[5]")
        self.assertEqual(b["trigger"]["status"], "exact_multiple")
        self.assertTrue(any("ambiguity" in n for n in b["retrieval_notes"]))

    def test_bundle_carries_no_label_vocabulary(self):
        txt = json.dumps([self.b(n) for n in ("Successful su", "aGVsbG8", "apacheexecve")])
        for word in ("eval_label", "stratum", "unlabelled", "ground_truth", "disposition",
                     "attack", "benign"):
            self.assertNotIn(word, txt.lower(), word)

    def test_simulated_internet_host_looks_like_any_unknown_ip(self):
        inv = {"fw": {"groups": ["firewall", "internet"], "ipv4_addresses": ["10.0.0.1"]},
               "ext": {"groups": ["ext_user", "internet"], "ipv4_addresses": ["10.0.0.99"]},
               "home": {"groups": ["remote_employee", "internet"], "ipv4_addresses": ["10.0.0.7"],
                        "username": "jhall", "openvpn_user": "jhall"}}
        ip2host = {"10.0.0.1": "fw", "10.0.0.99": "ext", "10.0.0.7": "home"}
        v = bundle._asset_view(inv, ip2host, None, ["10.0.0.99", "10.6.6.6", "10.0.0.7", "10.0.0.1"],
                               ["jhall"])
        self.assertEqual(v["ips"]["10.0.0.99"], v["ips"]["10.6.6.6"])
        self.assertEqual(v["ips"]["10.0.0.7"], bundle.NOT_COMPANY)
        self.assertNotEqual(v["ips"]["10.0.0.1"], bundle.NOT_COMPANY)    # company firewall
        self.assertEqual(v["accounts"]["jhall"], {"affiliation": "company VPN account",
                                                  "vpn_account": True,
                                                  "company_workstations": []})

    def test_inputs_with_extra_keys_are_refused(self):
        bad = self.base / "bad.jsonl"
        bad.write_text(json.dumps({"alert_id": "x", "alert": {}, "eval_label": "attack"}) + "\n",
                       encoding="utf-8")
        with self.assertRaises(ValueError):
            bundle.read_inputs(bad)

    def test_cli_writes_windows_safe_names(self):
        out = self.base / "bundles out"
        rc, log = run(bundle.main, ["--scenario", SCEN, "--index", str(self.db_path),
                                    "--context-dir", str(self.base / "data/context"),
                                    "--inputs", str(self.inputs), "--out-dir", str(out), "--all"])
        self.assertEqual(rc, 0, log)
        names = [p.name for p in out.iterdir()]
        self.assertTrue(names and all(":" not in n for n in names))
        rc, _ = run(bundle.main, ["--scenario", SCEN, "--index", str(self.db_path),
                                  "--context-dir", str(self.base / "data/context"),
                                  "--inputs", str(self.inputs), "--out-dir", str(out)])
        self.assertEqual(rc, 2)        # refuses a non-empty output folder

    def test_hostile_search_values_are_only_data(self):
        n, rows = self.store.by_entities([("user", "x' OR 1=1 --")], 0, 2e9)
        self.assertEqual((n, rows), (0, []))
        n, rows, _ = self.store.find_exact("intranet_server", None, "'; DROP TABLE events; --",
                                           0, 2e9)
        self.assertEqual(n, 0)
        self.assertGreater(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)


class ReviewFindings(Base):
    """One reproduction per finding of the 17 Oct external review of v6."""

    def setUp(self):
        super().setUp()
        self.built()
        from aisoc.normalise import load_scenario
        alerts, _ = load_scenario(self.base / "data/ait_ads", SCEN)
        self.alerts = {a.alert_id: a.to_dict() for a in alerts}
        self.store = LogStore(self.db_path)
        self.inv, self.ip2host = build.load_inventory(
            self.base / "data/context" / SCEN / "assets.yaml")

    def tearDown(self):
        self.store.close()
        super().tearDown()

    def alert_with(self, needle):
        return next(v for v in self.alerts.values() if needle in (v.get("raw_log") or ""))

    def bundle_for(self, a):
        return bundle.build_bundle(self.store, self.inv, self.ip2host, a)

    def write_inputs(self, rows):
        p = self.base / "in.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        return p

    def cli(self, inputs, *extra):
        return run(bundle.main, ["--scenario", SCEN, "--index", str(self.db_path),
                                 "--context-dir", str(self.base / "data/context"),
                                 "--inputs", str(inputs),
                                 "--out-dir", str(self.base / "b out"), *extra])

    # 1 ---------------------------------------------------------------------
    def test_1_simulation_logs_are_rejected_and_reported(self):
        paths = {r[0] for r in q(self.db_path, "SELECT rel_path FROM source_files")}
        self.assertFalse(any("ext_user_0" in p or "internal_employee_0" in p for p in paths))
        rej = dict(json.loads(q(self.db_path, "SELECT value FROM meta WHERE key='rejected'",
                                one=True)[0]))
        self.assertIn("simulation", rej["ext_user_0/logs/sm.log"])
        self.assertIn("simulation", rej["internal_employee_0/logs/activity.json"])

    # 2 ---------------------------------------------------------------------
    def test_2_forwarded_record_keeps_event_time_and_source_host(self):
        r = q(self.db_path, "SELECT host, via_host, family, ts, collector_ts, inner FROM events"
                            " WHERE via_host IS NOT NULL AND inner LIKE '%su for jhall%'", one=True)
        host, via, fam, ts, cts, inner = r
        self.assertEqual((host, via, fam), ("intranet_server", "monitoring", "|auth.log"))
        self.assertEqual(ts, 1642996800 + 2260)                 # Jan 24 04:37:40 in the line
        self.assertAlmostEqual(cts - ts, 7101.681, places=3)    # collector time kept apart
        self.assertEqual(inner, AUTH[1])

    def test_2_forwarded_only_line_is_found_and_marked(self):
        b = self.bundle_for(self.alert_with("carol"))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        ev = b["trigger"]["events"][0]
        self.assertEqual(ev["forwarded"]["collector_host"], "monitoring")
        self.assertEqual(ev["text"], CAROL)
        self.assertIn(("user", "", "carol"), [(x["type"], x["role"], x["value"])
                                              for x in ev["entities"]])

    # 3 ---------------------------------------------------------------------
    def test_3_process_id_does_not_link_different_hosts(self):
        a = dict(self.alert_with("Successful su for jhall"))
        a["src_ip"] = "10.0.0.68"          # make webserver a peer of the alert
        b = self.bundle_for(a)
        texts = [e["text"] for e in b["related_events"]["events"]]
        self.assertFalse(any("mallory" in t for t in texts), texts)
        self.assertTrue(any("session opened for user jhall" in t for t in texts))
        scopes = {p["type"]: p["scope"] for p in b["related_events"]["pivots"]}
        self.assertEqual(scopes["pid"], "alert host only")

    # 4 ---------------------------------------------------------------------
    def test_4_account_on_internet_host_only_is_unknown(self):
        inv = {"home": {"groups": ["ext_user", "internet"], "username": "zed"},
               "srv": {"groups": ["servers"], "username": "amy"}}
        v = bundle._asset_view(inv, {}, None, [], ["zed", "amy", "nobody"])
        self.assertEqual(v["accounts"]["zed"], {"affiliation": "unknown"})
        self.assertEqual(v["accounts"]["nobody"], {"affiliation": "unknown"})
        self.assertEqual(v["accounts"]["amy"]["affiliation"], "company account")

    # 5 ---------------------------------------------------------------------
    def test_5_inner_or_nested_answer_fields_are_refused(self):
        aid, a = next(iter(self.alerts.items()))
        top = dict(a, eval_label="attack")
        with self.assertRaises(ValueError):
            bundle.read_inputs(self.write_inputs([{"alert_id": aid, "alert": top}]))
        nested = json.loads(json.dumps(a))
        nested["extra"] = dict(nested.get("extra") or {}, eval_label="attack")
        rc, out = self.cli(self.write_inputs([{"alert_id": aid, "alert": nested}]), "--all")
        self.assertEqual(rc, 2, out)
        self.assertIn("differs from the indexed alert", out)

    def test_5_mismatched_ids_and_scenario_are_refused(self):
        (aid, a), (aid2, _) = list(self.alerts.items())[:2]
        with self.assertRaises(ValueError):
            bundle.read_inputs(self.write_inputs([{"alert_id": aid2, "alert": a}]))
        other = dict(a, scenario="harrison")
        rc, out = self.cli(self.write_inputs([{"alert_id": aid, "alert": other}]), "--all")
        self.assertEqual(rc, 2, out)

    # 6 ---------------------------------------------------------------------
    def test_6_budget_is_measured_on_the_final_bundle_and_enforced(self):
        a = dict(self.alert_with("Successful su for jhall"), raw_log="x" * 30000)
        b = self.bundle_for(a)
        self.assertEqual(b["budget"]["chars"], len(bundle.model_json(b)))
        self.assertLessEqual(b["budget"]["chars"], bundle.BUDGET_CHARS)
        self.assertEqual(b["budget"]["status"], "within_limit")
        self.assertTrue(b["alert"]["raw_log_excerpted"])

    def test_6_bundle_that_cannot_fit_is_marked_oversized(self):
        old = bundle.BUDGET_CHARS
        bundle.BUDGET_CHARS = 300
        try:
            b = self.bundle_for(self.alert_with("Successful su for jhall"))
        finally:
            bundle.BUDGET_CHARS = old
        self.assertEqual(b["budget"]["status"], "oversized")
        self.assertEqual(b["budget"]["chars"], len(bundle.model_json(b)))

    # 7 ---------------------------------------------------------------------
    def test_7_non_utf8_line_survives_file_to_bundle_file(self):
        aid = next(k for k, v in self.alerts.items() if "\udcff" in (v.get("raw_log") or ""))
        inputs = self.write_inputs([{"alert_id": k, "alert": v} for k, v in self.alerts.items()])
        rc, out = self.cli(inputs, "--alert-ids", aid)
        self.assertEqual(rc, 0, out)
        f = self.base / "b out" / (aid.replace(":", "_") + ".json")
        b = json.loads(f.read_text(encoding="ascii"))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        self.assertEqual(b["trigger"]["events"][0]["text"], BADBYTE)

    # downloads / documents (real russellmitchell --plan accepted 15 PDFs + world.txt)
    def test_downloaded_artifacts_and_documents_are_rejected(self):
        from aisoc.logindex.lines import looks_binary
        pdf = self.base / "data/ait_lds" / SCEN / "gather/webserver/logs/manual"
        self.assertFalse(looks_binary(pdf))        # the NUL probe alone would accept it
        rej = dict(json.loads(q(self.db_path, "SELECT value FROM meta WHERE key='rejected'",
                                one=True)[0]))
        self.assertIn("downloads", rej["internal_employee_0/logs/downloads/ownCloud_Manual.pdf"])
        self.assertIn("downloads", rej["internal_employee_0/logs/downloads/world.txt"])
        self.assertIn("PDF document", rej["webserver/logs/manual"])
        paths = {r[0] for r in q(self.db_path, "SELECT rel_path FROM source_files")}
        self.assertIn("webserver/logs/myapp/odd.trace", paths)   # unfamiliar text log kept
        self.assertTrue(pdf.exists())                            # originals untouched

    # 18 Oct: timestamp samples (fast.log, wget output in Apache error.log, stats.log)
    def test_fastlog_time_parsed_and_checked_against_suricata_alerts(self):
        m = q(self.db_path, "SELECT e.ts_method FROM events e JOIN source_files f ON"
                            " f.file_id = e.file_id WHERE f.rel_path LIKE '%fast.log'", one=True)
        self.assertEqual(m[0], "suricata_fast_naive_utc")
        r = q(self.db_path, "SELECT pairs, within_1s, unmatched FROM ts_verification WHERE"
                            " host='inet-firewall' AND family='suricata|fast.log'"
                            " AND source='suricata_alert'", one=True)
        self.assertEqual(r, (1, 1, 1))   # one line matches the eve alert; the other has none

    def test_untimestamped_output_keeps_no_time_but_gets_bounds_and_context(self):
        b = self.bundle_for(self.alert_with("Resolving github.com"))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        ev = b["trigger"]["events"][0]
        self.assertIsNone(ev["ts"])
        nt = ev["neighbouring_timestamps"]
        self.assertEqual(nt["previous_timestamped_line_utc"], "2022-01-24T03:59:22Z")
        self.assertIn("not bounds", nt["note"])
        ctx = [e["text"] for e in b["trigger_context"]["events"]]
        self.assertEqual(ctx, APACHE_ERR[6:9])         # stops at the next timestamped line
        self.assertTrue(all(e["position"] > 0 for e in b["trigger_context"]["events"]))

    def test_jan23_time_is_not_copied_onto_later_output(self):
        r = q(self.db_path, "SELECT e.file_id, e.line_no, e.ts FROM events e JOIN source_files f"
                            " ON f.file_id = e.file_id WHERE f.rel_path LIKE '%error.log.2'"
                            " AND e.line_no = 3", one=True)
        self.assertIsNone(r[2])                                 # "TERM environment ..."
        lo, hi = self.store.neighbour_timestamps(r[0], r[1])
        self.assertAlmostEqual(lo, 1642919103.376375, places=3)  # Jan 23 06:25:03
        self.assertEqual(hi, 1642996762.0)                       # Jan 24 03:59:22

    def test_wget_line_carries_its_url(self):
        ts, method, e = parse_line("apache_error", APACHE_ERR[4], FileContext(YEAR))
        self.assertEqual(method, "wget_naive_utc")
        self.assertIn(("url", "download", APACHE_ERR[4].split()[-1]), e)

    def test_dns_answer_with_the_clients_ip_is_not_a_client_match(self):
        b = self.bundle_for(next(v for v in self.alerts.values()
                                 if (v.get("extra") or {}).get("dns_query")))
        first = b["trigger"]["events"][0]["text"]
        self.assertIn("query[A] aGVsbG8.x.biz from 10.0.0.5", first)

    def test_rotation_overlap_is_one_occurrence(self):
        b = self.bundle_for(self.alert_with("Accepted password for bob"))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        self.assertEqual(b["trigger"]["events"][0]["also_at"],
                         ["intranet_server/logs/auth.log.1:2"])

    def test_sensor_statistics_are_kept_but_never_bundled(self):
        n = q(self.db_path, "SELECT COUNT(*) FROM events WHERE family='suricata|stats.log'",
              one=True)[0]
        self.assertEqual(n, 4)
        for a in self.alerts.values():
            txt = json.dumps(self.bundle_for(a))
            self.assertNotIn("decoder.pkts", txt)

    # 18 Oct second review: collector vs source host, per-occurrence copies,
    # neighbouring timestamps are not bounds
    def test_monitoring_cpu_alert_finds_its_record_under_the_source_host(self):
        b = self.bundle_for(self.alert_with('"pct": 0.97'))
        self.assertEqual((b["alert_context"]["source_host"], b["alert_context"]["collector_host"]),
                         ("intranet_server", "monitoring"))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        ev = b["trigger"]["events"][0]
        self.assertEqual(ev["host"], "intranet_server")
        self.assertEqual(ev["forwarded"]["collector_host"], "monitoring")
        r = q(self.db_path, "SELECT host, src_host FROM alerts WHERE raw_log LIKE"
                            " '%\"pct\": 0.97%'", one=True)
        self.assertEqual(r, ("monitoring", "intranet_server"))

    def test_alert_quoting_the_collector_wrapper_finds_it(self):
        b = self.bundle_for(self.alert_with('"offset": 1'))
        self.assertEqual(b["trigger"]["status"], "exact_unique")
        self.assertEqual(b["trigger"]["events"][0]["text"], CAROL)

    def test_forwarded_occurrence_at_another_time_is_kept(self):
        b = self.bundle_for(next(v for v in self.alerts.values()
                                 if v.get("raw_log") == APACHE_ERR[2]))
        evs = b["trigger"]["events"]
        self.assertEqual(b["trigger"]["total"], 2)
        self.assertEqual(sorted("forwarded" in e for e in evs), [False, True])
        fwd = next(e for e in evs if "forwarded" in e)
        self.assertEqual(fwd["ts_utc"], "2022-01-24T05:00:10Z")
        # the direct copy has no timestamp and both neighbouring timestamps lie before
        # the window; it is kept, ranked last, not excluded on file order
        direct = next(e for e in evs if "forwarded" not in e)
        self.assertIsNone(direct["ts"])
        self.assertEqual(evs[-1], direct)

    # smaller gaps ------------------------------------------------------------
    def test_web_lookup_needs_a_company_destination_with_web_logs(self):
        a = dict(self.alert_with("Successful su for jhall"), source="suricata", raw_log=None,
                 dst_ip="8.8.8.8", extra={"http_url": "/x"})
        b = self.bundle_for(a)
        self.assertEqual(b["trigger"]["status"], "web_server_log_not_searched")
        n = next(x for x in b["retrieval_notes"] if x["search"] == "trigger_http_url")
        self.assertIn("still ran", n["scope"])       # only the web-server lookup was skipped

    def test_every_retrieved_line_is_before_the_cutoff(self):
        b = self.bundle_for(self.alert_with("Successful su for jhall"))
        cutoff = float(self.alert_with("Successful su for jhall")["timestamp"]) + bundle.CUTOFF_AFTER_S
        for sec in ("trigger", "related_events", "same_account_other_hosts"):
            for e in b[sec]["events"]:
                self.assertLessEqual(e["ts"], cutoff)
        self.assertIn("investigation_cutoff_utc", b["alert_context"])

    def test_inventory_changed_after_build_is_refused(self):
        p = self.base / "data/context" / SCEN / "assets.yaml"
        p.write_text(p.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")
        inputs = self.write_inputs([{"alert_id": k, "alert": v} for k, v in self.alerts.items()])
        rc, out = self.cli(inputs, "--all")
        self.assertEqual(rc, 2, out)
        self.assertIn("differs from the inventory", out)


class LatencyAndLinks(Base):
    """19 Oct: first-bundle latency (host/family map), migration, fast.log pairing,
    infrastructure IPs, explicit zones vs clock checks."""

    def setUp(self):
        super().setUp()
        self.built()
        from aisoc.normalise import load_scenario
        alerts, _ = load_scenario(self.base / "data/ait_ads", SCEN)
        self.alerts = {a.alert_id: a.to_dict() for a in alerts}
        self.inv, self.ip2host = build.load_inventory(
            self.base / "data/context" / SCEN / "assets.yaml")

    def alert_with(self, needle):
        return next(v for v in self.alerts.values() if needle in (v.get("raw_log") or ""))

    def legacy_map(self):
        out = {}
        for h, f in q(self.db_path, "SELECT DISTINCT host, family FROM events"):
            out.setdefault(h, set()).add(f)
        return out

    def downgrade_to_schema_4(self):
        con = sqlite3.connect(self.db_path)
        con.execute("DROP TABLE host_families")
        con.execute("UPDATE meta SET value='4' WHERE key='schema_version'")
        con.commit()
        con.close()

    def test_host_family_map_equals_the_events_and_keeps_forwarded_mappings(self):
        with LogStore(self.db_path) as st:
            got = {h: set(f) for h, f in st.families_by_host().items()}
            rows = st.host_family_rows
        self.assertEqual(got, self.legacy_map())
        # the two forwarded auth records live under the SOURCE host and family
        self.assertEqual(rows[("intranet_server", "|auth.log")][1], 2)
        self.assertIn("logstash/intranet-server|system.cpu.log", got["intranet_server"])
        self.assertNotIn("|auth.log", got.get("monitoring", set()))
        for (h, f), (n, fw) in rows.items():
            self.assertEqual((n, fw), q(self.db_path, "SELECT COUNT(*), SUM(via_host IS NOT NULL)"
                                        f" FROM events WHERE host='{h}' AND family='{f}'", one=True))

    def test_bundles_never_scan_events_for_the_host_family_map(self):
        seen = []
        with LogStore(self.db_path) as st:
            st.db.set_trace_callback(seen.append)
            for a in self.alerts.values():
                bundle.build_bundle(st, self.inv, self.ip2host, a)
        self.assertTrue(seen)
        self.assertFalse([x for x in seen if "DISTINCT host, family" in x])

    def test_schema_4_index_is_refused_with_the_migration_command(self):
        self.downgrade_to_schema_4()
        with self.assertRaises(ValueError) as cm:
            LogStore(self.db_path)
        self.assertIn("aisoc.logindex.migrate", str(cm.exception))

    def test_migration_restores_the_built_state_in_place(self):
        from aisoc.logindex import migrate
        ver = q(self.db_path, "SELECT * FROM ts_verification ORDER BY 1, 2, 3, 4")
        hf = q(self.db_path, "SELECT * FROM host_families ORDER BY 1, 2")
        ev = q(self.db_path, "SELECT COUNT(*), TOTAL(msg_hash % 1000003), TOTAL(ts) FROM events", one=True)
        self.downgrade_to_schema_4()
        args = ["--scenario", SCEN, "--index", str(self.db_path)]
        rc, out = run(migrate.main, args + ["--dry-run"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(q(self.db_path, "SELECT value FROM meta WHERE key='schema_version'",
                           one=True)[0], "4")                      # dry run rolled back
        rc, out = run(migrate.main, args)
        self.assertEqual(rc, 0, out)
        self.assertEqual(q(self.db_path, "SELECT * FROM host_families ORDER BY 1, 2"), hf)
        self.assertEqual(q(self.db_path, "SELECT * FROM ts_verification ORDER BY 1, 2, 3, 4"), ver)
        self.assertEqual(q(self.db_path, "SELECT COUNT(*), TOTAL(msg_hash % 1000003), TOTAL(ts) FROM events", one=True), ev)
        LogStore(self.db_path).close()                              # opens at schema 5
        rc, out = run(migrate.main, args)
        self.assertEqual((rc, "nothing to do" in out), (0, True))   # idempotent

    def test_failed_migration_check_leaves_the_index_unchanged(self):
        from aisoc.logindex import migrate
        self.downgrade_to_schema_4()
        con = sqlite3.connect(self.db_path)
        con.execute("UPDATE source_files SET lines = lines + 1 WHERE file_id = 1")
        con.commit()
        con.close()
        rc, out = run(migrate.main, ["--scenario", SCEN, "--index", str(self.db_path)])
        self.assertEqual(rc, 1, out)
        self.assertIn("rolled back", out)
        self.assertEqual(q(self.db_path, "SELECT value FROM meta WHERE key='schema_version'",
                           one=True)[0], "4")
        self.assertIsNone(q(self.db_path, "SELECT 1 FROM sqlite_master WHERE"
                                          " name='host_families'", one=True))

    def test_migration_refuses_cleanly_while_the_index_is_locked(self):
        from aisoc.logindex import migrate
        self.downgrade_to_schema_4()
        holder = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            holder.execute("BEGIN EXCLUSIVE")
            rc, out = run(migrate.main, ["--scenario", SCEN, "--index", str(self.db_path)])
        finally:
            holder.execute("ROLLBACK")
            holder.close()
        self.assertEqual(rc, 2, out)
        self.assertIn("cannot lock the index", out)

    def test_fastlog_pairs_need_the_same_fraction_and_uniqueness_on_both_sides(self):
        db = sqlite3.connect(":memory:")
        db.executescript(build.SCHEMA)
        db.execute("INSERT INTO source_files (file_id, host, rel_path, family, kind) VALUES"
                   " (1, 'fw', 'fw/logs/suricata/fast.log', 'suricata|fast.log', 'suricata_fast')")

        def fast(sec, frac, sport):
            return (f"01/{sec}  [**] [1:2027757:1] ET X [**] [Classification: M] [Priority: 3]"
                    f" {{UDP}} 10.0.0.5:{sport} -> 10.0.0.1:53")
        day = 86400
        t = 1642996800.0                      # alert time of the real packet
        rows = [(1, t + 0.25, 1000),           # the alert's own line: pairs, diff 0
                (2, t - 4 * day + 0.70, 1000), # same 5-tuple four days earlier: other fraction
                (3, t + 7.5, 2000),            # two lines with one key and one fraction:
                (4, t + 3600 + 7.5, 2000),     #   ambiguous, neither may pair
                (5, t + 3600.1, 3000)]         # an hour off, same fraction: a zone error shows
        for ln, ts, sport in rows:
            db.execute("INSERT INTO events (event_id, file_id, line_no, host, family, ts, raw)"
                       " VALUES (?,1,?,'fw','suricata|fast.log',?,?)",
                       (ln, ln, ts, fast(ts, 0, sport)))
        for i, (ts, sport) in enumerate([(t + 0.25, 1000), (t + 7.5, 2000), (t + 0.1, 3000)]):
            db.execute("INSERT INTO alerts (alert_id, source, ts, host, json) VALUES"
                       " (?, 'suricata', ?, 'fw', ?)",
                       (f"s{i}", ts, json.dumps({"signature_id": "2027757", "src_ip": "10.0.0.5",
                                                 "src_port": sport, "dst_ip": "10.0.0.1",
                                                 "dst_port": 53})))
        got = {r["ref"].rsplit(":", 1)[1]: (r["status"], round(r.get("diff_s", 0), 3))
               for r in build.fastlog_pairs(db)}
        self.assertEqual(got, {"1": ("paired", 0.0), "2": ("fraction_differs", 0),
                               "3": ("nonunique", 0), "4": ("nonunique", 0),
                               "5": ("paired", 3600.0)})
        db.close()

    def test_explicit_zone_is_not_called_an_assumption(self):
        with LogStore(self.db_path) as st:
            n = bundle.time_notes(st, [
                {"host": "inet-firewall", "family": "suricata|eve.json", "ts": 1.0,
                 "ts_method": "json_iso"},
                {"host": "webserver", "family": "myapp|odd.trace", "ts": 1.0,
                 "ts_method": "iso_naive_utc"},
                {"host": "intranet_server", "family": "|auth.log", "ts": 1.0,
                 "ts_method": "syslog_year"}])
        self.assertEqual(n["zone_explicit_clock_not_cross_checked"],
                         ["inet-firewall suricata|eve.json"])
        self.assertEqual(n["zone_assumed_and_not_cross_checked"], ["webserver myapp|odd.trace"])
        self.assertEqual(n["per_host_family"]["intranet_server |auth.log"],
                         "verified; zone assumed UTC")
        self.assertEqual(n["per_host_family"]["inet-firewall suricata|eve.json"],
                         "no_pairs; zone explicit")
        self.assertNotIn("intranet_server |auth.log", json.dumps(
            {k: v for k, v in n.items() if k != "per_host_family"}))

    def resolver_case(self, groups):
        inv = json.loads(json.dumps(self.inv))
        inv["inet-firewall"]["groups"] = groups
        a = dict(self.alert_with("Successful su for jhall"), timestamp=1642997110.0,
                 src_ip="10.0.0.1")
        with LogStore(self.db_path) as st:
            return bundle.build_bundle(st, inv, self.ip2host, a)

    def test_resolver_ip_matches_are_candidate_context_only(self):
        b = self.resolver_case(["dnsservers", "firewall", "servers"])
        rel = b["related_events"]
        self.assertTrue(rel["events"])
        self.assertEqual({e.get("link", bundle.LINK_ID) for e in rel["events"]}, {bundle.LINK_INFRA})
        self.assertIn("link_note", rel)
        self.assertEqual(rel["total_by_link"][bundle.LINK_ID], 0)
        self.assertEqual(sum(rel["total_by_link"].values()), rel["total"])
        self.assertIn("candidate context", next(p["scope"] for p in rel["pivots"]
                                                if p["value"] == "10.0.0.1"))
        al = b["related_alerts"]["alerts"]
        links = [x.get("link", bundle.LINK_ID) for x in al]
        self.assertIn(bundle.LINK_INFRA, links)
        self.assertEqual(links, sorted(links, key=lambda x: x == bundle.LINK_INFRA))  # weak last
        dns = next(x for x in al if x.get("link") == bundle.LINK_INFRA)
        self.assertEqual((dns["matched_on"], dns["dst_ip"]), (["ip"], "10.0.0.1"))
        strong = next(x for x in al if "link" not in x)
        self.assertEqual((strong["matched_on"], strong["host"]), (["host"], "intranet_server"))
        tb = b["related_alerts"]["total_by_link"]
        self.assertEqual(sum(tb.values()), b["related_alerts"]["total"])
        # control: the same address on an ordinary host stays an identifier link
        b2 = self.resolver_case(["servers"])
        self.assertNotIn("total_by_link", b2["related_events"])
        self.assertEqual({e.get("link", bundle.LINK_ID) for e in b2["related_events"]["events"]},
                         {bundle.LINK_ID})

    def test_host_local_exclusion_applies_only_on_the_alert_host(self):
        with LogStore(self.db_path) as st:
            n_all, _ = st.by_entities([("ip", "10.0.0.5")], 0, 2e9, limit=100)
            n_here, rows = st.by_entities([("ip", "10.0.0.5")], 0, 2e9, limit=100,
                                          unless_on_host=("intranet_server", [("pid", "2")]))
            n_other, _ = st.by_entities([("ip", "10.0.0.5")], 0, 2e9, limit=100,
                                        unless_on_host=("webserver", [("pid", "2")]))
        # sshd[2] from 10.0.0.5 exists twice on intranet_server (auth.log, auth.log.1)
        self.assertEqual(n_all - n_here, 2)
        self.assertFalse([r for r in rows if "sshd[2]" in r["text"]])
        self.assertEqual(n_other, n_all)          # a pid on another host excludes nothing

    def test_budget_drops_infrastructure_only_items_first(self):
        def ev(dt, **kw):
            return {"ref": f"h/logs/x:{dt}", "dt_from_alert_s": dt, "text": "x" * 400, **kw}
        b = {"alert": {"raw_log": None}, "trigger": {"events": []},
             "trigger_context": {"events": []}, "same_account_other_hosts": {"events": []},
             "related_events": {"events": [ev(100), ev(1, link=bundle.LINK_INFRA), ev(50)]},
             "related_alerts": {"alerts": []}}
        old = bundle.BUDGET_CHARS
        try:
            bundle.BUDGET_CHARS = 10 ** 6                           # measure the full size
            probe = json.loads(json.dumps(b))
            bundle._enforce_budget(probe, 0.0)
            bundle.BUDGET_CHARS = probe["budget"]["chars"] - 50     # exactly one must go
            bundle._enforce_budget(b, 0.0)
        finally:
            bundle.BUDGET_CHARS = old
        # the NEAREST item goes first because it only shares an infrastructure address
        self.assertEqual([e["dt_from_alert_s"] for e in b["related_events"]["events"]], [100, 50])
        self.assertEqual(b["budget"]["dropped_to_fit"], {"related_events": 1})

    def test_dns_trigger_lines_say_how_they_matched(self):
        with LogStore(self.db_path) as st:
            b = bundle.build_bundle(st, self.inv, self.ip2host,
                                    next(v for v in self.alerts.values()
                                         if (v.get("extra") or {}).get("dns_query")))
        self.assertEqual(b["trigger"]["events"][0]["match"], "name_and_client")

    def test_summary_reports_startup_apart_from_per_alert_time(self):
        inputs = self.base / "in.jsonl"
        inputs.write_text("\n".join(json.dumps({"alert_id": k, "alert": v})
                                    for k, v in self.alerts.items()) + "\n", encoding="utf-8")
        out = self.base / "b out"
        rc, log = run(bundle.main, ["--scenario", SCEN, "--index", str(self.db_path),
                                    "--context-dir", str(self.base / "data/context"),
                                    "--inputs", str(inputs), "--out-dir", str(out), "--all"])
        self.assertEqual(rc, 0, log)
        sm = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(set(sm["timing_s"]["startup"]),
                         {"open_index_and_host_family_map", "inventory_hash",
                          "check_inputs_against_index", "load_inventory"})
        self.assertIn("estimate", sm["token_counts"])

    def test_profiler_is_read_only_and_reports_both_lookups(self):
        from aisoc.logindex import profile_retrieval
        before = self.db_path.stat().st_mtime_ns
        aid = next(iter(self.alerts))
        rc, out = run(profile_retrieval.main, ["--scenario", SCEN, "--index", str(self.db_path),
                                               "--context-dir", str(self.base / "data/context"),
                                               "--legacy-scan", "--alert-ids", aid])
        self.assertEqual(rc, 0, out)
        for s in ("old first-use lookup", "new lookup plan", "open index + host/family map", aid):
            self.assertIn(s, out)
        self.assertEqual(self.db_path.stat().st_mtime_ns, before)


if __name__ == "__main__":
    unittest.main()

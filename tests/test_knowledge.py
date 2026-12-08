"""Tests for the knowledge corpus: ATT&CK conversion and passage extraction.

    python -m unittest discover -s tests -t .      (from the project root)

Standard library + PyYAML. PDF pages are supplied through a stub, so the
tests need neither pypdf nor the real documents.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aisoc.knowledge import extract, mitre


def run(fn, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(argv)
    return rc, buf.getvalue()


def ap(stix_id, tid, name, **kw):
    o = {"type": "attack-pattern", "id": stix_id, "name": name,
         "description": kw.pop("description", f"{name} description."),
         "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                  "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"}]
         + kw.pop("refs", []),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p}
                               for p in kw.pop("phases", ["command-and-control"])],
         "x_mitre_platforms": kw.pop("platforms", ["Linux"]),
         "x_mitre_is_subtechnique": "." in tid, "x_mitre_version": "1.0",
         "modified": "2026-01-01T00:00:00.000Z"}
    o.update(kw)
    return o


def rel(src, typ, dst):
    return {"type": "relationship", "id": f"relationship--{src}-{dst}",
            "relationship_type": typ, "source_ref": src, "target_ref": dst}


def bundle(extra=()):
    objs = [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK",
         "x_mitre_version": "99.1", "modified": "2026-08-05T00:00:00.000Z"},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--c2", "name": "Command and Control",
         "x_mitre_shortname": "command-and-control"},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--ex", "name": "Exfiltration",
         "x_mitre_shortname": "exfiltration"},
        ap("attack-pattern--p", "T1071", "Application Layer Protocol",
           description="Adversaries may use <code>dig</code> or [DNS](https://x.example) to talk"
                       " to <PID> (Citation: Ref A) and again (Citation: Ref A) (Citation: Missing).",
           refs=[{"source_name": "Ref A", "description": "A. Author (2020).",
                  "url": "https://ref.example/a"}]),
        ap("attack-pattern--s", "T1071.004", "DNS", platforms=["Linux", "Windows"]),
        ap("attack-pattern--e", "T1048", "Exfiltration Over Alternative Protocol",
           phases=["exfiltration"], platforms=["Windows"]),
        ap("attack-pattern--old", "T1094", "Custom Command and Control Protocol", revoked=True),
        ap("attack-pattern--dep", "T1099", "Timestomp", x_mitre_deprecated=True),
        rel("attack-pattern--s", "subtechnique-of", "attack-pattern--p"),
        rel("attack-pattern--old", "revoked-by", "attack-pattern--p"),
        *extra,
    ]
    return {"type": "bundle", "id": "bundle--1", "objects": objs}


class Mitre(unittest.TestCase):
    def test_active_records_tactics_parents_and_counts(self):
        recs, lookup, rep = mitre.convert(bundle())
        self.assertEqual([r["id"] for r in recs], ["T1048", "T1071", "T1071.004"])
        self.assertEqual(rep["problems"], [])
        self.assertEqual((rep["revoked"], rep["deprecated_not_revoked"], rep["active"],
                          rep["active_sub_techniques"], rep["active_linux"]), (1, 1, 3, 1, 2))
        dns = next(r for r in recs if r["id"] == "T1071.004")
        self.assertEqual((dns["parent"], dns["tactics"]), ("T1071", ["Command and Control"]))
        self.assertEqual(rep["collection"]["version"], "99.1")

    def test_description_markup_and_citations(self):
        recs, _, rep = mitre.convert(bundle())
        r = next(r for r in recs if r["id"] == "T1071")
        self.assertIn("`dig`", r["description"])           # <code> -> backticks
        self.assertIn("<PID>", r["description"])           # placeholder kept
        self.assertIn("DNS", r["description"])
        self.assertNotIn("https://x.example", r["description"])
        self.assertEqual(r["description"].count("[Ref A]"), 2)
        self.assertEqual([(c["name"], c["resolved"]) for c in r["citations"]],
                         [("Ref A", True), ("Missing", False)])   # unresolved is listed, not invented
        self.assertEqual(rep["citations_unresolved"], 1)
        self.assertNotIn("[Ref A]", r["embed_text"])

    def test_lookup_reports_revoked_with_replacement(self):
        _, lookup, _ = mitre.convert(bundle())
        self.assertEqual(lookup["T1094"], {"status": "revoked", "replaced_by": "T1071"})
        self.assertEqual(lookup["T1099"], {"status": "deprecated"})

    def test_structural_problems_are_reported(self):
        orphan = ap("attack-pattern--o", "T1048.003", "Over Unencrypted Protocol",
                    phases=["exfiltration"])
        _, _, rep = mitre.convert(bundle([orphan]))
        self.assertTrue(any("T1048.003: 0 active parents" in p for p in rep["problems"]))
        wrong = ap("attack-pattern--w", "T1071.005", "Wrong parent")
        _, _, rep = mitre.convert(bundle([wrong, rel("attack-pattern--w", "subtechnique-of",
                                                     "attack-pattern--e")]))
        self.assertTrue(any("not its id prefix" in p for p in rep["problems"]))

    def test_cli_and_lookup_class(self):
        with tempfile.TemporaryDirectory(prefix="mitre test ") as d:
            src = Path(d) / "enterprise-attack.json"
            src.write_text(json.dumps(bundle()), encoding="utf-8")
            rc, out = run(mitre.main, ["--stix", str(src), "--out-dir", str(Path(d) / "b"), "--expected-sha256", mitre.sha256_path(src), "--expected-version", "99.1", "--replace"])
            self.assertEqual(rc, 0, out)
            lk = mitre.MitreLookup(Path(d) / "b")
            self.assertEqual(lk.check("T1071.004")["status"], "active")
            self.assertEqual(lk.check("T1094")["replaced_by"], "T1071")
            self.assertEqual(lk.check("T9999")["status"], "unknown")
            self.assertEqual(lk.check("T1071.4")["status"], "malformed")
            self.assertEqual(lk.get("T1048")["name"], "Exfiltration Over Alternative Protocol")
            rep = json.loads((Path(d) / "b" / "mitre_report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(rep["source"]["sha256"]), 64)
            src.write_text(json.dumps(bundle([ap("attack-pattern--o", "T1048.003", "X")])),
                           encoding="utf-8")
            rc, _ = run(mitre.main, ["--stix", str(src), "--out-dir", str(Path(d) / "b"), "--expected-sha256", mitre.sha256_path(src), "--expected-version", "99.1", "--replace"])
            self.assertEqual(rc, 1)                             # problems -> non-zero exit


# ----------------------------------------------------------------- extraction

HEADER = ["IRM #9 TEST SHEET", "TLP:CLEAR"]


def page(n, *body):
    return "\n".join(HEADER + [str(n)] + list(body))


PAGES = [
    page(1, "Cover page text"),
    page(2, "IDENTIFICATION",
         "OBJECTIVE: DETECT THE INCIDENT, DETERMINE ITS SCOPE, AND INVOLVE THE",
         "APPROPRIATE PARTIES.",
         "Unusual Accounts",
         "▪ Look for any suspicious entry in /etc/passwd, especially with UID 0. Also check the",
         "group file and the shadow file for accounts that should not be there at all, ever.",
         "# find / \\( --nouser -o --nogroup \\) --print",
         "▪ Look for unusual port activity:",
         "\u25aa Restart of applications (Software reboot)",
         "Almost all log files are located under /var/log in most Linux distributions today.",
         "If administrators are unable to harden permissions, integrity software for use with",
         "McAfee",
         "can block file changes. The system’saccounts must be reviewed by the team, too.",
         "10 Zero Trust is a model where all resources are treated as potentially malicious"),
    page(3, "Mitigating Actions (RESPONSE)", "Isolate the host only after review by a human.",
         "Appendix X", "Not selected text"),
    page(4, "Last page"),
]

MANIFEST = """
version: 1
sources:
  - id: sheet
    file: sources/sheet.pdf
    title: Test sheet
    publisher: Test CERT
    version_or_date: "1.0"
    url: https://example.org/sheet
    licence: test
    provenance: cert
    redistribute: false
    applicability: General guidance.
    drop_lines: ['^\\s*#\\s', '^\\s*\\d{1,2}\\s+[^\\d.\\s]']
    selections:
      - {pages: "2", purpose: investigation, topics: [linux_host]}
      - {pages: "2-3", start: "^Mitigating Actions", end: "^Appendix X", purpose: response,
         topics: [linux_host], note: "Human review required."}
  - id: guide
    file: sources/guide.md
    title: Guide
    publisher: Vendor
    version_or_date: "v1"
    url: https://example.org/guide
    licence: test
    provenance: vendor
    redistribute: true
    applicability: Vendor rule note.
    drop_lines: ['\\$osquery_\\d+']
    strip_text: ['>\\s*\\*\\*Note\\*\\*:\\s*']
    selections:
      - {heading: "^Possible investigation steps", purpose: investigation, topics: [web_shell]}
      - {heading: "^False positive analysis", purpose: investigation, topics: [web_shell]}
  - id: page
    file: sources/page.html
    title: Audit fields
    publisher: Vendor
    version_or_date: "7"
    url: https://example.org/audit
    licence: test
    provenance: vendor
    redistribute: false
    applicability: Field reference.
    selections:
      - {heading: "Understanding Audit", until_heading: "^Learn", purpose: reference,
         topics: [audit_records]}
"""

GUIDE_MD = """# Rule
Intro.> **Note**:
## Setup
Install the agent.
### Possible investigation steps
- Examine the command line.
  - $osquery_0
- Investigate other alerts for the host.
### False positive analysis
- This activity is unlikely to happen legitimately.
## Rule Query
```eql
process where true
```
"""

PAGE_HTML = """<html><head><script>var x = 1;</script></head><body>
<nav><a>Home</a> <a>Products</a></nav>
<h1>7.6. Understanding Audit Log Files</h1>
<p>The event looks as follows:</p>
<pre>type=SYSCALL msg=audit(1.0:7): pid=9 auid=1000
type=CWD msg=audit(1.0:7): cwd="/home/u"</pre>
<h3>First Record</h3><dl><dt>auid=1000</dt><dd>The auid field records the login uid.</dd></dl>
<h3>Learn</h3><p>Developer resources and more marketing.</p>
<footer>Legal</footer></body></html>"""


class Extraction(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="kn test ")
        self.base = Path(self._tmp.name) / "data knowledge"
        (self.base / "sources").mkdir(parents=True)
        (self.base / "sources" / "sheet.pdf").write_bytes(b"%PDF-1.4 stub")
        (self.base / "sources" / "guide.md").write_text(GUIDE_MD, encoding="utf-8")
        (self.base / "sources" / "page.html").write_text(PAGE_HTML, encoding="utf-8")
        self.manifest = self.base / "sources.yaml"
        self.manifest.write_text(MANIFEST, encoding="utf-8")
        self.out = self.base / "build"
        self.args = ["--manifest", str(self.manifest), "--out-dir", str(self.out), "--replace"]

    def tearDown(self):
        self._tmp.cleanup()

    def extract(self, *extra):
        with mock.patch.object(extract, "pdf_pages", return_value=PAGES):
            return run(extract.main, self.args + list(extra))

    def chunks(self):
        with open(self.out / "chunks.jsonl", encoding="utf-8") as fh:
            return [json.loads(x) for x in fh]

    def test_unpinned_sources_are_refused_then_pinned(self):
        rc, out = self.extract()
        self.assertEqual(rc, 1, out)
        self.assertIn("not pinned", out)
        rc, out = self.extract("--pin")
        self.assertEqual(rc, 0, out)
        self.assertTrue((self.base / "sources.lock.json").is_file())

    def test_changed_file_is_refused(self):
        self.extract("--pin")
        (self.base / "sources" / "guide.md").write_text(GUIDE_MD + "x\n", encoding="utf-8")
        rc, out = self.extract()
        self.assertEqual(rc, 1)
        self.assertIn("file changed since it was pinned", out)

    def test_pdf_cleaning_structure_and_locations(self):
        rc, out = self.extract("--pin")
        self.assertEqual(rc, 0, out)
        sheet = [c for c in self.chunks() if c["source_id"] == "sheet"]
        inv = "\n".join(c["text"] for c in sheet if c["selection"] == 0)
        self.assertNotIn("TLP:CLEAR", inv)                      # running header removed
        self.assertNotIn("IRM #9", inv)
        self.assertNotIn("--nouser", inv)                       # command line dropped
        self.assertNotIn("Zero Trust", inv)                     # footnote dropped
        self.assertIn("## Unusual Accounts", inv)               # title-like line -> heading
        self.assertIn("THE APPROPRIATE PARTIES.", inv)          # all-caps wrap joined
        self.assertIn("UID 0. Also check the group file", inv)  # wrapped bullet joined
        self.assertIn("Look for unusual port activity:", inv)   # item kept without its command
        self.assertIn("(Software reboot)\nAlmost all", inv)     # short line ended its paragraph
        self.assertIn("for use with McAfee can block", inv)     # wrapped fragment is not a heading
        self.assertIn("system’s accounts", inv)            # spacing repaired
        resp = [c for c in sheet if c["selection"] == 1]
        self.assertEqual([c["location"]["pages"] for c in resp], [[3]])
        self.assertIn("Isolate the host", resp[0]["text"])
        self.assertNotIn("Not selected", resp[0]["text"])       # end anchor
        self.assertEqual(resp[0]["purpose"], "response")
        self.assertIn("Human review required.", resp[0]["applicability"])
        rep = json.loads((self.out / "extract_report.json").read_text(encoding="utf-8"))
        d = rep["sources"]["sheet"]["dropped"]
        self.assertGreater(d["repeated header/footer line"], 0)
        self.assertEqual(d["pdf spacing repair"], 1)

    def test_markdown_and_html_selections(self):
        rc, out = self.extract("--pin")
        self.assertEqual(rc, 0, out)
        ch = self.chunks()
        guide = [c for c in ch if c["source_id"] == "guide"]
        steps = guide[0]["text"]
        self.assertTrue(steps.startswith("## Possible investigation steps"))
        self.assertNotIn("$osquery", steps)
        self.assertIn("Investigate other alerts", steps)
        self.assertNotIn("Install the agent", " ".join(c["text"] for c in guide))
        self.assertTrue(guide[1]["text"].startswith("## False positive analysis"))
        page_ = [c for c in ch if c["source_id"] == "page"]
        txt = "\n".join(c["text"] for c in page_)
        self.assertIn("pid=9 auid=1000\ntype=CWD", txt)          # <pre> lines stay separate
        self.assertIn("The auid field records the login uid.", txt)
        for junk in ("var x", "Home", "Developer resources", "Legal"):
            self.assertNotIn(junk, txt)                          # scripts, nav, chrome
        self.assertEqual(page_[0]["location"]["heading_path"],
                         ["7.6. Understanding Audit Log Files"])
        for c in ch:
            self.assertEqual(len(c["text_sha256"]), 64)
            self.assertLessEqual(c["words"], extract.MAX_WORDS + 8)

    def test_flags_and_review_file(self):
        pages = list(PAGES)
        pages[2] = page(3, "Mitigating Actions (RESPONSE)", "See the IRMXXX sheet. Run $foo_1 now.",
                        "Appendix X")
        with mock.patch.object(extract, "pdf_pages", return_value=pages):
            rc, out = run(extract.main, self.args + ["--pin"])
        self.assertEqual(rc, 0, out)
        resp = next(c for c in self.chunks() if c["source_id"] == "sheet" and c["selection"] == 1)
        self.assertEqual(resp["flags"], ["unresolved placeholder"])
        review = (self.out / "review.md").read_text(encoding="utf-8")
        self.assertIn("FLAGS: unresolved placeholder", review)
        self.assertIn("## sheet - Test sheet", review)

    def test_missing_pages_or_headings_are_problems(self):
        self.manifest.write_text(MANIFEST.replace('pages: "2", purpose', 'pages: "9", purpose')
                                 .replace("^False positive analysis", "^No such heading"),
                                 encoding="utf-8")
        rc, out = self.extract("--pin")
        self.assertEqual(rc, 1)
        self.assertIn("pages [9] not in the file", out)
        self.assertIn("no heading matches", out)

    def test_manifest_is_validated(self):
        bad = MANIFEST.replace("purpose: reference", "purpose: evidence").replace(
            "provenance: vendor\n    redistribute: true", "provenance: blog\n    redistribute: true")
        self.manifest.write_text(bad + "\n  - {id: guide}\n", encoding="utf-8")
        rc, out = self.extract("--pin")
        self.assertEqual(rc, 2)
        for msg in ("duplicate source id guide", "purpose must be one of",
                    "provenance must be one of", "selections must be a non-empty list"):
            self.assertIn(msg, out)

    def test_pdf_shell_lines_are_not_headings(self):
        lines = ["Run chkconfig to check for all enabled services:", "# chkconfig --list",
                 "Unusual Files"]
        self.assertEqual(extract.paragraphs(lines, pdf=True),
                         [("Run chkconfig to check for all enabled services:", False),
                          ("# chkconfig --list", False), ("Unusual Files", True)])
        md = extract.paragraphs(["# Title", "text"], pdf=False)
        self.assertEqual(md, [("Title", True), ("text", False)])

    def test_chunking_limits_and_continuation_heading(self):
        paras = [("Long section", True)] + [(" ".join(["word"] * 70) + ".", False)] * 4
        out = extract.chunk(paras, max_words=150, min_words=60)
        self.assertGreater(len(out), 1)
        self.assertTrue(all(len(c.split()) <= 150 + 4 for c in out))
        self.assertTrue(out[1].startswith("## Long section (cont.)"))
        small = [("A", True), ("one two three", False), ("B", True), ("four five", False)]
        self.assertEqual(len(extract.chunk(small, max_words=150, min_words=60)), 1)   # merged


if __name__ == "__main__":
    unittest.main()

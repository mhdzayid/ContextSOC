"""Selected passages of the guidance documents -> reviewable, cited chunks. AGENT-SAFE.

    python -m aisoc.knowledge.extract --pin       first run: record each file's sha256
    python -m aisoc.knowledge.extract --replace   explicitly replace an existing build

WHAT IS READ
    data/knowledge/sources.yaml       the manifest: for each document its file,
                                      citation data, licence, applicability
                                      limits and the SELECTED pages (PDF) or
                                      headings (HTML, Markdown), each with a
                                      purpose (investigation | reference | response)
    data/knowledge/sources.lock.json  sha256 per source, written by --pin; a file
                                      that changed afterwards is refused
    the files under data/knowledge/sources/

WHAT IS WRITTEN  (data/knowledge/build/guidance/)
    chunks.jsonl         one record per chunk: id, source, location (pages or
                         heading path), purpose, topics, citation, licence,
                         applicability, flags, text and its sha256 (ids are
                         positional; the hash identifies the text itself)
    review.md            preparation records with source and applicability, grouped by
                         source and selection, with flags: READ THIS before
                         embedding anything
    extract_report.json  per source: sha256 check, selections found, lines
                         dropped by each rule, flagged chunks

CLEANING (each rule is counted in the report; nothing else is changed)
    * lines repeated on >= 60% of a PDF's pages (>= 3 pages): running headers
      and footers; bare page numbers
    * per-source drop_lines patterns (e.g. unresolved template references)
    * a word broken by a line-end hyphen is rejoined only when the next line
      starts in lower case ("investi-\\ngation"); option strings such as
      "--nouser" are left alone
    * NOT done: removing text in angle brackets (<PID> and similar placeholders
      carry meaning), rewriting commands, or "fixing" wording
FLAGS (text kept, chunk marked for review)
    unresolved placeholders ($name_0, {{x}}, IRMXXX), command lines, and
    per-source flag_lines patterns.
"""

from __future__ import annotations

import argparse
import hashlib
import html.parser
import json
import re
import sys
import shutil

from .common import require_output, staging_directory, publish_directory, output_hashes
from collections import Counter
from pathlib import Path

import yaml

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2
PURPOSES = {"investigation", "reference", "response"}
REQUIRED = ("id", "file", "title", "publisher", "version_or_date", "url", "licence",
            "provenance", "redistribute", "applicability", "selections")
PROVENANCE = {"government", "cert", "vendor", "research", "authored", "detector_doc"}
MAX_WORDS = 180            # ~240 MiniLM word pieces; the embed step re-checks with the tokenizer
MIN_WORDS = 60             # a heading starts a new chunk only once the current one has this much
SHORT_LINE = 0.75          # PDF: a line shorter than this share of the longest line did not wrap
HEADER_SHARE, HEADER_MIN_PAGES = 0.6, 3
PAGE_NUMBER = re.compile(r"^\s*(page\s*)?\d{1,4}(\s*(/|of)\s*\d{1,4})?\s*$", re.I)
GLOBAL_FLAGS = {
    "unresolved placeholder": re.compile(r"\$[A-Za-z_]+_\d+\b|\{\{[^}]*\}\}|\bIRM\s?X{2,}\b"),
    "command line": re.compile(r"(^|\n)\s*(\$|#)\s+\S|(^|\s)(sudo|find|grep|netstat|ls|ps|lsof)"
                               r"\s+-{1,2}[A-Za-z]"),
}
BULLET = re.compile(r"^\s*([-*•●▪–o]|\d{1,2}[.)])\s+")


# ----------------------------------------------------------------- readers

def pdf_pages(path: Path) -> list[str]:
    """Text of each page (1-based list index + 1). pypdf, pure Python."""
    from pypdf import PdfReader
    return [(p.extract_text() or "") for p in PdfReader(str(path)).pages]


class _HTMLText(html.parser.HTMLParser):
    """Visible text with headings marked; navigation, scripts and chrome dropped."""
    SKIP = {"script", "style", "nav", "header", "footer", "aside", "noscript", "svg", "form",
            "button"}
    BLOCK = {"p", "div", "li", "pre", "tr", "br", "dt", "dd", "table", "section", "article",
             "blockquote"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.head, self.pre = [], 0, None, 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif not self.skip:
            if re.fullmatch(r"h[1-6]", tag):
                self.head = int(tag[1])
                self.out.append("\n" + "#" * self.head + " ")
            elif tag in self.BLOCK:
                self.out.append("\n")
                if tag == "li":
                    self.out.append("- ")
                if tag == "pre":
                    self.pre += 1
                    self.out.append("```\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip = max(0, self.skip - 1)
        elif not self.skip:
            if re.fullmatch(r"h[1-6]", tag):
                self.head = None
                self.out.append("\n")
            elif tag in self.BLOCK:
                if tag == "pre":
                    self.pre = max(0, self.pre - 1)
                    self.out.append("\n```")
                self.out.append("\n")

    def handle_data(self, data):
        if self.skip:
            return
        if self.pre:
            self.out.append(data)
        else:
            self.out.append(re.sub(r"\s+", " ", data))


def html_markdown(path: Path) -> str:
    p = _HTMLText()
    p.feed(path.read_text(encoding="utf-8", errors="replace"))
    lines = [ln.rstrip() for ln in "".join(p.out).splitlines()]
    return "\n".join(ln for ln in lines)


def sections(md: str) -> list[dict]:
    """Markdown-style text -> [{level, title, path, lines}] in order; text before
    the first heading is a level-0 section titled ''."""
    out = [{"level": 0, "title": "", "path": [], "lines": []}]
    stack: list[tuple[int, str]] = []
    in_code = False
    for ln in md.splitlines():
        if ln.strip().startswith("```"):
            in_code = not in_code
        m = None if in_code else re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", ln)
        if m:
            lvl, title = len(m.group(1)), m.group(2).strip()
            while stack and stack[-1][0] >= lvl:
                stack.pop()
            stack.append((lvl, title))
            out.append({"level": lvl, "title": title, "path": [t for _, t in stack],
                        "lines": []})
        else:
            out[-1]["lines"].append(ln)
    return out


def select_heading(secs: list[dict], pattern: str, until: str | None = None
                   ) -> tuple[list[str], list[str]] | None:
    """The FIRST section whose title matches `pattern` (regex, case-insensitive),
    with its subsections, stopping at the first later heading that matches
    `until` (page chrome parsed as sub-headings, for example).
    -> (heading path, lines; sub-headings kept as '#'-lines)."""
    rx = re.compile(pattern, re.I)
    stop = re.compile(until, re.I) if until else None
    for i, s in enumerate(secs):
        if s["level"] and rx.search(s["title"]):
            lines = ["#" * s["level"] + " " + s["title"], *s["lines"]]
            for t in secs[i + 1:]:
                if t["level"] <= s["level"] or (stop and stop.search(t["title"])):
                    break
                lines += ["", "#" * t["level"] + " " + t["title"], *t["lines"]]
            return s["path"], lines
    return None


# ----------------------------------------------------------------- cleaning

def repeated_lines(pages: list[str]) -> set[str]:
    if len(pages) < HEADER_MIN_PAGES:
        return set()
    c = Counter()
    for p in pages:
        c.update({ln.strip() for ln in p.splitlines() if ln.strip()})
    need = max(HEADER_MIN_PAGES, HEADER_SHARE * len(pages))
    return {ln for ln, n in c.items() if n >= need}


# Spaces lost by PDF text extraction around apostrophes, closing quotes and
# hyphens (traffic’stechnical, the “PROMISC”flag, web- based). Only
# these shapes are repaired; split words such as "com mands" are left as they
# are (repairing them would need a dictionary).
PDF_SPACING = [
    (re.compile(r"(?<=[a-z])(’s|n’t)(?=[a-z])"), r"\1 "),
    (re.compile(r"(?<=[a-z]s)’(?=[a-z])"), "’ "),
    (re.compile(r"(?<=[A-Z])’S(?=[A-Z]{2})"), "’S "),
    (re.compile(r"”(?=[A-Za-z])"), "” "),
    (re.compile(r"(?<=[a-z])- (?=[a-z])"), "-"),
]


def repair_pdf_spacing(lines: list[str], stats: Counter) -> list[str]:
    out = []
    for ln in lines:
        for rx, sub in PDF_SPACING:
            ln, n = rx.subn(sub, ln)
            if n:
                stats["pdf spacing repair"] += n
        out.append(ln)
    return out


def clean_lines(lines: list[str], drop: list[re.Pattern], repeated: set[str],
                stats: Counter, keep: list[re.Pattern] | None = None,
                strip: list[re.Pattern] | None = None) -> list[str]:
    """Drop page furniture and listed lines; with `keep`, keep only matching
    lines; `strip` removes matching text inside a line. Every removal counted."""
    out = []
    for ln in lines:
        s = ln.strip()
        if s and s in repeated:
            stats["repeated header/footer line"] += 1
            continue
        if s and PAGE_NUMBER.match(s):
            stats["page number"] += 1
            continue
        hit = next((d.pattern for d in drop if d.search(ln)), None)
        if hit:
            stats[f"drop_lines: {hit}"] += 1
            continue
        if keep and s and not any(k.search(ln) for k in keep):
            stats["not in keep_lines"] += 1
            continue
        for rx in strip or ():
            ln, n = rx.subn("", ln)
            if n:
                stats[f"strip_text: {rx.pattern}"] += n
        out.append(ln.rstrip())
    return out


def _title_like(s: str) -> bool:
    """A short PDF line that reads as a sub-heading ("Unusual Accounts",
    "Mitigating Actions (DETECTION)", "Sources of detection:"): up to 5 words,
    or up to 8 when most words are capitalised; no sentence punctuation at
    the end, no code characters, not ending in a number."""
    t = s.strip("\u201c\u201d\"' ")
    w = t.split()
    caps = sum(1 for x in w if x[:1].isupper() or x[:1] == "(")
    return (len(t) >= 4 and t[:1].isupper() and not BULLET.match(s)
            and (1 <= len(w) <= 5 or (len(w) <= 8 and caps / len(w) >= 0.6))
            and not s.startswith(("#", "-", "$", "/"))
            and not re.search(r"[.,;\]]$", t) and not (t.endswith(")") and "(" not in t)
            and not re.search(r"\d$", t) and not re.search(r"[=|{}<>]", t))


def paragraphs(lines: list[str], pdf: bool = False) -> list[tuple[str, bool]]:
    """Join wrapped lines into paragraphs -> [(text, is_heading)].

    A blank line, a heading or a bullet starts a new paragraph; a line-end
    hyphen is joined only before lower case. Markdown: '#'-lines are headings.
    PDF: '#'-lines are shell commands (their own paragraph, never headings).
    PDF text has no blank lines, so a line is taken to END its paragraph when
    it ends a sentence or is clearly shorter than the page's longest line (it
    did not wrap); after such a line a capitalised line starts a new
    paragraph, and a short title-like one is a heading. A wrapped fragment
    ("McAfee") follows an unfinished line and stays in its paragraph."""
    paras: list[tuple[str, bool]] = []
    cur: list[str] = []
    prev_done = True          # previous line ended its paragraph
    width = max((len(ln.strip()) for ln in lines), default=0)

    def flush(heading=False):
        if cur:
            paras.append((" ".join(cur).strip(), heading))
            cur.clear()
    fence = False
    for ln in lines:
        s = ln.strip()
        if s.startswith("```"):
            flush()
            fence = not fence
            prev_done = True
            continue
        if fence:                      # code / log examples: one paragraph per line
            if s:
                paras.append((s, False))
            continue
        if not s:
            flush()
            prev_done = True
            continue
        md_head = not pdf and re.match(r"^#{1,6}\s", s)
        pdf_head = pdf and prev_done and _title_like(s)
        if md_head or pdf_head:
            flush()
            cur.append(re.sub(r"^#{1,6}\s+", "", s))
            flush(heading=True)
            prev_done = True
            continue
        if pdf and s.startswith("#"):
            flush()
            cur.append(s)
            flush()
            prev_done = True
            continue
        if BULLET.match(s):
            flush()
            cur.append(s)
        elif cur and re.search(r"[A-Za-z]-$", cur[-1]) and not cur[-1].endswith("--") \
                and s[:1].islower():
            cur[-1] = cur[-1][:-1] + s
        elif pdf and cur and prev_done and s[:1].isupper():
            flush()
            cur.append(s)
        else:
            cur.append(s)
        # all-capital lines wrap at fewer characters (wider glyphs): punctuation only
        prev_done = bool(re.search(r"[.:!?]$", s)) or (
            pdf and width > 0 and len(s) < SHORT_LINE * width and not s.isupper())
    flush()
    return [(t, h) for t, h in paras if t]


def chunk(paras: list[tuple[str, bool]], max_words: int = MAX_WORDS,
          min_words: int = MIN_WORDS) -> list[str]:
    """Consecutive paragraphs up to max_words. A heading starts a new chunk once
    the current one holds min_words (smaller sections are merged, headings
    kept inline); a chunk that continues a section repeats its heading with
    "(cont.)". An over-long paragraph is split at sentence ends (hard split
    only if needed)."""
    pieces: list[tuple[str, bool]] = []
    for p, head in paras:
        w = p.split()
        if head or len(w) <= max_words:
            pieces.append((p, head))
            continue
        cur: list[str] = []
        for s in re.split(r"(?<=[.!?;:])\s+", p):
            sw = s.split()
            if cur and len(cur) + len(sw) > max_words:
                pieces.append((" ".join(cur), False))
                cur = []
            while len(sw) > max_words:
                pieces.append((" ".join(sw[:max_words]), False))
                sw = sw[max_words:]
            cur += sw
        if cur:
            pieces.append((" ".join(cur), False))
    out: list[str] = []
    cur: list[str] = []
    n, has_body, section = 0, False, None
    for p, head in pieces:
        k = len(p.split())
        if cur and ((head and has_body and n >= min_words) or n + k > max_words):
            out.append("\n".join(cur))
            cur, n, has_body = [], 0, False
            if not head and section:
                cur, n = [f"## {section} (cont.)"], len(section.split()) + 1
        if head:
            section = p
            cur.append(f"## {p}")
        else:
            cur.append(p)
            has_body = True
        n += k
    if cur and has_body:
        out.append("\n".join(cur))
    elif cur and out:                       # trailing headings only: keep with the last chunk
        out[-1] += "\n" + "\n".join(cur)
    return out


def flags_for(text: str, extra: list[re.Pattern]) -> list[str]:
    f = [name for name, rx in GLOBAL_FLAGS.items() if rx.search(text)]
    f += [f"flag_lines: {rx.pattern}" for rx in extra if rx.search(text)]
    return f


# ----------------------------------------------------------------- manifest

def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def parse_pages(spec) -> list[int]:
    pages: list[int] = []
    for part in str(spec).split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if b < a:
                raise ValueError(f"page range {part} runs backwards")
            pages += range(a, b + 1)
        elif part:
            pages.append(int(part))
    return pages


def validate_manifest(m: dict) -> list[str]:
    errs = []
    if not isinstance(m, dict) or not isinstance(m.get("sources"), list) or not m["sources"]:
        return ["manifest must contain a non-empty sources list"]
    if any(not isinstance(s, dict) for s in m["sources"]):
        return ["every source must be an object"]
    ids = Counter(s.get("id") for s in m.get("sources") or [])
    for k, v in ids.items():
        if v > 1:
            errs.append(f"duplicate source id {k}")
    for s in m.get("sources") or []:
        sid = s.get("id", "?")
        if not isinstance(s.get("selections"), list) or not s.get("selections"):
            errs.append(f"{sid}: selections must be a non-empty list")
            continue
        if any(not isinstance(sel, dict) for sel in s["selections"]):
            errs.append(f"{sid}: every selection must be an object")
            continue
        for f in REQUIRED:
            if s.get(f) in (None, "", []):
                errs.append(f"{sid}: missing {f}")
        if s.get("provenance") not in PROVENANCE:
            errs.append(f"{sid}: provenance must be one of {sorted(PROVENANCE)}")
        for i, sel in enumerate(s.get("selections") or []):
            if sel.get("purpose") not in PURPOSES:
                errs.append(f"{sid} selection {i}: purpose must be one of {sorted(PURPOSES)}")
            if ("pages" in sel) == ("heading" in sel):
                errs.append(f"{sid} selection {i}: give exactly one of pages / heading")
            if "heading" in sel and ("start" in sel or "end" in sel):
                errs.append(f"{sid} selection {i}: start/end anchors apply to page selections")
            if "pages" in sel and "until_heading" in sel:
                errs.append(f"{sid} selection {i}: until_heading applies to heading selections")
            for k in ("start", "end", "heading", "until_heading"):
                if k in sel:
                    try:
                        re.compile(sel[k])
                    except re.error as e:
                        errs.append(f"{sid} selection {i}: bad {k} regex: {e}")
            for k in ("drop_lines", "flag_lines", "keep_lines", "strip_text"):
                for pat in (sel.get(k) or []) + (s.get(k) or [] if i == 0 else []):
                    try:
                        re.compile(pat)
                    except re.error as e:
                        errs.append(f"{sid}: bad {k} regex {pat!r}: {e}")
            if not sel.get("topics"):
                errs.append(f"{sid} selection {i}: topics missing")
            try:
                if "pages" in sel:
                    parse_pages(sel["pages"])
            except ValueError as e:
                errs.append(f"{sid} selection {i}: {e}")
    return errs


def extract_source(s: dict, path: Path, stats: Counter) -> tuple[list[dict], list[str]]:
    """-> (chunks, problems) for one source."""
    drop = [re.compile(p) for p in s.get("drop_lines") or []]
    extra = [re.compile(p) for p in s.get("flag_lines") or []]
    problems: list[str] = []
    out: list[dict] = []
    suffix = path.suffix.lower()
    pages = secs = None
    if suffix == ".pdf":
        pages = pdf_pages(path)
        rep = repeated_lines(pages)
    elif suffix in (".html", ".htm"):
        secs, rep = sections(html_markdown(path)), set()
    elif suffix in (".md", ".markdown", ".txt"):
        secs, rep = sections(path.read_text(encoding="utf-8", errors="replace")), set()
    else:
        return [], [f"unsupported file type {suffix}"]
    for i, sel in enumerate(s["selections"]):
        if "pages" in sel:
            if pages is None:
                problems.append(f"selection {i}: pages given for a {suffix} file")
                continue
            want = parse_pages(sel["pages"])
            missing = [p for p in want if p < 1 or p > len(pages)]
            if missing:
                problems.append(f"selection {i}: pages {missing} not in the file"
                                f" ({len(pages)} pages)")
                continue
            tagged = [(p, ln) for p in want for ln in pages[p - 1].splitlines()]
            # optional anchors: start at the first line matching `start`, stop before
            # the first later line matching `end` (both regex, case-insensitive)
            if sel.get("start"):
                rx = re.compile(sel["start"], re.I)
                k = next((j for j, (_, ln) in enumerate(tagged) if rx.search(ln)), None)
                if k is None:
                    problems.append(f"selection {i}: start {sel['start']!r} not found")
                    continue
                tagged = tagged[k:]
            if sel.get("end"):
                rx = re.compile(sel["end"], re.I)
                k = next((j for j, (_, ln) in enumerate(tagged) if j and rx.search(ln)), None)
                if k is None:
                    problems.append(f"selection {i}: end {sel['end']!r} not found")
                    continue
                tagged = tagged[:k]
            # Join selected pages before paragraph reconstruction so a page break
            # does not split a sentence. Every chunk cites the conservative set of
            # selected pages; this is a range citation, not an exact line claim.
            chosen_pages = list(dict.fromkeys(p for p, _ in tagged))
            units = [([f"pp. {','.join(map(str, chosen_pages))}"],
                      [ln for _, ln in tagged], chosen_pages)]
        else:
            if secs is None:
                problems.append(f"selection {i}: heading given for a PDF")
                continue
            hit = select_heading(secs, sel["heading"], sel.get("until_heading"))
            if hit is None:
                problems.append(f"selection {i}: no heading matches {sel['heading']!r}")
                continue
            units = [(hit[0], hit[1], None)]
        sel_drop = drop + [re.compile(p) for p in sel.get("drop_lines") or []]
        sel_flag = extra + [re.compile(p) for p in sel.get("flag_lines") or []]
        keep = [re.compile(p) for p in sel.get("keep_lines") or []]
        strip = [re.compile(p) for p in (s.get("strip_text") or []) + (sel.get("strip_text") or [])]
        for loc, lines, pg in units:
            if pages is not None:
                # Strip page-edge whitespace AFTER removing headers/footnotes.
                # Otherwise a blank before a removed header still breaks the
                # sentence that continues on the next physical page.
                cleaned = []
                previous_page = None
                for page in pg:
                    page_lines = clean_lines([ln for p, ln in tagged if p == page],
                                             sel_drop, rep, stats, keep, strip)
                    while page_lines and not page_lines[0].strip():
                        page_lines.pop(0)
                    while page_lines and not page_lines[-1].strip():
                        page_lines.pop()
                    if previous_page is not None and page != previous_page + 1:
                        cleaned.append("")
                    cleaned.extend(page_lines)
                    previous_page = page
                cleaned = repair_pdf_spacing(cleaned, stats)
            else:
                cleaned = clean_lines(lines, sel_drop, rep, stats, keep, strip)
            texts = chunk(paragraphs(cleaned, pdf=pages is not None))
            if not texts:
                problems.append(f"selection {i} {' / '.join(loc)}: no text after cleaning")
            for text in texts:
                n = len(out) + 1
                out.append({
                    "id": f"{s['id']}:{n:03d}", "source_id": s["id"], "selection": i,
                    "location": {"pages": pg, "heading_path": None if pg else loc},
                    "purpose": sel["purpose"], "topics": sel["topics"],
                    "citation": {"title": s["title"], "publisher": s["publisher"],
                                 "version_or_date": s["version_or_date"], "url": s["url"],
                                 "where": ", ".join(loc)},
                    "licence": s["licence"], "redistribute": bool(s["redistribute"]),
                    "provenance": s["provenance"], "genai": bool(s.get("genai", False)),
                    "applicability": " ".join(x for x in (s["applicability"],
                                                         sel.get("note") or "") if x),
                    "flags": flags_for(text, sel_flag), "words": len(text.split()),
                    "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    "text": text})
    return out, problems


def write_review(chunks: list[dict], report: dict, path: Path) -> None:
    lines = ["# Knowledge passages - review before embedding", "",
             "These are preparation records, before tokenizer-aware splitting."
             " Inspect source text and its applicability together. Page ranges are conservative:"
             " a record can span a subset of the listed selection pages.", ""]
    for sid, r in report["sources"].items():
        lines += [f"## {sid} - {r.get('title')}", "",
                  f"chunks {r.get('chunks', 0)}, problems {len(r.get('problems', []))},"
                  f" dropped {json.dumps(r.get('dropped', {}))}", ""]
        for p in r.get("problems", []):
            lines.append(f"- PROBLEM: {p}")
        for c in (c for c in chunks if c["source_id"] == sid):
            lines += ["", f"### {c['id']}  [{c['purpose']}; {', '.join(c['topics'])};"
                          f" {c['citation']['where']}; {c['words']} words]"
                      + (f"  FLAGS: {', '.join(c['flags'])}" if c["flags"] else ""), "",
                      f"Citation: {c['citation']['title']} — {c['citation']['version_or_date']}; {c['citation']['url']}", "",
                      f"Applicability: {c['applicability']}", "",
                      "Authority: external guidance, not observed activity or company policy.", "",
                      c["text"]]
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", type=Path, default=Path("data/knowledge/sources.yaml"))
    ap.add_argument("--out-dir", type=Path, default=Path("data/knowledge/build/guidance"))
    ap.add_argument("--pin", action="store_true", help="initialise source lock; never change existing pins")
    ap.add_argument("--replace", action="store_true", help="replace a complete prior build only after validation")
    a = ap.parse_args(argv)
    stage = None
    try:
        manifest = a.manifest.resolve()
        if not manifest.is_file():
            raise ValueError(f"manifest not found: {manifest}")
        m = yaml.safe_load(manifest.read_text(encoding="utf-8-sig"))
        errs = validate_manifest(m)
        if errs:
            print("ERROR: manifest:\n   " + "\n   ".join(errs))
            return EXIT_USAGE
        target = require_output(a.out_dir, a.replace)
        base = manifest.parent
        lock_path = manifest.with_name("sources.lock.json")
        lock = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.is_file() else {}
        if not isinstance(lock, dict):
            raise ValueError("source lock must be an object")
        proposed_lock = {}
        problems = []
        for source in m["sources"]:
            path = (base / source["file"]).resolve()
            if not path.is_file():
                problems.append(f"{source['id']}: source not found: {path}")
                continue
            digest = sha256_path(path)
            expected = source.get("sha256")
            pinned = (lock.get(source["id"]) or {}).get("sha256")
            if expected and digest != expected:
                problems.append(f"{source['id']}: source differs from reviewed manifest hash")
            if pinned and digest != pinned:
                problems.append(f"{source['id']}: file changed since it was pinned; use a new versioned manifest directory")
            if not pinned and not a.pin:
                problems.append(f"{source['id']}: not pinned: run with --pin once")
            proposed_lock[source['id']] = {"file": source['file'], "sha256": digest}
        if problems:
            print("FAILED:\n   " + "\n   ".join(problems))
            return EXIT_FAILED
        from importlib.metadata import version
        report = {"schema_version": 2, "status": "PASSED", "manifest": str(manifest),
                  "manifest_sha256": sha256_path(manifest), "pypdf_version": version("pypdf"),
                  "settings": {"max_words": MAX_WORDS, "min_words": MIN_WORDS,
                               "short_line": SHORT_LINE, "header_share": HEADER_SHARE},
                  "citation_precision": "selected page range or section; not exact source line",
                  "sources": {}}
        all_chunks = []
        for source in m["sources"]:
            path = (base / source['file']).resolve()
            stats = Counter()
            chunks, issues = extract_source(source, path, stats)
            report['sources'][source['id']] = {
                "title": source['title'], "file": source['file'],
                "sha256": proposed_lock[source['id']]['sha256'], "chunks": len(chunks),
                "problems": issues, "dropped": dict(stats),
                "flagged": sum(bool(c['flags']) for c in chunks),
                "max_words": max((c['words'] for c in chunks), default=0)}
            for c in chunks:
                c['source_sha256'] = proposed_lock[source['id']]['sha256']
                c['authority'] = 'external_reference_not_company_policy'
            problems.extend(f"{source['id']}: {p}" for p in issues)
            all_chunks.extend(chunks)
        if not all_chunks:
            problems.append("no knowledge chunks produced")
        if len({c['id'] for c in all_chunks}) != len(all_chunks):
            problems.append("duplicate chunk ids")
        if problems:
            print("FAILED:\n   " + "\n   ".join(problems))
            return EXIT_FAILED
        stage = staging_directory(target)
        with (stage/'chunks.jsonl').open('w', encoding='utf-8', newline='\n') as stream:
            for c in all_chunks:
                stream.write(json.dumps(c, ensure_ascii=False)+'\n')
        write_review(all_chunks, report, stage/'review.md')
        report['output_hashes'] = output_hashes(stage)
        (stage/'extract_report.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
        # Pin only after successful validation, without modifying existing pins.
        if a.pin and proposed_lock != lock:
            with lock_path.open('x', encoding='utf-8') as stream:
                json.dump(proposed_lock, stream, indent=2)
        publish_directory(stage, target, a.replace)
        stage = None
        print(f"manifest: {manifest}\noutput: {target}")
        for sid, r in report['sources'].items():
            print(f"{sid}: {r['chunks']} chunks, {r['flagged']} flagged, source hash checked")
        print(f"PASSED: {len(all_chunks)} chunks from {len(m['sources'])} sources; no skipped or failed selections")
        return EXIT_OK
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        print(f"FAILED: {exc}")
        return EXIT_FAILED
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

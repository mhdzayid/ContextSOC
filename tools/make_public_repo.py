"""Assemble the public GitHub repository from this working project. Read-only on the project.

    python tools/make_public_repo.py --out ..\\ContextSOC-public --author "Your Name"

Copies a fixed, reviewed list of files into a NEW folder (refused if it exists), in the
published layout, then checks the result. Nothing in the working project is changed.

WHAT IS COPIED
    code      aisoc/ triage/ evaluation/ groundtruth/ tests/ configs/ tools/
              investigate_local_v3.py test_investigate_v3.py requirements*.txt
    record    PREREGISTRATION*.md/.json   outputs/evalset/* (frozen eval sets)
    scripts   run_*.ps1 -> scripts/
    docs      docs/ERROR_ANALYSIS.md, README_*.md -> docs/, verification/ -> docs/verification/
    results   outputs/runs/<run>/{config, results, score, per-row, summary, re-queue logs}
              -> results/runs/; traces only for the two registered harrison runs;
              reports/ -> results/reports/
    legacy    earlier single-alert scripts -> legacy/
    publish/  README.md, LICENSE (author filled in), LICENSE-DATA.md, .gitignore, docs, READMEs
NOT copied: data/, indexes, raw run folders, smoke runs, personal notes, backups, caches.

PRIVACY
    Absolute paths of this project folder and C:\\Users\\<name> are replaced in every copied
    text file EXCEPT the hash-registered files listed in PREREGISTRATION*.json: those are
    copied byte for byte, because changing them would break `python -m evaluation.prereg
    --check`. Paths left in them are listed in the report. --private-word adds words (your
    username, real name) that must not appear anywhere else.

CHECKS (on the new folder)
    no data or archive files, no file over 50 MB, pre-registration check, unit tests.
A report is written next to the new folder: <out>_publish_report.txt.
Exit 0 all checks passed, 1 built but a check failed (read the report), 2 refused.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

EXIT_OK, EXIT_CHECK_FAILED, EXIT_USAGE = 0, 1, 2

CODE_DIRS = ["aisoc", "triage", "evaluation", "groundtruth", "tests", "configs", "tools"]
ROOT_FILES = ["investigate_local_v3.py", "test_investigate_v3.py", "requirements.txt",
              "requirements-knowledge.txt", "PREREGISTRATION.md", "PREREGISTRATION.json",
              "PREREGISTRATION_ADDENDUM_1.md", "PREREGISTRATION_ADDENDUM_1.json",
              "PREREGISTRATION_ADDENDUM_2.md"]
SCRIPTS = ["run_phase1.ps1", "run_phase2a.ps1", "run_phase3.ps1", "run_stability.ps1",
           "run_reviewer_models.ps1"]
DOC_MAP = {
    "docs/ERROR_ANALYSIS.md": "docs/ERROR_ANALYSIS.md",
    "README_PIPELINE.md": "docs/pipeline.md",
    "README_LOGINDEX.md": "docs/logindex.md",
    "README_KNOWLEDGE.md": "docs/knowledge.md",
    "README_PHASE1.md": "docs/experiments/phase1_dev_sweep.md",
    "README_PHASE2A.md": "docs/experiments/phase2a_reviewer.md",
    "README_PHASE3.md": "docs/experiments/phase3_harrison_test.md",
}
EXPERIMENT_NOTE = ("> Historical experiment notes, kept as written. The run scripts now live in "
                   "`scripts/` (run them from the repository root, e.g. "
                   "`.\\scripts\\run_phase3.ps1`).\n\n")
LEGACY = ["diagnose_reasoning.py", "dns_evidence_lookup.py", "export_llm_input_review.py",
          "investigate_local.py", "investigate_local_v2.py", "prepare_compact_dns.py",
          "prepare_dns_scope_fix.py", "replay_prompt_revision.py", "replay_qwen14.py",
          "replay_qwen_schema_fix.py", "replay_qwen_thinking.py", "run_bounded_dns.py",
          "run_dns_contract.py", "run_prepared_assessment.py", "run_reviewed_cases.py",
          "run_saved_judge.py"]
RUN_FILES = ["config.json", "results.jsonl", "run_summary.json", "score.json",
             "per_row_activity.csv", "requeue_log.jsonl"]
RUN_GLOBS = ["results.requeued_*.jsonl"]
TRACE_RUNS = {"test_ch_gemma4-12b_harrison", "test_sp_gemma4-12b_harrison"}
SKIP_RUNS = re.compile(r"^smoke\d+_")          # --limit test runs
TEXT_EXT = {".md", ".json", ".jsonl", ".csv", ".txt", ".py", ".ps1", ".yaml", ".yml"}
FORBIDDEN_EXT = {".sqlite", ".zip", ".bak", ".partial", ".pyc"}
MAX_BYTES = 50 * 1024 * 1024
TEST_SUITES = ["tests.test_pipeline", "tests.test_logindex", "tests.test_dns_ranking",
               "tests.test_phase1", "tests.test_extra_metrics", "tests.test_make_inputs",
               "tests.test_publish_tools",
               "test_investigate_v3"]
USER_RE = re.compile(r"([A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/))(?!you\b|<user>)([^\\/\"'\s<>]+)",
                     re.I)
SCRIPT_FIXES = [(".\\run_", ".\\scripts\\run_")]   # usage comments in the moved .ps1 files


def ignored(p: Path) -> bool:
    return "__pycache__" in p.parts or p.suffix in (".pyc",)


def registered_files(src: Path) -> set[str]:
    out: set[str] = set()
    for f in sorted(src.glob("PREREGISTRATION*.json")):
        out |= set(json.loads(f.read_text(encoding="utf-8")).get("sha256_lf_normalised", {}))
    return out


def has_model_output(results: Path) -> bool:
    """False for a run where every row is a transport failure (nothing to publish)."""
    try:
        for line in results.read_text(encoding="utf-8").splitlines():
            if line.strip() and json.loads(line).get("status") != "call_error":
                return True
    except (OSError, ValueError):
        return False
    return False


class Builder:
    def __init__(self, src: Path, out: Path, author: str):
        self.src, self.out, self.author = src, out, author
        self.copied: list[tuple[str, str]] = []
        self.missing: list[str] = []
        self.skipped_runs: list[str] = []
        self.frozen = registered_files(src)
        self.scrubbed: list[str] = []
        root = str(src)
        forms = {root.replace("\\", "\\\\"), root, root.replace("\\", "/")}
        self.root_re = re.compile("|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True)),
                                  re.I)

    def scrub(self, rel_out: str, text: str) -> str:
        new = self.root_re.sub(".", text)
        new = USER_RE.sub(lambda m: m.group(1) + "<user>", new)
        if new != text:
            self.scrubbed.append(rel_out)
        return new

    def put(self, src_path: Path, rel_out: str, prefix: str = "",
            fixes: list[tuple[str, str]] | None = None) -> None:
        dst = self.out / rel_out
        dst.parent.mkdir(parents=True, exist_ok=True)
        rel_src = str(src_path.relative_to(self.src)).replace("\\", "/")
        self.copied.append((rel_src, rel_out))
        if rel_out in self.frozen or not (src_path.suffix.lower() in TEXT_EXT
                                          or src_path.name.startswith(".")):
            shutil.copy2(src_path, dst)          # byte for byte
            return
        try:
            text = src_path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            shutil.copy2(src_path, dst)
            return
        if prefix:
            text = prefix + text.lstrip("\ufeff")
        for a, b in fixes or []:
            text = text.replace(a, b)
        dst.write_bytes(self.scrub(rel_out, text).encode("utf-8"))

    def file(self, rel_src: str, rel_out: str | None = None, required: bool = False,
             prefix: str = "", fixes: list[tuple[str, str]] | None = None,
             quiet: bool = False) -> None:
        p = self.src / rel_src
        if p.is_file():
            self.put(p, rel_out or rel_src, prefix, fixes)
        elif required:
            raise FileNotFoundError(rel_src)
        elif not quiet:
            self.missing.append(rel_src)

    def tree(self, rel_src: str, rel_out: str | None = None) -> None:
        base = self.src / rel_src
        if not base.is_dir():
            self.missing.append(rel_src + "/")
            return
        for p in sorted(base.rglob("*")):
            if p.is_file() and not ignored(p):
                self.put(p, str(Path(rel_out or rel_src) / p.relative_to(base)).replace("\\", "/"))

    def build(self) -> None:
        for d in CODE_DIRS:
            self.tree(d)
        for f in ROOT_FILES:
            self.file(f, required=f.startswith(("investigate_local_v3", "PREREGISTRATION.")))
        for f in sorted((self.src / "outputs" / "evalset").glob("evalset_*")):
            self.put(f, f"outputs/evalset/{f.name}")
        for s in SCRIPTS:
            self.file(s, f"scripts/{s}", fixes=SCRIPT_FIXES)
        for src_doc, out_doc in DOC_MAP.items():
            note = EXPERIMENT_NOTE if out_doc.startswith("docs/experiments/") else ""
            self.file(src_doc, out_doc, prefix=note)
        self.tree("verification", "docs/verification")
        for f in LEGACY:
            self.file(f, f"legacy/{f}")
        runs = self.src / "outputs" / "runs"
        if runs.is_dir():
            for run in sorted(p for p in runs.iterdir() if p.is_dir()):
                if SKIP_RUNS.match(run.name) or not has_model_output(run / "results.jsonl"):
                    self.skipped_runs.append(run.name)
                    continue
                for name in RUN_FILES:
                    self.file(f"outputs/runs/{run.name}/{name}", f"results/runs/{run.name}/{name}",
                              quiet=name not in ("config.json", "results.jsonl", "score.json"))
                for g in RUN_GLOBS:
                    for p in sorted(run.glob(g)):
                        self.put(p, f"results/runs/{run.name}/{p.name}")
                if run.name in TRACE_RUNS:
                    self.tree(f"outputs/runs/{run.name}/traces", f"results/runs/{run.name}/traces")
        else:
            self.missing.append("outputs/runs/")
        if (self.src / "reports").is_dir():
            self.tree("reports", "results/reports")
        else:
            self.missing.append("reports/")
        pub = self.src / "publish"
        for p in sorted(pub.rglob("*")):
            if p.is_file():
                rel = str(p.relative_to(pub)).replace("\\", "/")
                dst = self.out / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                text = p.read_text(encoding="utf-8").replace("{AUTHOR}", self.author)
                dst.write_text(text, encoding="utf-8", newline="")
                self.copied.append(("publish/" + rel, rel))


def run(cmd: list[str], cwd: Path) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p.returncode, (p.stdout + p.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--author", required=True, help="name for the LICENSE copyright line")
    ap.add_argument("--private-word", action="append", default=[],
                    help="a word that must not appear in the public copy (repeatable)")
    ap.add_argument("--skip-tests", action="store_true")
    a = ap.parse_args(argv)

    src = Path.cwd().resolve()
    out = a.out.resolve()
    if not (src / "triage" / "run_batch.py").is_file() or not (src / "publish" / "README.md").is_file():
        print("REFUSED: run from the ContextSOC project root (needs triage/ and publish/).")
        return EXIT_USAGE
    if out.exists():
        print(f"REFUSED: {out} exists. Choose a new folder or delete it first.")
        return EXIT_USAGE
    if src in out.parents or out == src:
        print("REFUSED: the public folder must be outside the project folder.")
        return EXIT_USAGE
    rc, txt = run([sys.executable, "-m", "evaluation.prereg", "--check"], src)
    if rc != 0:
        print("REFUSED: the project's registered files have changed:\n" + txt)
        return EXIT_USAGE

    b = Builder(src, out, a.author)
    out.mkdir(parents=True)
    try:
        b.build()
    except FileNotFoundError as e:
        print(f"ERROR: required file missing: {e}")
        return EXIT_USAGE

    problems, notes = [], []
    files = [p for p in out.rglob("*") if p.is_file() and ".git" not in p.parts]
    total = sum(p.stat().st_size for p in files)
    for p in files:
        rel = str(p.relative_to(out)).replace("\\", "/")
        if p.suffix.lower() in FORBIDDEN_EXT:
            problems.append(f"forbidden file type: {rel}")
        if p.stat().st_size > MAX_BYTES:
            problems.append(f"over 50 MB: {rel} ({p.stat().st_size / 1e6:.0f} MB)")
        if rel.startswith("data/"):
            problems.append(f"data file copied: {rel}")
        if p.suffix.lower() in TEXT_EXT or p.name.startswith("."):
            text = p.read_text(encoding="utf-8", errors="replace")
            hits = []
            if USER_RE.search(text) or b.root_re.search(text):
                hits.append("a personal path")
            hits += [f"'{w}'" for w in a.private_word if w and w.lower() in text.lower()]
            if hits:
                (notes if rel in b.frozen else problems).append(
                    f"{', '.join(hits)} in {'hash-registered (left unchanged) ' if rel in b.frozen else ''}"
                    f"file: {rel}")

    rc_pre, txt_pre = run([sys.executable, "-m", "evaluation.prereg", "--check"], out)
    if rc_pre != 0:
        problems.append("pre-registration check failed in the public folder:\n" + txt_pre)
    test_txt = "skipped (--skip-tests)"
    if not a.skip_tests:
        before = {p for p in out.rglob("*") if p.is_file()}
        rc_t, test_out = run([sys.executable, "-m", "unittest", *TEST_SUITES], out)
        left = sorted(str(p.relative_to(out)) for p in out.rglob("*")
                      if p.is_file() and p not in before and "__pycache__" not in p.parts)
        if left:
            problems.append("the tests left files in the public folder: " + ", ".join(left[:10]))
        tail = test_out.strip().splitlines()[-3:] if test_out.strip() else []
        test_txt = " | ".join(tail)
        if rc_t != 0:
            problems.append("unit tests failed in the public folder:\n" + test_out[-4000:])

    for d in sorted(out.rglob("__pycache__"), reverse=True):   # left by the checks above
        shutil.rmtree(d, ignore_errors=True)

    report = out.parent / f"{out.name}_publish_report.txt"
    lines = [f"public repo : {out}", f"from        : {src}", f"files       : {len(files)}",
             f"total size  : {total / 1e6:.1f} MB", f"pre-reg     : {txt_pre.strip()}",
             f"tests       : {test_txt}", "",
             f"problems ({len(problems)}):", *([f"  - {x}" for x in problems] or ["  none"]), "",
             f"notes ({len(notes)}):", *([f"  - {x}" for x in notes] or ["  none"]), "",
             f"runs skipped (test runs or no model output) ({len(b.skipped_runs)}):",
             *([f"  - {x}" for x in b.skipped_runs] or ["  none"]), "",
             f"optional items not found ({len(b.missing)}):",
             *([f"  - {x}" for x in b.missing] or ["  none"]), "",
             f"files with personal paths replaced ({len(b.scrubbed)}):",
             *([f"  - {x}" for x in b.scrubbed] or ["  none"]), "",
             "copied (source -> public):", *[f"  {s} -> {d}" for s, d in b.copied]]
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:lines.index("copied (source -> public):")]).rstrip())
    print(f"\nfull report: {report}")
    return EXIT_OK if not problems else EXIT_CHECK_FAILED


if __name__ == "__main__":
    sys.exit(main())

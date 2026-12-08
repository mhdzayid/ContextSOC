"""Shared I/O and check helpers for the evaluator-only scripts.

PATHS: every relative path given on the command line resolves from the
current working directory. Run all commands from the project root. Every
script prints the resolved absolute paths it uses.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator

EXIT_OK = 0
EXIT_CHECK_FAILED = 1   # a critical validation failed; outputs are not trustworthy
EXIT_USAGE = 2          # missing inputs, refused overwrite, bad arguments

ROTATION = re.compile(r"(\.\d+)?(\.gz)?$")
DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}-")


def abspath(p: str | Path) -> Path:
    return Path(p).expanduser().resolve()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_lines(path: Path) -> Iterator[tuple[int, str]]:
    """(1-based line number, text) splitting on b'\\n' ONLY.

    The publisher counts lines "from the beginning of the file". Text-mode
    iteration would also split on a lone '\\r' and silently shift every later
    line number. Decoded as UTF-8 with surrogateescape so bytes round-trip.
    .gz rotations are read transparently.
    """
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as fh:
        for n, raw in enumerate(fh, 1):
            if raw.endswith(b"\n"):
                raw = raw[:-1]
            if raw.endswith(b"\r"):
                raw = raw[:-1]
            yield n, raw.decode("utf-8", "surrogateescape")


def count_lines(path: Path) -> int:
    n = 0
    for n, _ in iter_lines(path):
        pass
    return n


def log_family(rel_under_logs: str) -> tuple[str, str]:
    """Group a log file with its rotations and dated siblings.

    apache2/intranet.x.com-access.log.2      -> ("apache2", "*access*")
    auth.log.1                               -> ("", "auth.log")
    logstash/intranet-server/2022-01-24-system.cpu.log
                                             -> ("logstash/intranet-server", "system.cpu.log")
    Apache and Horde are grouped by access/error KIND rather than vhost name
    because the alert `location` uses a different file name from the gather
    file (intranet-access.log vs intranet.smith.<...>.com-access.log), and the
    publisher's own collection config indexes apache2/*access*.log* per host.
    """
    rel = rel_under_logs.replace("\\", "/").lstrip("/")
    d, _, b = rel.rpartition("/")
    b = DATE_PREFIX.sub("", ROTATION.sub("", b))
    if d.split("/")[0] in ("apache2", "horde"):
        if "access" in b:
            b = "*access*"
        elif "error" in b:
            b = "*error*"
    return d, b


def location_family(location: str | None) -> tuple[str, str] | None:
    """Alert location (/var/log/...) -> log family, or None if not under /var/log."""
    if not location:
        return None
    loc = location[len("file://"):] if location.startswith("file://") else location
    if not loc.startswith("/var/log/"):
        return None
    return log_family(loc[len("/var/log/"):])


def guard_outputs(paths: list[Path], overwrite: bool) -> list[Path]:
    """Refuse to replace existing outputs unless overwrite; then back them up.

    Returns the backup paths created. Exits with EXIT_USAGE on refusal.
    """
    existing = [p for p in paths if p.exists()]
    if existing and not overwrite:
        print("\nREFUSED: output already exists (pass --overwrite to replace;"
              " the old file is then kept as a timestamped .bak):")
        for p in existing:
            print(f"   {p}")
        sys.exit(EXIT_USAGE)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backups = []
    for p in existing:
        b = p.with_name(f"{p.name}.{stamp}.bak")
        shutil.move(str(p), str(b))
        backups.append(b)
    return backups


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=False, default=str),
                    encoding="utf-8")


@dataclass
class Checks:
    """Named validation results. Critical failures make the run fail."""

    items: list[dict] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "", critical: bool = True) -> bool:
        self.items.append({"check": name, "ok": bool(ok), "critical": critical,
                           "detail": detail})
        return ok

    @property
    def failed_critical(self) -> list[dict]:
        return [c for c in self.items if c["critical"] and not c["ok"]]

    @property
    def warnings(self) -> list[dict]:
        return [c for c in self.items if not c["critical"] and not c["ok"]]

    def print(self) -> None:
        print("\nVALIDATION")
        for c in self.items:
            tag = "PASS" if c["ok"] else ("FAIL" if c["critical"] else "WARN")
            print(f"   [{tag}] {c['check']}" + (f" - {c['detail']}" if c["detail"] else ""))


def banner(title: str) -> None:
    print("=" * 72)
    print(title)
    print("=" * 72)

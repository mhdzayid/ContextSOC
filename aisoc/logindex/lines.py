"""Line reading and log-family naming, shared by index and bundle.

LINE NUMBERS must agree with the evaluator's convention (groundtruth/_io.py)
so an evidence reference and a ground-truth reference to the same line are
identical: split on b"\\n" only, number from 1, strip one trailing "\\r",
decode UTF-8 with surrogateescape, read .gz transparently. The agent side may
not import the evaluator package, so the convention is re-implemented here and
tests/test_logindex.py checks both give identical output.
"""

from __future__ import annotations

import gzip
import hashlib
import re
from pathlib import Path
from typing import Iterator

ROTATION = re.compile(r"(\.\d+)?(\.gz)?$")
DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}-")


def iter_raw(path: Path, digest=None) -> Iterator[tuple[int, str]]:
    """(1-based line number, text). Optionally feeds the file's bytes to digest.

    For plain files the digest equals sha256 of the file. For .gz files the
    digest covers the DECOMPRESSED bytes (the caller records which).
    """
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as fh:
        for n, raw in enumerate(fh, 1):
            if digest is not None:
                digest.update(raw)
            if raw.endswith(b"\n"):
                raw = raw[:-1]
            if raw.endswith(b"\r"):
                raw = raw[:-1]
            yield n, raw.decode("utf-8", "surrogateescape")


def looks_binary(path: Path, probe: int = 8192) -> bool:
    """NUL byte in the first bytes (after decompression) -> not a text log."""
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rb") as fh:
            return b"\x00" in fh.read(probe)
    except (OSError, EOFError):
        return True


def family(rel_under_logs: str) -> str:
    """Group a file with its rotations and dated siblings: 'dir|base'.

    apache2/intranet.x.com-access.log.2 -> 'apache2|*access*'
    auth.log.1                          -> '|auth.log'
    Same grouping as the evaluator's log_family, joined into one string.
    """
    rel = rel_under_logs.replace("\\", "/").lstrip("/")
    d, _, b = rel.rpartition("/")
    b = DATE_PREFIX.sub("", ROTATION.sub("", b))
    if d.split("/")[0] in ("apache2", "horde"):
        if "access" in b:
            b = "*access*"
        elif "error" in b:
            b = "*error*"
    return f"{d}|{b}"


def location_family(location: str | None) -> str | None:
    """Alert location (/var/log/...) -> family string, or None."""
    if not location:
        return None
    loc = location[len("file://"):] if location.startswith("file://") else location
    if not loc.startswith("/var/log/"):
        return None
    return family(loc[len("/var/log/"):])


def raw_hash(text: str) -> int:
    """Signed 63-bit hash of the exact line text, for indexed equality lookup."""
    b = hashlib.blake2b(text.encode("utf-8", "surrogateescape"), digest_size=8).digest()
    return int.from_bytes(b, "big") >> 1


def sha256_new():
    return hashlib.sha256()


def to_db(text: str | None):
    """Text for SQLite. A line with non-UTF-8 bytes (decoded with surrogateescape)
    cannot be stored as TEXT, so it is stored as the original bytes (BLOB) and
    decoded back on read: exact round trip, nothing replaced or dropped."""
    if text is None:
        return None
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogateescape")


def from_db(v):
    return v.decode("utf-8", "surrogateescape") if isinstance(v, bytes) else v

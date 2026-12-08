"""Safe publication helpers shared by knowledge preparation and retrieval.

A build is prepared in a sibling staging directory. A failed build never
publishes partial files. Explicit replacement keeps the old directory as a
backup until the new directory has been installed, with rollback on failure.
Do not run builders concurrently against one output directory.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import uuid


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def require_output(path: Path, replace: bool = False) -> Path:
    path = Path(path).resolve()
    if path.exists() and (not replace or not path.is_dir()):
        raise ValueError(f'Output exists: {path}. Choose a new directory or explicitly use --replace.')
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def staging_directory(target: Path) -> Path:
    return Path(tempfile.mkdtemp(prefix='.' + target.name + '.staging-', dir=target.parent))


def publish_directory(stage: Path, target: Path, replace: bool = False) -> None:
    """Install a complete build; preserve prior build if installation fails.

    Directory rename is atomic individually. Replacement is two renames, not
    a claim of uninterrupted visibility to concurrent readers on Windows.
    """
    target = Path(target)
    backup = target.with_name('.' + target.name + '.previous-' + uuid.uuid4().hex)
    moved_old = False
    try:
        if target.exists():
            if not replace:
                raise ValueError(f'Output appeared during build: {target}')
            target.rename(backup)
            moved_old = True
        stage.rename(target)
    except BaseException:
        if moved_old and not target.exists():
            backup.rename(target)
        raise
    if moved_old:
        shutil.rmtree(backup)


def write_json(path: Path, value) -> None:
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def output_hashes(directory: Path) -> dict[str, str]:
    return {p.name: sha256_path(p) for p in sorted(Path(directory).iterdir()) if p.is_file()}

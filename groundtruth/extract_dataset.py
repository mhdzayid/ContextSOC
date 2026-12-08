"""Extract one AIT-LDSv2 scenario zip into the canonical data tree.

    python -m groundtruth.extract_dataset --zip "C:\\Users\\you\\Downloads\\russellmitchell.zip" --scenario russellmitchell --list
    python -m groundtruth.extract_dataset --zip "C:\\Users\\you\\Downloads\\russellmitchell.zip" --scenario russellmitchell

Writes  <out-dir>\\<scenario>\\  mirroring the zip's own layout:
    dataset.yaml
    processing\\config\\servers.yaml     raw inventory (evaluator-side; contains the attacker)
    rules\\*.yaml                       the publisher's labelling rules
    labels\\<host>\\logs\\...             line-level ground truth
    gather\\<host>\\logs\\...             raw defender logs
    EXTRACTED.json                     manifest of what was written

EXCLUDED, deliberately:
    gather\\attacker*\\   adversary-side logs: attack-step logs, the exfiltration
                         tool's log, reassembled exfiltrated files, TLS keys.
                         Nothing defender-side should ever read them.
    *.pcap*              packet captures (0.8 GB / 1.7 GB); not used.
    environment\\, gather\\*\\configs, gather\\*\\facts   testbed provisioning;
                         not used, and environment\\ holds generator templates.

--logs examined  extracts only the log families the publisher's labelling
                 examined (enough for ground truth). The default, --logs all,
                 also extracts the unexamined logs (mail, syslog, other hosts),
                 which the agent needs as evidence for alerts from those hosts.

Relative paths resolve from the current working directory. Refuses to write
into a non-empty scenario folder unless --overwrite. Exit 0 ok, 1 a check
failed, 2 usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from collections import defaultdict
from datetime import datetime
from pathlib import PurePosixPath

from ._io import (EXIT_CHECK_FAILED, EXIT_OK, EXIT_USAGE, Checks, abspath, banner,
                  log_family, write_json)

PCAP_SUFFIXES = (".pcap", ".pcapng", ".cap")


def _safe(name: str) -> bool:
    """Reject absolute paths and '..' (zip-slip)."""
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and not name.startswith(("/", "\\"))


def _find_root(names: list[str]) -> str:
    """'' when gather/ is at the zip root, else a single wrapper folder prefix."""
    if any(n.startswith("gather/") for n in names):
        return ""
    for n in names:
        parts = n.split("/")
        if len(parts) > 2 and parts[1] == "gather":
            return parts[0] + "/"
    return ""


def plan(z: zipfile.ZipFile, logs_mode: str):
    """Decide which members to extract. Returns (selected, skipped_counts, root)."""
    names = [i.filename for i in z.infolist() if not i.is_dir()]
    root = _find_root(names)
    rel = {n: n[len(root):] for n in names if n.startswith(root)}
    label_families = set()
    for r in rel.values():
        parts = r.split("/")
        if parts[0] == "labels" and len(parts) > 3 and parts[2] == "logs":
            label_families.add((parts[1], log_family("/".join(parts[3:]))))
    selected, skipped = [], defaultdict(int)
    for n, r in rel.items():
        parts = r.split("/")
        low = r.lower()
        if not _safe(r):
            skipped["unsafe path (zip-slip)"] += 1
            continue
        if any(low.endswith(s) or (s + ".") in low for s in PCAP_SUFFIXES):
            skipped["packet capture"] += 1
            continue
        if r == "dataset.yaml" or r == "processing/config/servers.yaml":
            selected.append((n, r)); continue
        if parts[0] == "rules" and len(parts) == 2 and r.endswith((".yaml", ".yml")):
            selected.append((n, r)); continue
        if parts[0] == "labels":
            selected.append((n, r)); continue
        if parts[0] == "gather" and len(parts) > 3:
            if parts[1].lower().startswith("attacker"):
                skipped["adversary-side gather (attacker*)"] += 1
                continue
            if parts[2] != "logs":
                skipped["gather configs/facts (not logs)"] += 1
                continue
            if logs_mode == "examined" and \
                    (parts[1], log_family("/".join(parts[3:]))) not in label_families:
                skipped["unexamined log (--logs examined)"] += 1
                continue
            selected.append((n, r)); continue
        skipped["other (environment/, processing/ templates, ...)"] += 1
    return selected, dict(skipped), root


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Extract one AIT-LDSv2 scenario zip.")
    ap.add_argument("--zip", required=True, help="path to <scenario>.zip from Zenodo")
    ap.add_argument("--scenario", required=True, help="e.g. russellmitchell")
    ap.add_argument("--out-dir", default="data/ait_lds", help="default: data/ait_lds")
    ap.add_argument("--logs", choices=("all", "examined"), default="all")
    ap.add_argument("--list", action="store_true", help="report only, extract nothing")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--md5", default=None,
                    help="expected MD5 of the zip, as listed on the Zenodo record page")
    ap.add_argument("--skip-md5", action="store_true",
                    help="do not hash the zip (it takes ~30 s for a 7 GB file)")
    a = ap.parse_args(argv)

    zpath = abspath(a.zip)
    dest = abspath(a.out_dir) / a.scenario
    banner(f"extract_dataset  scenario={a.scenario}  logs={a.logs}")
    print(f"zip    : {zpath}")
    print(f"output : {dest}")
    if not zpath.is_file():
        print(f"ERROR: zip not found: {zpath}")
        return EXIT_USAGE

    md5 = None
    if not a.skip_md5:
        h = hashlib.md5()
        with open(zpath, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 22), b""):
                h.update(chunk)
        md5 = h.hexdigest()
        print(f"md5    : {md5}   <- compare with the Zenodo record page")
        if a.md5 and a.md5.strip().lower() != md5:
            print(f"ERROR: MD5 mismatch - expected {a.md5.strip().lower()}. "
                  "The download is corrupt or a different version.")
            return EXIT_CHECK_FAILED

    with zipfile.ZipFile(zpath) as z:
        sel, skipped, root = plan(z, a.logs)
        sizes = {n: z.getinfo(n).file_size for n, _ in sel}
        groups = defaultdict(lambda: [0, 0])
        for n, r in sel:
            parts = r.split("/")
            key = parts[0] if parts[0] != "gather" else f"gather/{parts[1]}"
            groups[key][0] += 1
            groups[key][1] += sizes[n]
        print(f"zip root prefix: '{root or '(none)'}'")
        print("\nselected:")
        for k in sorted(groups):
            print(f"   {k:34} {groups[k][0]:6d} files {groups[k][1] / 1e6:10.1f} MB")
        print(f"   {'TOTAL':34} {len(sel):6d} files {sum(sizes.values()) / 1e6:10.1f} MB")
        print("skipped:")
        for k, c in sorted(skipped.items()):
            print(f"   {k:50} {c:6d}")
        if a.list:
            print("\n--list: nothing extracted.")
            return EXIT_OK

        if dest.exists() and any(dest.iterdir()) and not a.overwrite:
            print(f"\nREFUSED: {dest} is not empty. Use a different --out-dir, or "
                  "--overwrite to extract over it (existing files with the same "
                  "name are replaced; nothing is deleted).")
            return EXIT_USAGE
        dest.mkdir(parents=True, exist_ok=True)
        print(f"\nextracting {len(sel)} files ...")
        for i, (n, r) in enumerate(sel, 1):
            target = dest / PurePosixPath(r)
            if dest.resolve() not in target.resolve().parents:
                print(f"ERROR: refusing to write outside {dest}: {r}")
                return EXIT_CHECK_FAILED
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(n) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            if i % 500 == 0:
                print(f"   {i}/{len(sel)}")

    checks = Checks()
    rels = [r for _, r in sel]
    labels = [r for r in rels if r.startswith("labels/")]
    missing_gather = [r for r in labels if not (dest / ("gather/" + r[len("labels/"):])).is_file()]
    checks.add("dataset.yaml present", (dest / "dataset.yaml").is_file())
    checks.add("servers.yaml present", (dest / "processing/config/servers.yaml").is_file())
    checks.add("labelling rules present", any(r.startswith("rules/") for r in rels))
    checks.add("label files present", len(labels) > 0, f"{len(labels)} label files")
    checks.add("every label file has its gather log", not missing_gather,
               "; ".join(missing_gather[:5]))
    checks.add("no adversary-side files written",
               not any(r.split("/")[1].lower().startswith("attacker")
                       for r in rels if r.startswith("gather/")))
    write_json(dest / "EXTRACTED.json", {
        "zip": str(zpath), "zip_bytes": zpath.stat().st_size, "zip_md5": md5,
        "md5_verified_against": a.md5,
        "extracted_at": datetime.now().isoformat(timespec="seconds"),
        "logs_mode": a.logs, "files": len(sel), "bytes": sum(sizes.values()),
        "skipped": skipped, "members": rels,
    })
    checks.print()
    if checks.failed_critical:
        print("\nRESULT: FAILED - see FAIL lines above")
        return EXIT_CHECK_FAILED
    print(f"\nRESULT: OK - {len(sel)} files written to {dest}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

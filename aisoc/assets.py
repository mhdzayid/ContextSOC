"""Build the agent-visible asset inventory from the testbed's servers.yaml.

AGENT-SAFE OUTPUT, EVALUATOR-SIDE INPUT. The raw servers.yaml defines the
attacking host (its IP, and log paths naming the exploit and exfiltration
tools) and carries testbed-generator metadata ("kyoushi"). Handing it to the
agent's retrieval corpus would leak the answer. This module writes a cleaned
copy; the agent must only ever read that copy.

WHITELIST, NOT BLACKLIST
    An earlier version removed entries matching a list of attack words. That
    let through everything nobody thought to list - the whole log-collection
    config including generator metadata. Now only fields a real asset
    inventory would hold are kept; everything else is dropped by default.

    python -m aisoc.assets --servers data\\ait_lds\\russellmitchell\\processing\\config\\servers.yaml
                           --out data\\context\\russellmitchell\\assets.yaml

Relative paths resolve from the current working directory (run from the
project root). Refuses to overwrite an existing output unless --overwrite; with --overwrite the
previous file is kept as <name>.<timestamp>.bak.
Exit status: 0 clean, 1 residual leak found (nothing written), 2 usage error.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

# Fields an asset inventory legitimately holds. Everything else is dropped.
KEEP_FIELDS = (
    "hostname", "groups", "username", "openvpn_user", "fqdns",
    "default_ipv4_address", "ipv4_addresses",
    "distribution", "distribution_release", "distribution_version", "timezone",
)

# Scanned for in the OUTPUT. Any hit means something leaked: nothing is written.
LEAK_TOKENS = re.compile(
    r"(attacker|kyoushi|wpdiscuz|dnsteal|metasploit|\bkali\b|hydra"
    r"|john(the)?ripper|\bdirb\b|wpscan|exploit|ansible)", re.IGNORECASE)


@dataclass
class Sanitised:
    hosts: dict[str, Any] = field(default_factory=dict)
    removed_hosts: dict[str, str] = field(default_factory=dict)
    dropped_fields: set[str] = field(default_factory=set)
    removed_ips: set[str] = field(default_factory=set)
    residual_hits: list[str] = field(default_factory=list)


def _attacker_reason(key: str, entry: dict) -> str | None:
    if key.lower().startswith("attacker"):
        return "inventory key names the attacker"
    groups = entry.get("groups") or []
    if isinstance(groups, list) and any(str(g).lower() == "attacker" for g in groups):
        return "groups include 'attacker'"
    if "attacker" in str(entry.get("hostname") or "").lower():
        return "hostname names the attacker"
    return None


def _ips(entry: dict) -> set[str]:
    out = {str(ip) for ip in (entry.get("ipv4_addresses") or [])}
    if entry.get("default_ipv4_address"):
        out.add(str(entry["default_ipv4_address"]))
    return out


def sanitise(servers_yaml: Path) -> Sanitised:
    if yaml is None:
        raise RuntimeError("PyYAML is required: python -m pip install -r requirements.txt")
    text = Path(servers_yaml).read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{servers_yaml}: expected a mapping of hosts")
    s = Sanitised()
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        reason = _attacker_reason(str(key), entry)
        if reason:
            s.removed_hosts[str(key)] = reason
            s.removed_ips |= _ips(entry)
            continue
        s.dropped_fields |= set(entry) - set(KEEP_FIELDS)
        s.hosts[str(key)] = {k: entry[k] for k in KEEP_FIELDS if k in entry}
    dump = yaml.safe_dump(s.hosts, sort_keys=True)
    for i, line in enumerate(dump.splitlines(), 1):
        for m in LEAK_TOKENS.finditer(line):
            s.residual_hits.append(f"line {i}: '{m.group(0)}'")
        for ip in s.removed_ips:
            if re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", line):
                s.residual_hits.append(f"line {i}: removed host's IP {ip}")
    return s


def accounts(s: Sanitised) -> dict[str, dict[str, Any]]:
    """username -> {host_key, hostname, ip, groups, vpn_user} for retained hosts."""
    out: dict[str, dict[str, Any]] = {}
    for key, e in s.hosts.items():
        for fname in ("username", "openvpn_user"):
            u = e.get(fname)
            if not u:
                continue
            rec = out.setdefault(str(u), {"host_key": key, "hostname": e.get("hostname"),
                                          "ip": e.get("default_ipv4_address"),
                                          "groups": e.get("groups") or [], "vpn_user": False})
            if fname == "openvpn_user":
                rec["vpn_user"] = True
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--servers", required=True, type=Path, help="raw servers.yaml")
    ap.add_argument("--out", required=True, type=Path, help="sanitised output .yaml")
    ap.add_argument("--overwrite", action="store_true")
    a = ap.parse_args(argv)
    src, dst = a.servers.resolve(), a.out.resolve()
    print(f"input  : {src}\noutput : {dst}")
    if not src.is_file():
        print(f"ERROR: input not found: {src}")
        return 2
    if dst.exists() and not a.overwrite:
        print(f"ERROR: {dst} exists. Pass --overwrite to replace it.")
        return 2
    s = sanitise(src)
    print(f"hosts retained : {len(s.hosts)}")
    for h, r in s.removed_hosts.items():
        print(f"host removed   : {h}  ({r})")
    print(f"fields dropped : {', '.join(sorted(s.dropped_fields)) or '-'}")
    print(f"accounts       : {', '.join(sorted(accounts(s))) or '-'}")
    if s.residual_hits:
        print("FAIL: residual leak in sanitised output - nothing written:")
        for h in s.residual_hits[:20]:
            print("   " + h)
        return 1
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():   # only reachable with --overwrite: keep the old file
        from datetime import datetime
        bak = dst.with_name(f"{dst.name}.{datetime.now():%Y%m%d-%H%M%S}.bak")
        dst.replace(bak)
        print(f"previous output kept as {bak}")
    header = ("# Company asset inventory (sanitised copy of the testbed servers.yaml).\n"
              "# provenance: documented   (stated in the dataset; see plan.md)\n"
              f"# {len(s.hosts)} hosts. Generated by aisoc/assets.py - do not edit by hand.\n")
    dst.write_text(header + yaml.safe_dump(s.hosts, sort_keys=True), encoding="utf-8")
    print("PASS: no attacker hosts, attacker IPs, tool names or generator metadata in output")
    return 0


if __name__ == "__main__":
    sys.exit(main())

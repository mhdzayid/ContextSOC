"""Export saved ContextSOC input for review. No LLM calls or dataset scans.
Run from the project root. Existing files are read, never modified.
"""
import argparse
import hashlib
import json
import shutil
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path)
    args = parser.parse_args()
    root = Path.cwd().resolve()
    if not (root / "aisoc").is_dir():
        raise SystemExit("Run from the ContextSOC project root containing aisoc/.")
    alert_id = "russellmitchell:suricata:16005"
    candidates = []
    if args.run_dir:
        candidates = [args.run_dir.resolve()]
    else:
        for folder in (root / "outputs/investigations").glob("qwen35_full_comparison_*"):
            try:
                run = load(folder / "run.json")
                if run.get("alert_id") == alert_id and run.get("model") == "qwen3.5:9b":
                    candidates.append(folder)
            except (OSError, ValueError):
                continue
    if len(candidates) != 1:
        print("Matching run folders:")
        for folder in candidates:
            print(folder)
        raise SystemExit("Expected one run. Re-run with --run-dir and the intended folder.")
    source = candidates[0].resolve()
    request = load(source / "request.json")
    messages = request.get("messages", [])
    users = [m for m in messages if m.get("role") == "user"]
    if len(users) != 1:
        raise SystemExit("Expected one user-context message; original files untouched.")
    context = json.loads(users[0]["content"])
    if context.get("alert_id") != alert_id:
        raise SystemExit("Selected run is not the intended alert.")
    out = root / "outputs/input_reviews" / ("input_review_" + uuid.uuid4().hex)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {"created_utc": datetime.now(timezone.utc).isoformat(),
        "selected_run": str(source), "alert_id": alert_id, "model": request.get("model"),
        "model_calls": 0, "copied": [], "missing": [], "skipped": [],
        "notes": ["Decoded JSON preserves values, not original whitespace.",
            "Exact request bytes are included separately.",
            "Related lookup/preparation folders are candidates, not automatically proven ancestors.",
            "Current code snapshots may differ from code used by historical runs.",
            "Raw response/thinking, secrets, evaluator labels, databases and model weights are not collected.",
            "This export does not establish that retrieval was complete or parsing correct."]}

    def write(name, value):
        (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def copy_file(path, destination):
        path = path.resolve()
        if not path.is_file():
            manifest["missing"].append(str(path))
            return
        # Only fixed filenames selected below; never recursively copy a tree.
        if path.stat().st_size > 25 * 1024 * 1024:
            manifest["skipped"].append({"path": str(path), "reason": "over 25 MiB"})
            return
        target = out / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        manifest["copied"].append({"source": str(path), "export": destination,
            "bytes": target.stat().st_size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()})

    files = ("request.json", "run.json", "references.json", "observations.json", "scope_table.json",
             "facts.md", "baseline_request.json", "source_request.json", "result_candidate.json",
             "validation.json", "failure.json")
    for name in files:
        copy_file(source / name, "selected_run/" + name)
    write("processed_context.json", context)
    write("response_schema.json", request.get("format"))
    write("request_settings.json", {k: v for k, v in request.items() if k not in ("messages", "format")})
    write("messages_decoded.json", [{**m, "content": json.loads(m["content"])}
        if m.get("role") == "user" else m for m in messages])
    for section, value in context.items():
        # Export only known top-level names as filenames.
        if section in {"evidence", "guidance", "observation_registry", "asset_context",
                       "alert_context", "retrieval_notes", "lookup_result", "omissions"}:
            write(section + ".json", value)
    readable = []
    for i, message in enumerate(messages):
        readable.extend([f"MESSAGE {i}: {message.get('role')}", "",
            json.dumps(context, indent=2, ensure_ascii=False) if message.get("role") == "user"
            else message.get("content", ""), ""])
    (out / "full_messages_readable.txt").write_text("\n".join(readable), encoding="utf-8")
    baseline = root / "outputs/investigations/dns_observations_assessment_16005_bc0a5c7b3fb741d6a7f47483cc650d14"
    for name in files:
        copy_file(baseline / name, "baseline_8b/" + name)
    for pattern, identity_file in (("dns_scope_16005_*", "request.json"), ("dns_lookup_16005_*", "lookup.json")):
        for folder in (root / "outputs/investigations").glob(pattern):
            try:
                identity = load(folder / identity_file)
                if identity_file == "request.json":
                    identity = json.loads(next(m["content"] for m in identity["messages"] if m["role"] == "user"))
                if identity.get("alert_id") != alert_id:
                    continue
            except (OSError, ValueError, KeyError, StopIteration):
                continue
            for name in ("request.json", "references.json", "preparation.json", "scope_table.json",
                         "lookup.json", "retrieved_records.json"):
                copy_file(folder / name, "related_artifacts/" + folder.name + "/" + name)
    code = ["run_dns_contract.py", "investigate_local_v3.py", "replay_qwen_schema_fix.py",
        "prepare_dns_scope_fix.py", "dns_evidence_lookup.py", "aisoc/normalise.py", "aisoc/assets.py",
        "aisoc/logindex/bundle.py", "aisoc/logindex/store.py", "aisoc/logindex/parsers.py",
        "aisoc/knowledge/investigation_context.py", "aisoc/knowledge/search.py",
        "data/knowledge/sources.yaml", "data/knowledge/sources.lock.json",
        "data/context/russellmitchell/assets.yaml"]
    for name in code:
        copy_file(root / name, "current_pipeline/" + name)
    write("manifest.json", manifest)
    archive = out.with_suffix(".zip")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(out.rglob("*")):
            if path.is_file():
                z.write(path, path.relative_to(out).as_posix())
    print("EXPORTED_NO_MODEL_CALL")
    print("Model:", request.get("model"))
    print("Evidence:", len(context.get("evidence", [])), "Guidance:", len(context.get("guidance", [])))
    print("Missing optional files:", len(manifest["missing"]), "Skipped:", len(manifest["skipped"]))
    print("Folder:", out)
    print("UPLOAD THIS ZIP:", archive)


if __name__ == "__main__":
    main()

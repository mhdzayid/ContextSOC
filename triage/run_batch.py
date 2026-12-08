"""Run one triage configuration over every alert in an agent-inputs file.

    python -m triage.run_batch --config configs\\sp_qwen3-8b.json
    python -m triage.run_batch --config configs\\sp_qwen3-8b.json --resume
    python -m triage.run_batch --config configs\\sp_qwen3-8b.json --limit 3
        (writes to run_name "smoke3_<run_name>", never to the full run)

AGENT-SAFE. Reads only: the agent-inputs JSONL (alert_id + normalised alert), the
log index, and the sanitised inventory. Never reads an answer key, ground truth,
labels or strata. Scoring is a separate, evaluator-side step (evaluation.score).

MODE single_pass
    One evidence bundle per alert (aisoc.logindex.bundle, unchanged), the exact
    system prompt, context layout and output schema of investigate_local_v3.py,
    one Ollama call. No guidance passages (RAG off), no tool loop, no review.

MODE challenge  (needs thesis_run: a finished single_pass run, same settings)
    Reuses the single-pass answers as the investigator's thesis, unchanged. For
    each proposed dismissal (activity benign) a reviewer in a fresh context
    (triage.challenge) sees the same evidence and the cited claims, not the
    investigator's reasoning. Dismiss iff both say benign; otherwise escalate.
    Escalations are not reviewed. The run therefore differs from its baseline
    only by the reviewer step.

WHAT IS DIFFERENT FROM investigate_local_v3.py, AND WHY
    * Any Ollama model. v3 pins a Qwen tokenizer and refuses a call when its
      count differs from Ollama's by > 128 tokens. Here the prompt is capped by
      characters (prompt_char_cap) and Ollama's own prompt_eval_count is
      recorded and checked after the call. A row whose prompt may have been
      truncated is flagged (status context_risk), never silently accepted.
    * Batch-safe. A call error, an invalid output or a schema violation is
      recorded as that row's status and the run continues. Every input row gets
      exactly one result row, so no alert silently drops out of the metrics.
      The scorer treats every non-ok row as "escalate" (the safe default).

OUTPUT  <out_root>/<run_name>/
    config.json          the config plus hashes of inputs, index meta, prompt source
    results.jsonl        one line per alert (appended and flushed as it goes)
    traces/<alert>.json  request messages, raw response, timings
    run_summary.json     written at the end

Exit 0 finished, 1 finished with failed rows, 2 usage error or refused.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK, EXIT_ROWS_FAILED, EXIT_USAGE = 0, 1, 2
RUNNER_VERSION = "run_batch_v1"
RETRY_SLEEP_S = 5

REQUIRED_KEYS = {"run_name", "scenario", "inputs", "index", "context_dir", "out_root",
                 "mode", "model", "think", "temperature", "seed", "num_ctx", "num_predict",
                 "prompt_char_cap", "ollama_url", "timeout_s"}
MODES = {"single_pass", "challenge"}
# Bundle-level caveats shown to the model (the evidence-related subset of the
# warnings that aisoc.knowledge.investigation_context attaches; the guidance
# warnings are dropped because no guidance is supplied in this mode).
LIMITATIONS = [
    "Shared identifiers and nearby timestamps do not prove one incident.",
    "Evidence comes from a bounded host/family/time search, not an exhaustive search.",
    "This input checks explicit evaluator field names, not every possible form of "
    "answer leakage or prompt injection.",
]
# Same trimming order as investigate_local_v3.prepare: least useful first.
TRIM_PRIORITY = {"related_alerts": 0, "same_account_other_hosts": 1, "related_events": 2,
                 "trigger_context": 4}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_name(alert_id: str) -> str:
    return alert_id.replace(":", "_")


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ config

def load_config(path: Path) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8-sig"))
    missing = sorted(REQUIRED_KEYS - set(cfg))
    if missing:
        raise ValueError(f"config missing keys: {missing}")
    if cfg["mode"] not in MODES:
        raise ValueError(f"mode {cfg['mode']!r} not in {sorted(MODES)}")
    if cfg["think"] not in (True, False, None):
        raise ValueError("think must be true, false or null (null: do not send the field)")
    if not str(cfg["run_name"]).replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise ValueError("run_name: letters, digits, - _ . only")
    if cfg["num_predict"] >= cfg["num_ctx"]:
        raise ValueError("num_predict must be smaller than num_ctx")
    if cfg["mode"] == "challenge" and not cfg.get("thesis_run"):
        raise ValueError("mode challenge needs thesis_run: a finished single_pass run "
                         "with the same model, prompt, inputs and settings")
    return cfg


def resolved(cfg: dict) -> dict:
    keys = ["inputs", "index", "context_dir", "out_root"] + (["thesis_run"]
                                                             if cfg.get("thesis_run") else [])
    return {**cfg, **{k: str(Path(cfg[k]).resolve()) for k in keys}}


def config_fingerprint(cfg: dict) -> str:
    """What must not change between a run and its resumption."""
    keep = {k: cfg[k] for k in sorted(cfg) if k not in ("out_root", "timeout_s", "ollama_url")}
    return sha256_bytes(json.dumps(keep, sort_keys=True).encode())


# ------------------------------------------------------------------ prompt

def load_prompt_source(root: Path):
    """Import the v3 prompt, schema and validator unchanged; record their hash."""
    src = root / "investigate_local_v3.py"
    if not src.is_file():
        raise FileNotFoundError(f"{src} not found: the single-pass prompt is taken from it")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import investigate_local_v3 as v3   # stdlib-only at import time
    return v3, sha256_file(src)


def build_context(v3, bundle: dict, char_cap: int) -> tuple[dict, dict, dict]:
    """investigate_local_v3.prepare's layout, without guidance or tokenizer.

    Returns (context, registry id -> entry, size info). Optional records are
    dropped in v3's priority order until system prompt + context fit char_cap.
    """
    v3.reject_answer_fields(bundle)
    aid = bundle["alert"]["alert_id"]
    context = {k: bundle[k] for k in ("alert_context", "asset_context", "retrieval_notes",
                                      "budget")}
    context.update(alert_id=aid, preview_limitations=LIMITATIONS,
                   trigger_status={k: v for k, v in bundle["trigger"].items() if k != "events"},
                   evidence=[], guidance=[], omissions=[])
    entries: list[tuple[dict, bool]] = []

    def add(record, origin, required=False):
        entry = {"id": "E" + str(len(entries) + 1).zfill(3), "origin": origin, "record": record}
        entries.append((entry, required))
        context["evidence"].append(entry)

    add(bundle["alert"], "input_alert", True)
    for item in bundle["trigger"]["events"]:
        add(item, "trigger", True)
    for section, field in (("trigger_context", "events"), ("related_events", "events"),
                           ("same_account_other_hosts", "events"),
                           ("related_alerts", "alerts")):
        for item in bundle[section][field]:
            add(item, section)

    def size() -> int:
        return len(v3.SYSTEM) + len(v3.compact(context))

    optional = sorted((e for e, req in entries if not req),
                      key=lambda e: (TRIM_PRIORITY[e["origin"]], -int(e["id"][1:])))
    for entry in optional:
        if size() <= char_cap:
            break
        context["evidence"].remove(entry)
        context["omissions"].append({"id": entry["id"], "origin": entry["origin"],
                                     "reason": "prompt_char_cap"})
    registry = {e["id"]: e for e in context["evidence"]}
    return context, registry, {"prompt_chars": size(), "fits_cap": size() <= char_cap,
                               "evidence_records": len(registry),
                               "omitted_records": len(context["omissions"])}


def make_request(v3, cfg: dict, context: dict, registry: dict) -> dict:
    req = {"model": cfg["model"], "stream": False, "keep_alive": "10m",
           "format": v3.schema(list(registry)),
           "messages": [{"role": "system", "content": v3.SYSTEM},
                        {"role": "user", "content": v3.compact(context)}],
           "options": {"num_ctx": cfg["num_ctx"], "num_predict": cfg["num_predict"],
                       "temperature": cfg["temperature"], "seed": cfg["seed"]}}
    if cfg["think"] is not None:
        req["think"] = cfg["think"]
    return req


# ------------------------------------------------------------------ model call

def call_ollama(url: str, request: dict, timeout_s: float) -> dict:
    body = json.dumps(request, ensure_ascii=True).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    # Direct local connection: never route prompts through an environment proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        return json.load(resp)


def assess(v3, cfg: dict, raw: dict, alert_id: str, registry: dict) -> dict:
    """Turn one raw response into a result row. Never raises."""
    out = {"status": "ok", "verdict": None, "activity": None, "detector_claim": None,
           "validation_error": None, "done_reason": raw.get("done_reason"),
           "prompt_tokens": raw.get("prompt_eval_count"),
           "output_tokens": raw.get("eval_count"),
           "model_reported": raw.get("model")}
    content = (raw.get("message") or {}).get("content") or ""
    try:
        result = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        out["status"] = "unparseable"
        out["validation_error"] = "content is not JSON"
        return out
    if isinstance(result, dict):
        out["verdict"] = result.get("verdict")
        for k in ("activity", "detector_claim"):
            v = result.get(k)
            out[k] = v.get("assessment") if isinstance(v, dict) else None
    try:
        v3.validate_result(result, alert_id, registry)
    except Exception as e:      # v3 raises ValueError/KeyError/TypeError on bad shapes
        out["status"] = "invalid_output"
        out["validation_error"] = f"{type(e).__name__}: {e}"
    if raw.get("done") is not True or raw.get("done_reason") != "stop":
        out["status"] = "length_limited"
    pt = raw.get("prompt_eval_count")
    if isinstance(pt, int) and pt > cfg["num_ctx"] - cfg["num_predict"]:
        out["status"] = "context_risk"     # Ollama may have truncated the prompt
    return out


# ------------------------------------------------------------------ challenge mode

THESIS_MUST_MATCH = ("model", "think", "temperature", "seed", "num_ctx", "num_predict",
                     "prompt_char_cap", "scenario")


def load_thesis(cfg: dict, prompt_sha: str, inputs_sha: str) -> tuple[dict, str]:
    """alert_id -> (result row, investigator answer or None, evidence context or None).

    Refuses a thesis run that differs in anything that shapes the investigator's
    answer, so the challenge run differs from its single-pass baseline ONLY by
    the reviewer step."""
    tdir = Path(cfg["thesis_run"])
    tcfg = json.loads((tdir / "config.json").read_text(encoding="utf-8"))
    problems = [k for k in THESIS_MUST_MATCH if tcfg.get(k) != cfg.get(k)]
    if tcfg.get("mode") != "single_pass":
        problems.append("mode")
    if tcfg.get("prompt_source_sha256") != prompt_sha:
        problems.append("prompt_source_sha256")
    if tcfg.get("inputs_sha256") != inputs_sha:
        problems.append("inputs_sha256")
    if problems:
        raise ValueError(f"thesis_run {tdir.name} differs in: {problems}")
    out = {}
    with open(tdir / "results.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            answer = ctx = None
            tp = tdir / "traces" / (safe_name(row["alert_id"]) + ".json")
            if tp.is_file():
                tr = json.loads(tp.read_text(encoding="utf-8"))
                try:
                    ctx = json.loads(tr["request"]["messages"][1]["content"])
                    answer = json.loads(tr["response"]["message"]["content"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    pass
            out[row["alert_id"]] = (row, answer, ctx)
    return out, sha256_file(tdir / "results.jsonl")


def one_alert_challenge(cfg, thesis: dict, aid: str, out: Path) -> dict:
    from . import challenge as ch
    row = {"alert_id": aid, "model": cfg["model"], "mode": "challenge", "status": None,
           "verdict": None, "activity": None, "detector_claim": None, "wall_s": None,
           "challenged": False}
    trace: dict = {"alert_id": aid, "challenger_version": ch.CHALLENGER_VERSION}
    t_row, answer, ctx = thesis.get(aid, (None, None, None))
    if t_row is None:
        row.update(status="thesis_missing")
        _trace(out, aid, trace, row)
        return row
    for k in ("kind", "trigger_status", "trigger_total", "related_events", "related_alerts",
              "evidence_records", "omitted_records"):
        row[k] = t_row.get(k)
    row.update(thesis_status=t_row["status"], thesis_activity=t_row.get("activity"),
               thesis_verdict=t_row.get("verdict"), thesis_wall_s=t_row.get("wall_s"),
               verdict=t_row.get("verdict"), activity=t_row.get("activity"),
               detector_claim=t_row.get("detector_claim"), wall_s=t_row.get("wall_s"))
    if t_row["status"] != "ok":
        row["status"] = "thesis_" + t_row["status"]     # scored as escalate
        _trace(out, aid, trace, row)
        return row
    if t_row.get("activity") != "benign":
        row["status"] = "ok"                             # escalation stands unreviewed
        _trace(out, aid, trace, row)
        return row
    if answer is None or ctx is None:
        row["status"] = "thesis_trace_unreadable"
        _trace(out, aid, trace, row)
        return row

    row["challenged"] = True
    ids = [e["id"] for e in ctx.get("evidence", [])]
    request = {"model": cfg.get("challenger_model") or cfg["model"], "stream": False,
               "keep_alive": "10m", "format": ch.schema(ids),
               "messages": ch.messages(ctx, answer),
               "options": {"num_ctx": cfg["num_ctx"], "num_predict": cfg["num_predict"],
                           "temperature": cfg["temperature"], "seed": cfg["seed"]}}
    if cfg["think"] is not None:
        request["think"] = cfg["think"]
    trace["request"] = request
    raw, err, t0 = None, None, time.perf_counter()
    for attempt in (1, 2):
        t0 = time.perf_counter()
        try:
            raw = call_ollama(cfg["ollama_url"], request, cfg["timeout_s"])
            break
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            err = f"{type(e).__name__}: {e}"
            time.sleep(RETRY_SLEEP_S)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            break
    c_wall = round(time.perf_counter() - t0, 2)
    row["challenger_wall_s"] = c_wall
    row["wall_s"] = round((t_row.get("wall_s") or 0) + c_wall, 2)
    if raw is None:
        row.update(status="challenger_call_error", validation_error=err)
        _trace(out, aid, trace, row)
        return row
    trace["response"] = raw
    row.update(challenger_prompt_tokens=raw.get("prompt_eval_count"),
               challenger_output_tokens=raw.get("eval_count"))
    status, rec, issues, verr = "ok", None, [], None
    try:
        result = json.loads((raw.get("message") or {}).get("content") or "")
        rec = result.get("recommended_activity") if isinstance(result, dict) else None
        issues = [i.get("check") for i in (result.get("issues") or [])
                  if isinstance(i, dict)] if isinstance(result, dict) else []
        ch.validate(result, aid, set(ids))
    except (json.JSONDecodeError, TypeError):
        status, verr = "unparseable", "content is not JSON"
    except (ValueError, KeyError, AttributeError) as e:
        status, verr = "invalid_output", f"{type(e).__name__}: {e}"
    if raw.get("done") is not True or raw.get("done_reason") != "stop":
        status = "length_limited"
    pt = raw.get("prompt_eval_count")
    if isinstance(pt, int) and pt > cfg["num_ctx"] - cfg["num_predict"]:
        status = "context_risk"
    row.update(challenger_activity=rec, challenger_issues=issues, validation_error=verr)
    if status != "ok":
        row["status"] = "challenger_" + status           # no second key: escalate
    elif rec == "benign":
        row["status"] = "ok"                              # two benign keys: dismiss
    else:
        row.update(status="ok", activity=rec,
                   verdict="malicious_true_positive" if rec == "malicious" else "inconclusive")
    _trace(out, aid, trace, row)
    return row


# ------------------------------------------------------------------ main loop

def run(cfg: dict, resume: bool, limit: int | None, allow_test_set: bool,
        root: Path) -> int:
    from aisoc.logindex import bundle as bmod
    from aisoc.logindex.build import load_inventory
    from aisoc.logindex.store import LogStore

    cfg = resolved(cfg)
    inputs, index = Path(cfg["inputs"]), Path(cfg["index"])
    assets = Path(cfg["context_dir"]) / cfg["scenario"] / "assets.yaml"
    for p in (inputs, index, assets):
        if not p.is_file():
            print(f"ERROR: not found: {p}")
            return EXIT_USAGE
    man = inputs.with_name(inputs.name.replace(".agent_inputs.jsonl", ".manifest.json"))
    role = None
    if man.is_file():
        role = json.loads(man.read_text(encoding="utf-8")).get("role")
    if role == "test" and not allow_test_set:
        print(f"REFUSED: {inputs.name} is a held-out TEST set (manifest role 'test'). "
              "Run it once, after prompts and code are frozen, with --allow-test-set.")
        return EXIT_USAGE

    v3, prompt_sha = load_prompt_source(root)
    rows = bmod.read_inputs(inputs)
    if limit:
        rows = rows[:limit]
    out = Path(cfg["out_root"]) / cfg["run_name"]
    fp = config_fingerprint(cfg)
    done: set[str] = set()
    if out.exists():
        if not resume:
            print(f"REFUSED: {out} exists. Use --resume to continue it, or a new run_name.")
            return EXIT_USAGE
        old = json.loads((out / "config.json").read_text(encoding="utf-8"))
        if old.get("config_fingerprint") != fp or old.get("prompt_source_sha256") != prompt_sha:
            print("REFUSED: config or prompt source changed since this run started; "
                  "use a new run_name.")
            return EXIT_USAGE
        with open(out / "results.jsonl", encoding="utf-8") as fh:
            done = {json.loads(l)["alert_id"] for l in fh if l.strip()}
    elif resume:
        print(f"ERROR: --resume given but {out} does not exist")
        return EXIT_USAGE

    with LogStore(index) as store:
        inv_sha = sha256_file(assets)
        if inv_sha != store.meta.get("inventory_sha256"):
            print("ERROR: assets.yaml differs from the inventory the index was built with.")
            return EXIT_USAGE
        errs = bmod.check_against_index(rows, store, cfg["scenario"])
        if errs:
            print("ERROR: inputs do not match the indexed alerts:\n   " + "\n   ".join(errs))
            return EXIT_USAGE
        inv, ip2host = load_inventory(assets)

        thesis, thesis_sha = {}, None
        if cfg["mode"] == "challenge":
            try:
                thesis, thesis_sha = load_thesis(cfg, prompt_sha, sha256_file(inputs))
            except (ValueError, FileNotFoundError, json.JSONDecodeError) as e:
                print(f"REFUSED: {e}")
                return EXIT_USAGE
            if done:
                old = json.loads((out / "config.json").read_text(encoding="utf-8"))
                if old.get("thesis_results_sha256") != thesis_sha:
                    print("REFUSED: the thesis run changed since this run started.")
                    return EXIT_USAGE

        if not out.exists():
            (out / "traces").mkdir(parents=True)
            meta = {**cfg, "runner_version": RUNNER_VERSION, "config_fingerprint": fp,
                    "prompt_source": "investigate_local_v3.py (SYSTEM, schema, validate_result)",
                    "prompt_source_sha256": prompt_sha,
                    "inputs_sha256": sha256_file(inputs), "inputs_role": role,
                    "index_built_at": store.meta.get("built_at"),
                    "inventory_sha256": inv_sha, "bundle_version": bmod.BUNDLE_VERSION,
                    "started_utc": now_utc(), "guidance": "off",
                    "thesis_results_sha256": thesis_sha}
            if cfg["mode"] == "challenge":
                from . import challenge as ch
                meta["challenger_version"] = ch.CHALLENGER_VERSION
                meta["challenger_prompt_sha256"] = sha256_bytes(ch.SYSTEM.encode())
            (out / "config.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

        todo = [r for r in rows if r["alert_id"] not in done]
        print(f"run      : {out}\nmodel    : {cfg['model']}  think={cfg['think']}  "
              f"temp={cfg['temperature']}  seed={cfg['seed']}  num_ctx={cfg['num_ctx']}\n"
              f"alerts   : {len(rows)} in inputs, {len(done)} already done, {len(todo)} to run")
        t_run = time.perf_counter()
        with open(out / "results.jsonl", "a", encoding="utf-8", newline="\n") as res:
            for i, r in enumerate(todo, 1):
                if cfg["mode"] == "challenge":
                    row = one_alert_challenge(cfg, thesis, r["alert_id"], out)
                else:
                    row = one_alert(v3, cfg, store, inv, ip2host, bmod, r, out)
                res.write(json.dumps(row, ensure_ascii=True) + "\n")
                res.flush()
                el = time.perf_counter() - t_run
                eta = el / i * (len(todo) - i)
                print(f"[{i:>3}/{len(todo)}] {r['alert_id']:<34} {row['status']:<15} "
                      f"{str(row['verdict']):<24} {row['wall_s'] or 0:>6.1f}s  "
                      f"eta {eta/60:5.1f} min", flush=True)

    with open(out / "results.jsonl", encoding="utf-8") as fh:
        allrows = [json.loads(l) for l in fh if l.strip()]
    statuses: dict[str, int] = {}
    for x in allrows:
        statuses[x["status"]] = statuses.get(x["status"], 0) + 1
    walls = sorted(x["wall_s"] for x in allrows if x.get("wall_s"))
    summary = {"finished_utc": now_utc(), "rows": len(allrows), "inputs": len(rows),
               "status_counts": statuses,
               "wall_s_total": round(sum(walls), 1),
               "wall_s_median": walls[len(walls) // 2] if walls else None}
    (out / "run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nstatus counts: {statuses}\nresults: {out / 'results.jsonl'}")
    print("Score it with:  python -m evaluation.score --run " + str(out))
    return EXIT_OK if statuses.get("ok", 0) == len(allrows) else EXIT_ROWS_FAILED


def one_alert(v3, cfg, store, inv, ip2host, bmod, r, out: Path) -> dict:
    aid = r["alert_id"]
    row = {"alert_id": aid, "model": cfg["model"], "mode": cfg["mode"], "status": None,
           "verdict": None, "activity": None, "detector_claim": None, "wall_s": None}
    trace: dict = {"alert_id": aid}
    try:
        t0 = time.perf_counter()
        b = bmod.build_bundle(store, inv, ip2host, store.alert(aid))
        row["bundle_s"] = round(time.perf_counter() - t0, 3)
        row.update(kind=b["alert_context"]["kind"], trigger_status=b["trigger"]["status"],
                   trigger_total=b["trigger"]["total"],
                   related_events=len(b["related_events"]["events"]),
                   related_alerts=len(b["related_alerts"]["alerts"]),
                   bundle_budget=b["budget"]["status"])
        context, registry, sizes = build_context(v3, b, cfg["prompt_char_cap"])
        row.update(sizes)
        request = make_request(v3, cfg, context, registry)
        trace["request"] = request
    except Exception as e:
        row.update(status="prepare_error", validation_error=f"{type(e).__name__}: {e}")
        _trace(out, aid, trace, row)
        return row
    raw, err = None, None
    for attempt in (1, 2):           # one retry for transient connection problems only
        t0 = time.perf_counter()
        try:
            raw = call_ollama(cfg["ollama_url"], request, cfg["timeout_s"])
            break
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            err = f"{type(e).__name__}: {e}"
            time.sleep(RETRY_SLEEP_S)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            break
    row["wall_s"] = round(time.perf_counter() - t0, 2)
    if raw is None:
        row.update(status="call_error", validation_error=err)
        _trace(out, aid, trace, row)
        return row
    row.update(assess(v3, cfg, raw, aid, registry))
    trace["response"] = raw
    _trace(out, aid, trace, row)
    return row


def _trace(out: Path, aid: str, trace: dict, row: dict) -> None:
    trace["result_row"] = row
    (out / "traces" / (safe_name(aid) + ".json")).write_text(
        json.dumps(trace, ensure_ascii=True, indent=1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--limit", type=int, help="first N alerts only (smoke test)")
    ap.add_argument("--allow-test-set", action="store_true")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as e:
        print(f"ERROR: {e}")
        return EXIT_USAGE
    if a.limit:     # a partial run must never be mistaken for the full one
        cfg["run_name"] = f"smoke{a.limit}_{cfg['run_name']}"
    return run(cfg, a.resume, a.limit, a.allow_test_set, Path.cwd())


if __name__ == "__main__":
    sys.exit(main())

# ContextSOC document preparation and retrieval — corrected package v2

This package finishes document preparation and implements local document retrieval. It does not train a model, run the SOC LLM, or change ground truth, evaluation sets, or the defender-log index.

## What it does

1. Check the exact source-file hashes and extract selected guidance passages.
2. Validate the supplied ATT&CK v19.2 STIX bundle, retain all active technique descriptions, and keep an ID lookup including inactive techniques.
3. Split the prepared text into overlapping, tokenizer-measured passages; embed with a pinned MiniLM model on CPU.
4. Store keyword search in SQLite FTS5 and normalised vectors in a NumPy file. This small corpus does not need a separate vector-database server.
5. Search by keyword, embedding similarity, or both. Hybrid search combines the two ranked lists with reciprocal-rank fusion. It is ranking, not an attack-confidence score.
6. Return citations, exact source hashes, applicability, and guidance text. Default triage search excludes response-only passages.

There are two separate retrieval systems: your existing SQLite index retrieves **what happened in the defender logs**; this package retrieves **external explanations and investigation guidance**. Neither document similarity nor an ATT&CK match proves that an attack happened.

## Copy into the existing project

Extract this ZIP. Copy the contents of its `ContextSOC` folder into:

`.`

Replace matching files **only from this package**. It contains `aisoc/knowledge/`, three knowledge-test files, `data/knowledge/sources.yaml`, source pins, retrieval checks, this README, and requirements. It does not replace `aisoc/logindex/`, `groundtruth/`, your root requirements, data, or evaluation outputs. Keep a copy of your earlier knowledge files if needed.

Existing `aisoc/__init__.py` and `tests/__init__.py` from ContextSOC should remain. The ZIP does not replace them.

## Put your existing sources in one folder

Create `data\knowledge\sources`. Use these exact destination names (rename copies, not your only originals):

| Your downloaded file | Destination filename |
|---|---|
| `IRM-3-UnixLinuxIntrusionDetection(1).pdf` | `IRM-3-UnixLinuxIntrusionDetection.pdf` |
| `IRM-5-MaliciousNetworkBehaviour(1).pdf` | `IRM-5-MaliciousNetworkBehaviour.pdf` |
| `IRM-11-InformationLeakage(1).pdf` | `IRM-11-InformationLeakage.pdf` |
| `CSI-DETECT-AND-PREVENT-WEB-SHELL-MALWARE-20200422.pdf` | `NSA-ASD-CSI-Web-Shell-Malware-20200422.pdf` |
| Saved Red Hat “7.6. Understanding Audit Log Files” HTML | `RedHat-RHEL7-Understanding-Audit-Log-Files.html` |
| `persistence_webserver_suspicious_child_execution.md` | `Elastic-persistence_webserver_suspicious_child_execution.md` |
| `enterprise-attack-19.2.json` | `enterprise-attack-19.2.json` |

`techniques.csv` is not an input: the STIX JSON preserves relationships, versions, revocation status and citations that the CSV lacks. Do not download a changing `master` copy to replace the pinned bundle.

All command-line relative paths resolve from the **current working directory**. The `file:` entries inside `sources.yaml` resolve from that manifest's directory. No machine-specific paths are embedded in the Python code.

## Windows PowerShell: exact run order

Run one command at a time. After each Python command, `$LASTEXITCODE` should be `0`; stop if it is not. Read any warning rather than treating an existing output file as proof of success.

### 1. Enter the project and install the document dependencies

This uses a separate environment to avoid changing the environment already running your log pipeline. Python 3.12 is suitable; the actual sandbox verification used 3.12.14 on Linux, not Windows.

```powershell
cd "."
python --version
python -m venv .venv-knowledge
.\.venv-knowledge\Scripts\python.exe -m pip install --upgrade pip
.\.venv-knowledge\Scripts\python.exe -m pip install torch==2.14.1 --index-url https://download.pytorch.org/whl/cpu
.\.venv-knowledge\Scripts\python.exe -m pip install -r requirements-knowledge.txt
.\.venv-knowledge\Scripts\python.exe -m pip check
New-Item -ItemType Directory -Force "data\knowledge\sources"
```

The embedding model runs on CPU; this leaves GPU memory available for the later SOC LLM. Dependencies and the first model download require internet. A Hugging Face account/token is not required. An unauthenticated-download or Windows symlink-cache warning is not by itself a build failure; a traceback or non-zero exit code is.

### 2. Run the package tests

```powershell
.\.venv-knowledge\Scripts\python.exe -m unittest discover -s tests -t . -p "test_knowledge*.py" -v
$LASTEXITCODE
```

These tests run without downloading a model. Retrieval mechanism tests use a deterministic test encoder, not MiniLM; the real-model integration run below is separate. Expect the test count documented in `verification/RESULTS.md`, ending `OK`.

### 3. Prepare guidance from the six source documents

After copying the seven inputs into the folder above:

```powershell
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.extract
$LASTEXITCODE
```

The included manifest and lock identify the exact files reviewed. No initial `--pin` is needed for these supplied sources. A different file must fail the hash check; do not replace the hash just to make it pass. Investigate the version difference first.

Outputs in `data\knowledge\build\guidance`:

- `chunks.jsonl`: selected passages with citations, purpose, applicability, flags, and source hashes.
- `review.md`: readable passages and qualifications. Read this before connecting retrieval to the LLM.
- `extract_report.json`: per-source counts, deliberate removals, source/output hashes, and status.

Expected for the supplied pinned sources: 65 prepared passages from 6 documents. One retained passage is flagged for an inline live-host command; its applicability explicitly says this is a follow-up request, not a check performed on the archived data. Structural validation passing is not a statement that every recommendation applies to this archived dataset.

### 4. Prepare ATT&CK

```powershell
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.mitre --stix "data\knowledge\sources\enterprise-attack-19.2.json"
$LASTEXITCODE
```

Outputs in `data\knowledge\build\mitre`:

- `mitre_techniques.jsonl`: 697 active technique records from 858 technique objects; 149 revoked and 12 other deprecated objects excluded from retrieval.
- `mitre_lookup.json`: status lookup including inactive IDs.
- `mitre_report.json`: collection/version, counts, input/output hashes and validation.

Seven citation entries in the active records lack a resolved external reference. They remain explicitly unresolved; no source URL is invented. Active technique existence checks are not evidence that a technique occurred.

### 5. Build the searchable document index

```powershell
.\.venv-knowledge\Scripts\python.exe -u -m aisoc.knowledge.index --model-cache "data\knowledge\model_cache"
$LASTEXITCODE
```

First run downloads `sentence-transformers/all-MiniLM-L6-v2` at commit `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`. Future runs can add `--offline` with the same cache. The model is used as supplied, not fine-tuned.

Outputs in `data\knowledge\index`:

- `knowledge.sqlite`: text, metadata and FTS5 keyword index.
- `vectors.npy`: 384-dimensional normalised vectors, one per indexed chunk.
- `chunks_review.md`: embedding-sized guidance chunks with actual token counts.
- `index_manifest.json`: model revision, source-build hashes, output hashes, versions and coverage checks.

Expected: 762 prepared records (65 guidance + 697 techniques) become 1,209 embedding chunks (83 guidance + 1,126 technique chunks). The measured maximum is 236 model tokens including titles and special tokens, under the configured limit of 240. All prepared-text character spans are covered. This check applies after deliberate document curation; it does not claim every page of every source was retained.

Do not equate 240 embedding tokens with the later LLM context budget. They belong to different models.

### 6. Try a guidance search

```powershell
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.search --model-cache "data\knowledge\model_cache" --offline --scope guidance --query "Which Linux audit field preserves the original login identity after su switches the user?" --out "outputs\knowledge_search_audit.json"
$LASTEXITCODE
```

Check the returned Red Hat passages, citations and applicability. `text` is the matched embedding chunk; `context_text` returns its full prepared guidance passage so a split does not hide a qualification. Use `context_text`, applicability and citations together in later integration. MITRE results use `context_scope: technique_chunk` and expose whether the parent description has more parts; consult the prepared technique record when the chunk is insufficient.

Examples of other searches:

```powershell
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.search --model-cache "data\knowledge\model_cache" --offline --scope mitre --platform Linux --query "An attacker installs a server-side script on a web server to maintain remote access and execute commands."
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.search --model-cache "data\knowledge\model_cache" --offline --scope guidance --purpose response --query "What should an incident report include?"
```

Queries longer than 240 model tokens fail explicitly. Later alert integration should construct a short query from the alert and evidence, not paste the whole evidence bundle into this search box.

### 7. Run the fixed retrieval probes

```powershell
.\.venv-knowledge\Scripts\python.exe -m aisoc.knowledge.check_retrieval --model-cache "data\knowledge\model_cache" --offline
$LASTEXITCODE
```

Writes `outputs\knowledge_retrieval_checks.json`. It runs the same 16 probes in keyword-only, semantic-only and hybrid modes: 8 guidance questions, 4 exact-ID navigation queries and 4 ID-free behaviour queries. The file reports each category separately. An exact-ID query deliberately promotes that ID in all modes and is not a semantic-quality test.

`COMPLETED` means the probes ran, not that all searches succeeded. Inspect `hit_at_5`, `by_category` and individual misses. This is a development smoke check using expected source/term matches, not a blinded relevance study, held-out Harrison evaluation, or SOC classification score.

## Re-runs and failure behaviour

- Builders refuse an existing output directory unless `--replace` is explicit. Prefer a new `--out-dir` for comparisons.
- Validated builds publish from staging. With `--replace`, a failed preparation/build preserves the previous complete output. Installation rollback is tested. A successful replacement removes the temporary backup: make a separate backup if you want permanent version history.
- Do not run concurrent builders/readers against an output directory being replaced. Two directory renames are not a claim of uninterrupted atomic visibility on Windows.
- Search and probe reports refuse existing filenames. Use another `--out` filename.
- Malformed inputs, missing sections, empty corpora, changed hashes, unsupported index versions and critical reconciliation failures return non-zero. Deliberately excluded source content is recorded in extraction statistics rather than silently treated as indexed.
- A hash identifies exact bytes; it is not a guarantee that the contents are accurate or trustworthy.

## Source boundaries and known limitations

- IRM documents provide general investigation/response advice; there are no fabricated company procedures or prior incidents here.
- NSA supplies web-shell investigation concepts and benign alternatives. Setup instructions and query syntax are selectively excluded.
- Red Hat explains audit fields, not whether a particular user's action was authorised.
- Elastic notes describe an Elastic Linux process rule, not the meaning of a Wazuh/Suricata/AMiner detector. The unsupported blanket child-process statement and missing Osquery macros are removed.
- ATT&CK provides behaviour descriptions and valid IDs, not live IOC reputation or proof of occurrence.
- Source dates, product/platform limits and applicability remain visible. Live commands in guidance are follow-up suggestions; nothing is executed against hosts.
- PDFs are cited to selected page ranges, sometimes spanning several pages, not exact lines. MITRE citations identify objects and versions. Do not invent finer source precision.
- Semantic search can return text for an unanswerable question. No calibrated relevance threshold or automatic abstention has been established. The later investigator must handle insufficient evidence.
- Scores and hit rates here do not measure TP/FP accuracy. No SOC LLM, bounded follow-up investigation, report generation or UI is implemented by this package.
- CPU embedding startup is paid when a new search process starts. A later application should reuse one `KnowledgeSearch` instance, not load the model per alert.
- Generated data, original documents and model weights are intentionally absent from this ZIP. Licence fields retain uncertainty where the exact document notice has not been verified; do not publish those documents or derived corpora on GitHub based solely on these metadata strings. Code and a reproducible setup are separate from source redistribution.

## Folder map

| Path | Purpose |
|---|---|
| `aisoc/knowledge/common.py` | Staged publication and hashes |
| `aisoc/knowledge/extract.py` | Source validation, selection, cleanup and review |
| `aisoc/knowledge/mitre.py` | STIX validation, active records and ID lookup |
| `aisoc/knowledge/embedding.py` | Pinned model, real tokenizer limits and spans |
| `aisoc/knowledge/index.py` | FTS5/vector index construction |
| `aisoc/knowledge/search.py` | Filtered keyword/semantic/hybrid retrieval |
| `aisoc/knowledge/check_retrieval.py` | Fixed development probes |
| `data/knowledge/sources.yaml`, `sources.lock.json` | Source selections and exact byte pins |
| `data/knowledge/retrieval_checks.json` | Frozen probe definitions |
| `tests/test_knowledge*.py` | Preparation, regression and retrieval tests |
| `verification/` | Actual sandbox results and limitations |

Next integration after your local checks: combine a bounded defender-log evidence bundle with relevant document passages and send both, with distinct provenance, to the LLM. Keep evaluator-only answers outside that path.

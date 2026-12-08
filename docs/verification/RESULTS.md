# Actual verification — 25 October 2026

These are executed sandbox results, not expected output. Runtime: Linux, Python 3.12.14. Windows and the user's local machine were not executed here.

## Corpus and index

- Guidance: **65 prepared passages from 6 source documents**, after the selections and exclusions in sources.yaml. Per-source passage counts: IRM3 11; IRM5 8; IRM11 13; NSA 17; Red Hat 12; Elastic 4. One of the 65 has an inline-command flag; applicability limits it to a follow-up request.
- ATT&CK: **697 active records from 858 technique objects** within the 26,086-object supplied STIX bundle. Excluded from retrieval: 149 revoked and 12 other deprecated techniques. Seven external-citation entries remain unresolved and marked; they are not fabricated links.
- Embedding: **762 prepared records -> 1,209 indexed chunks** (83 guidance, 1,126 technique), with all prepared-text character spans covered. Maximum actual model input was **236 of the configured 240 tokens**, including titles and special tokens. This does not claim every original source page was kept.
- Model: all-MiniLM-L6-v2, revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`, CPU. Vector shape: 1,209 x 384; finite, unit-normalised, row-count reconciled.
- Index artifacts together: **10,938,184 bytes**, excluding original sources, prepared files, dependencies and model cache. SQLite: 8,970,240 bytes; vector file: 1,857,152 bytes. Sizes depend on versions/metadata.
- Final cached-model build: **40.284 seconds**, including model loading, splitting, encoding and publication on this sandbox. Not a laptop estimate.

## Tests and retrieval checks

**32 of 32 package tests passed**, none skipped, Python 3.12.14. `pip check` found no broken requirements in the sandbox environment. Tests include changed-input rejection, invalid/empty input refusal, failed-build preservation, rollback, technical-text preservation, cross-page handling, response separation, search-input handling, tokenizer limits and source provenance. Retrieval unit tests use a deterministic fake encoder; the real-model results below are separate.

The 16 query definitions were written before their first execution and were not changed after seeing results. Each ran in 3 modes; denominators below are queries per mode, not distinct alerts.

| Probe category | Keyword hit@5 | Semantic hit@5 | Hybrid hit@5 |
|---|---:|---:|---:|
| Guidance questions | 8/8 | 8/8 | 8/8 |
| ID-free behaviour questions | 4/4 | 4/4 | 4/4 |
| Exact-ID navigation | 4/4 | 4/4 | 4/4 |

The navigation path deliberately promotes an explicitly requested technique ID in every mode. Do not treat those four cases as evidence of embedding quality. Expected-hit checks use source/technique and selected terms, not exhaustive human relevance judgments. I also read the matched guidance passages: they covered the expected field meanings, benign alternatives, network pivots, encrypted-transfer limitations and reporting guidance.

**These results do not demonstrate that embeddings improve retrieval:** keyword search also passed every probe. They do not measure TP/FP decisions, analyst workload, false-positive reduction, production relevance, or held-out performance.

For the **16 hybrid queries**, measured median query time after model/index loading was **0.1228 seconds**, maximum **0.1786 seconds**. Startup and model download are excluded. Reuse one search object in the future application.

## Provenance and limitations

No alert labels, answer keys, evaluator explanations or Harrison data were inputs to this document build or its probes. Prepared and indexed files are hash-linked. Exported hits keep source hashes, citations, applicability and, where available, redistribution flags. Guidance includes full prepared-passage context to avoid losing a qualifier when splitting for embedding. MITRE still returns bounded chunks; partial-parent flags must be respected when interpreting a description.

No automatic abstention threshold or relevance confidence is calibrated. There is no SOC LLM integration yet. A document can be relevant without supplying sufficient evidence to decide an alert. No company policy or past incident was invented.

The shipped code is ready for **local installation and retrieval verification**. It is not a claim of a finished end-to-end SOC prototype. Runtime reports on Windows may have different paths, hashes, timing and floating-point ranking ties; exact input source hashes must still match.

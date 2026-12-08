# Corrections included

| Issue | Effect | Correction and remaining limit |
|---|---|---|
| Previous builders wrote into existing output before validation completed | Failed builds could destroy a usable corpus | Staging, explicit --replace, rollback. Concurrent readers/builders during replacement remain unsupported. |
| Empty inputs could pass | Empty knowledge reported as ready | Non-empty valid manifest/STIX, collection and technique validation. |
| MITRE checksum only recorded | A different bundle could be silently substituted | Expected source checksum and version enforced. |
| 170-word embedding text limit | Description endings lost | Full prepared technique text retained, then actual-tokenizer chunking with coverage assertions. |
| Broad bracket removal | Technical expressions lost | Remove citation markers narrowly; retain /proc/[pid] and character classes. |
| Page boundaries split sentences | Qualifying statements could be separated | Merge selected page text before paragraph chunking; cite conservative selected page ranges. |
| Review omitted applicability | Human review differed from eventual context | Applicability, purpose and flags shown. Search exports carry them and source provenance. |
| Setup/unsafe response text and unsupported blanket child-process claim retained | Guidance could mislead archived-log interpretation | Source-specific selections exclude setup sections, physical power-off paragraphs and that blanket claim; inline live checks remain explicitly follow-up requests. |
| Inactive MITRE parent edges accepted | Invalid hierarchy possible | Require active parent relationships. Actual supplied counts unaffected. |
| Search results could lose source pins/redistribution metadata | Exported snippets harder to trace | Source hash, citation, licence/restrictions where supplied, index-manifest hash retained. |
| Exact-ID checks could look like semantic quality | Inflated interpretation of test results | Report navigation separately; add ID-free queries before first probe execution. |

No changes were made to extraction of AIT logs, their normalization, ground truth, event sampling, or the log index. Licensing strings retain unresolved source-specific limitations; original documents and generated corpora are not included for redistribution.

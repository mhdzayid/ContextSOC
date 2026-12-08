> Historical experiment notes, kept as written. The run scripts now live in `scripts/` (run them from the repository root, e.g. `.\scripts\run_phase3.ps1`).

# Phase 3: pre-registered held-out test on harrison

New files: `PREREGISTRATION.md` (what will be measured and how, written before the
test), `PREREGISTRATION.json` (sha256 of the 19 files that shape a result),
`evaluation\prereg.py` (the check), `configs\test_*.json`, `run_phase3.ps1`,
`tests\test_phase1.py` (22 tests).

## Order

```
python -m evaluation.prereg --check
python -m aisoc.logindex.build --scenario harrison
powershell -ExecutionPolicy Bypass -File .\run_phase3.ps1 -WithQwen
```

1. The check must pass before anything else. If it fails, a file differs from the
   registered version: send me the list rather than editing anything.
2. Build the harrison index (the plan you ran looks right: 439 files, 7.6 GB, 26
   hosts, simulation logs and binaries rejected). Expect roughly 13 GB on disk.
3. The test itself, once. Without `-WithQwen` it runs gemma only (about 25 minutes);
   with it, add about 40 minutes. Interrupting is safe; re-running resumes.

## Optional, recommended before step 3

Committing the registration before the test gives it a timestamp nobody can argue
with later:

```
git init
Add-Content .gitignore "data/`noutputs/`nreports/`n.venv*/`n*.sqlite`n*.bak`n*.zip`n*.partial`n__pycache__/"
git add -A
git commit -m "Pre-register harrison held-out test"
```

Check `git status` before committing: only code, configs, READMEs and the
registration should be staged, no data.

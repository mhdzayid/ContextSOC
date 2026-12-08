# Data licence

The code in this repository is MIT-licensed (see LICENSE). The **data-derived files** are
not: everything under `outputs/evalset/` and `results/` (alert records, log excerpts,
answer keys, scores, per-alert decisions and traces) is derived from:

* **AIT Log Data Set V2.0 (AIT-LDSv2)**, AIT Austrian Institute of Technology and Vienna
  University of Technology, https://zenodo.org/records/5789064, licensed
  **CC BY-NC-SA 4.0**; and
* **AIT Alert Data Set (AIT-ADS)**, AIT Austrian Institute of Technology,
  https://zenodo.org/records/8263181, licensed **CC BY 4.0**.

These derived files are distributed under **Creative Commons Attribution-NonCommercial-
ShareAlike 4.0 International** (https://creativecommons.org/licenses/by-nc-sa/4.0/), with
attribution to the dataset authors above. Changes made: alerts normalised and
de-duplicated, sampled into evaluation sets, labelled by matching to the publishers' log
labels, and processed by the triage system. No raw dataset archives are included.

Please cite: M. Landauer et al., *Maintainable Log Datasets for Evaluation of Intrusion
Detection Systems*, IEEE TDSC 20(4), 2023; and M. Landauer, F. Skopik, M. Wurzenberger,
*Introducing a New Alert Data Set for Multi-Step Attack Analysis*, CSET 2024.

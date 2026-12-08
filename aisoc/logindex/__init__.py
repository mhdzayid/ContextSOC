"""Defender-log index and evidence bundles. AGENT-SAFE.

Reads only data/ait_lds/<scenario>/gather/<host>/logs/** for hosts listed in
the sanitised asset inventory, plus the AIT-ADS alert files. Never reads
labels/, rules/, dataset.yaml, the raw servers.yaml or any ground truth, and
must never import the evaluator package (enforced by tests).
"""

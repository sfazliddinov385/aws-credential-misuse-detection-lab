"""CredWatch detection engineering toolkit."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "detections/thresholds.yml").is_file():
    ROOT = Path(__file__).resolve().parent / "_assets"

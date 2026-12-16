"""Read-only dataset presence and schema integrity checker for ThreatFusion AI ML modules."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent

EMAIL_RAW = PROJECT_ROOT / "email_phishing_detection" / "datasets" / "raw"
EMAIL_PROC = PROJECT_ROOT / "email_phishing_detection" / "datasets" / "processed"
URL_RAW = PROJECT_ROOT / "malicious_url_detection" / "datasets" / "raw"

CICIDS_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]


def _read_csv_header(path: Path) -> List[str]:
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        row = next(reader, [])
    return [col.strip() for col in row]


def _resolve_nids_raw_dir() -> Path:
    for cand in (
        PROJECT_ROOT / "network_intrusion_detection" / "datasets" / "raw",
        PROJECT_ROOT / "network_intrusion_detection" / "datasets" / "MachineLearningCVE",
        PROJECT_ROOT / "MachineLearningCVE",
    ):
        if cand.exists() and any(cand.glob("*.csv")):
            return cand
    return PROJECT_ROOT / "network_intrusion_detection" / "datasets" / "raw"


def check_csv_file(path: Path, required_cols: List[str]) -> Dict[str, object]:
    if not path.exists():
        return {"present": False, "path": str(path), "missing_columns": required_cols}
    headers = _read_csv_header(path)
    missing = [c for c in required_cols if c not in headers]
    return {
        "present": True,
        "valid_schema": len(missing) == 0,
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "column_count": len(headers),
        "missing_columns": missing,
    }


def main() -> int:
    nids_dir = _resolve_nids_raw_dir()
    report = {
        "email": {
            "Nazario.csv": check_csv_file(EMAIL_RAW / "Nazario.csv", ["subject", "body", "label"]),
            "Enron.csv": check_csv_file(EMAIL_RAW / "Enron.csv", ["subject", "body", "label"]),
            "email_dataset.csv": check_csv_file(EMAIL_PROC / "email_dataset.csv", ["text", "label", "group_key"]),
        },
        "url": {
            "URL dataset.csv": check_csv_file(URL_RAW / "URL dataset.csv", ["url", "type"]),
            "PhiUSIIL_Phishing_URL_Dataset.csv": check_csv_file(URL_RAW / "PhiUSIIL_Phishing_URL_Dataset.csv", ["URL", "label"]),
        },
        "network": {
            fname: check_csv_file(nids_dir / fname, ["Destination Port", "Flow Duration", "Label"])
            for fname in CICIDS_FILES
        },
    }
    print(json.dumps(report, indent=2))
    all_ok = all(
        entry.get("present") and entry.get("valid_schema")
        for mod in report.values()
        for entry in mod.values()
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())


import csv
import hashlib
import json
from pathlib import Path, PureWindowsPath
from datetime import datetime
from collections import Counter

BASE_DIR = Path(__file__).resolve().parent
EVIDENCE = BASE_DIR / "evidence"
WORKING = BASE_DIR / "working_copy"
REPORTS = BASE_DIR / "reports"
TESTS = BASE_DIR / "tests"


# Generate SHA-256 hash
def calculate_hash(path):
    sha = hashlib.sha256()

    with open(path, "rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            sha.update(block)

    return sha.hexdigest().upper()


# Load recorded original hashes
def load_baseline():
    with open(
        REPORTS / "original_hashes.csv",
        encoding="utf-8-sig"
    ) as file:
        return {
            PureWindowsPath(row["Path"]).name: row["Hash"].upper()
            for row in csv.DictReader(file)
        }


# Verify evidence integrity
def verify_evidence(baseline, directory):
    results = []

    for name, expected in baseline.items():
        path = directory / name
        actual = calculate_hash(path) if path.is_file() else None

        if actual is None:
            status = "MISSING"
        elif actual == expected:
            status = "VERIFIED"
        else:
            status = "MODIFIED"

        results.append({
            "file": name,
            "expected_hash": expected,
            "actual_hash": actual,
            "status": status
        })

    return results


# Generate forensic timeline
def build_timeline():
    events = []

    for path in sorted(WORKING.glob("*.log")):
        for line in path.read_text(encoding="ascii").splitlines():
            parts = [part.strip() for part in line.split("|")]

            if len(parts) != 3:
                raise ValueError(f"Invalid log entry: {path.name}")

            timestamp = datetime.strptime(
                parts[0], "%Y-%m-%d %H:%M:%S"
            )

            events.append({
                "timestamp": timestamp.isoformat(sep=" "),
                "event": parts[1],
                "target": parts[2],
                "source": path.name
            })

    return sorted(events, key=lambda event: event["timestamp"])


# Complete forensic analysis
def analyze_case():
    baseline = load_baseline()

    original = verify_evidence(baseline, EVIDENCE)
    working = verify_evidence(baseline, WORKING)

    if not all(
        item["status"] == "VERIFIED"
        for item in original + working
    ) or not baseline:
        raise ValueError("Evidence integrity verification failed")

    timeline = build_timeline()
    counts = Counter(event["event"] for event in timeline)

    test_file = TESTS / "tampered_document.txt"

    tampering = "NOT TESTED"

    if test_file.is_file():
        tampering = (
            "DETECTED"
            if calculate_hash(test_file) != baseline["document.txt"]
            else "NOT DETECTED"
        )

    return {
        "case_id": "DF-2026-001",
        "examiner": "Shailesh Ghangare",
        "evidence_count": len(original),
        "original_integrity": original,
        "working_integrity": working,
        "total_events": len(timeline),
        "event_counts": dict(counts),
        "tampering_test": tampering,
        "timeline": timeline,
        "scope": "Synthetic training evidence only"
    }


if __name__ == "__main__":
    report = analyze_case()

    print("=" * 60)
    print("DIGITAL FORENSICS INVESTIGATION ENGINE")
    print("=" * 60)

    print("Case ID:", report["case_id"])
    print("Examiner:", report["examiner"])
    print("Total Evidence:", report["evidence_count"])

    for item in report["original_integrity"]:
        print(item["file"], "-", item["status"])

    print("-" * 60)
    print("Total Events:", report["total_events"])

    for event, count in report["event_counts"].items():
        print(event, ":", count)

    print("Tampering Test:", report["tampering_test"])

    with open(
        REPORTS / "forensic_analysis.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("=" * 60)
    print("Forensic Analysis Complete")
    print("Report saved: forensic_analysis.json")

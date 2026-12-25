
import csv
import shutil
from pathlib import Path
from analyzer import calculate_hash

BASE = Path(__file__).resolve().parent

baseline = BASE / "fixtures" / "original_hashes.csv"
reports = BASE / "reports"
working = BASE / "working_copy"

with baseline.open(encoding="utf-8-sig") as file:
    entries = list(csv.DictReader(file))

if not entries:
    raise ValueError("Empty evidence baseline")

for entry in entries:
    source = BASE / entry["Path"]

    if calculate_hash(source) != entry["Hash"].upper():
        raise ValueError(f"Evidence hash mismatch: {source.name}")

reports.mkdir(exist_ok=True)
working.mkdir(exist_ok=True)

destination = reports / "original_hashes.csv"

if not destination.exists():
    shutil.copyfile(baseline, destination)

for entry in entries:
    source = BASE / entry["Path"]
    target = working / source.name

    if not target.exists():
        shutil.copyfile(source, target)

    if calculate_hash(target) != entry["Hash"].upper():
        raise ValueError(f"Working copy mismatch: {target.name}")

print("Digital Forensics Lab Setup Complete")
print("Evidence Verified:", len(entries))
print("Original evidence preserved.")

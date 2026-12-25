# Digital Forensics & Evidence Investigation Lab

## Overview
<img width="1896" height="862" alt="Screenshot 2026-12-25 121027" src="https://github.com/user-attachments/assets/ee61da45-6b38-47d9-bce2-3543bd4e4cce" />
A cybersecurity portfolio project demonstrating digital evidence
verification, forensic timeline analysis, controlled tampering
detection and deleted file recovery using synthetic training data.

## Features

- SHA-256 evidence integrity verification
- Original evidence and working copy comparison
- Controlled tampering detection
- File metadata investigation
- Forensic timeline reconstruction
- Chain of custody training register
- Python forensic analysis engine
- Interactive Streamlit dashboard
- CSV and JSON report export
- Deleted file recovery using The Sleuth Kit
- Automated unit testing

## Investigation Results

| Metric | Result |
|---|---|
| Evidence files analyzed | 3 |
| Verified evidence files | 3 |
| Forensic timeline events | 7 |
| Successful login events | 2 |
| Failed login events | 2 |
| Controlled tampering test | Detected |
| Synthetic disk image | 32 MB FAT16 |
| Recovered deleted file | 84 bytes |
| Recovery integrity | Exact content match |
| Python unit tests | 10/10 passed |

## Tools and Technologies

- Python
- PowerShell
- Streamlit
- Pandas
- Altair
- Kali Linux
- The Sleuth Kit (fls and icat)
- VMware Workstation
- Git and GitHub

## Installation

```bash
python -m pip install -r requirements.txt
python setup_lab.py
python analyzer.py
python tests/test_analyzer.py
```

## Launch Dashboard

```bash
python -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8505
```

## Deleted File Recovery

A separate controlled experiment was performed in Kali Linux using
a 32 MB FAT16 disk image.

A synthetic 84-byte document was deleted, identified using fls,
and recovered using icat. The recovered content matched the
original file exactly, including its SHA-256 hash.

The post-deletion disk image remained unchanged during analysis.

The recovery experiment is documented separately and is not
automatically executed by the Python dashboard.

## Limitations

This project uses synthetic evidence only.

Hash matches establish content consistency against a recorded
baseline, not legal authenticity or complete chain of custody.

The recovered file represents one controlled recovery experiment,
not a general recovery success rate.

The portable setup recreates working copies and the hash baseline.
Historical metadata and custody reports remain local.

Autopsy integration is a future enhancement and was not tested.

## Author

Shailesh Ghangare

Aspiring SOC Analyst | Cybersecurity Portfolio

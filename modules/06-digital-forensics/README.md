# Module 6: Digital Forensics Engine

> **C-based memory imager with Python forensic timeline analyzer — court-ready evidence collection**

## Components

| Component | Language | Role |
|-----------|----------|------|
| `c-imager/` | C | Memory and disk imaging with SHA-256 hashing |
| `python-analyzer/` | Python | Forensic timeline analysis and report generation |

## Features

- **Memory imaging**: Full RAM capture with SHA-256 chain of custody
- **Disk imaging**: Bit-for-bit disk cloning with verification
- **Timeline analysis**: Super timeline generation from multiple sources
- **Artifact extraction**: Registry, event logs, browser history, prefetch
- **MITRE ATT&CK mapping**: T1003 (Credential Dumping), T1070 (Indicator Removal)
- **Court-ready reports**: Chain of custody, hash verification, analyst notes

## Quick Start

```bash
# C imager (requires admin)
cd c-imager
make
sudo ./imager --output /data/evidence/memory.bin

# Python analyzer
cd python-analyzer
pip install -r requirements.txt
python -m src.analyzer --input /data/evidence --output report.html
```

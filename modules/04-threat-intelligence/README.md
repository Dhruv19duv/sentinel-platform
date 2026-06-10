# Module 4: Threat Intelligence Feed

> **Automated IOC collection from global threat intelligence feeds with STIX/TAXII 2.1 support**

## Components

| Component | Language | Role |
|-----------|----------|------|
| `nodejs-feeds/` | Node.js | STIX/TAXII feed collector, AlienVault OTX, Abuse.ch |
| `python-darkweb/` | Python | Darkweb monitoring and credential leak detection |

## Features

- **Multi-feed collection**: AlienVault OTX, Abuse.ch ThreatFox, custom STIX feeds
- **STIX/TAXII 2.1**: Industry standard threat intelligence format
- **IOC types**: IPs, domains, URLs, hashes (SHA256, MD5), email addresses
- **Traffic Light Protocol (TLP)**: White, Green, Amber, Red classifications
- **Darkweb monitoring**: Telegram channel monitoring for credential leaks
- **Configurable polling**: Adjustable collection intervals (default: 60min)

## Quick Start

```bash
# Node.js feed collector
cd nodejs-feeds
npm install
npm start

# Python darkweb monitor
cd python-darkweb
pip install -r requirements.txt
python -m src.monitor --channels "channel1,channel2"
```

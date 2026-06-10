# SENTINEL Platform Architecture

## 🔭 System Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         CLIENT LAYER                                │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────────┐   │
│  │ Web      │  │ Mobile   │  │ CLI      │  │ Third-Party       │   │
│  │ Dashboard│  │ App      │  │ Terminal │  │ SIEM Integration  │   │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────────┬──────────┘   │
│       │              │              │                 │              │
├───────┴──────────────┴──────────────┴─────────────────┴─────────────┤
│                        API GATEWAY LAYER                            │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  FastAPI + Kong API Gateway                                  │   │
│  │  • Rate Limiting • Auth (JWT/OAuth2) • RBAC • Audit Logging  │   │
│  │  • WebSocket for real-time • gRPC for inter-service          │   │
│  └──────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│                        SERVICE LAYER                                │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ │
│  │Network   │ │SIEM + AI │ │Vulnerab. │ │Threat    │ │SOAR      │ │
│  │Threat    │ │Log Intel │ │Scanner   │ │Intel     │ │Incident  │ │
│  │Detection │ │          │ │          │ │Feed      │ │Response  │ │
│  ├──────────┤ ├──────────┤ ├──────────┤ ├──────────┤ ├──────────┤ │
│  │Rust/C++  │ │Go/Java   │ │Rust      │ │Python/   │ │Go/Python │ │
│  │Python    │ │Python    │ │Python    │ │Node.js   │ │Ansible   │ │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └─────┬────┘ │
│                                                     ┌──────┴──────┐│
│                                                     │Digital      ││
│                                                     │Forensics    ││
│                                                     │C/Python     ││
│                                                     └─────────────┘│
├─────────────────────────────────────────────────────────────────────┤
│                      MESSAGING LAYER                                │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  Apache Kafka • NATS • gRPC Streams                          │   │
│  │  Topics: network.events, siem.logs, alerts, ioc, playbooks   │   │
│  └──────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│                      DATA LAYER                                     │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ │
│  │Elastic   │ │Postgres  │ │Redis     │ │MinIO S3  │ │Neo4j     │ │
│  │search    │ │(Auth,    │ │(Cache,   │ │(PCAP,    │ │(Threat   │ │
│  │(Logs,    │ │Config,   │ │Session,  │ │Artifacts)│ │Graph)    │ │
│  │Events)   │ │Users)    │ │Queue)    │ │          │ │          │ │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────┘ │
├─────────────────────────────────────────────────────────────────────┤
│                    COMPLIANCE & REPORTING LAYER                     │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  ISO 27001 • SOC 2 • PCI-DSS • GDPR • IT Act 2000           │   │
│  │  Auto-generate compliance reports with evidence collection   │   │
│  └──────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

## 📡 Data Flow Architecture

### 1. Network Threat Detection Pipeline
```
Raw Packets (pcap) → pcap/DPDK → Rust Sniffer → Flow Aggregator
    → Feature Extraction (Python) → ML Anomaly Detection
    → MITRE ATT&CK Mapper → Alert Generator → Kafka (alerts topic)
```

### 2. SIEM AI Log Intelligence Pipeline
```
Log Sources (Syslog/JSON/CEF) → Go Ingestor → Normalizer
    → Kafka (siem.logs) → Java Stream Processor → ML Triage
    → Elasticsearch Index → SIEM Query API → Dashboard
```

### 3. Vulnerability Scanner Pipeline
```
Scan Request → Rust TCP/UDP Scanner → Service Fingerprinter
    → CVE Matcher → CVSS Risk Scorer → Remediation Tracker
    → Report Generator → Dashboard
```

### 4. Threat Intelligence Pipeline
```
IOC Sources (AlienVault/ThreatFox/CVE) → Node.js Collector
    → STIX/TAXII Parser → Python Enricher → Threat Graph (Neo4j)
    → Global Blocklist → All Modules
```

### 5. SOAR Playbook Pipeline
```
Alert Trigger → Go Orchestrator → Playbook Matcher
    → Python Executor → Ansible Runner → Action Log
    → Incident Ticket → Dashboard Notification
```

### 6. Digital Forensics Pipeline
```
Evidence Collection (C imager) → Disk/Memory Acquisition
    → Volatility Analysis (Python) → Timeline Generator
    → IOCs Extraction → Court-Ready Report → Chain of Custody
```

## 🎯 MITRE ATT&CK Coverage

SENTINEL maps all detections to MITRE ATT&CK v15:

| Tactic | Coverage | Module |
|--------|----------|--------|
| Reconnaissance (TA0043) | 85% | Vuln Scanner + Threat Intel |
| Resource Development (TA0042) | 70% | Threat Intel |
| Initial Access (TA0001) | 90% | Network Detection |
| Execution (TA0002) | 80% | Network Detection + SIEM |
| Persistence (TA0003) | 75% | SIEM + Forensics |
| Privilege Escalation (TA0004) | 70% | SIEM + Forensics |
| Defense Evasion (TA0005) | 85% | All modules |
| Credential Access (TA0006) | 80% | SIEM + Forensics |
| Discovery (TA0007) | 75% | Network Detection + SIEM |
| Lateral Movement (TA0008) | 85% | Network Detection |
| Collection (TA0009) | 80% | All modules |
| Command & Control (TA0011) | 90% | Network Detection + Threat Intel |
| Exfiltration (TA0010) | 85% | Network Detection + Forensics |
| Impact (TA0040) | 80% | SIEM + SOAR |

## ⚡ Performance Targets

| Metric | Target | Module |
|--------|--------|--------|
| Packet capture throughput | 100 Gbps | Rust Sniffer (AF_XDP/DPDK) |
| SIEM event ingestion | 10M+ EPS | Go Ingestor + Kafka |
| ML detection latency | < 50ms | Python ONNX Runtime |
| Vulnerability scan speed | 10K hosts/min | Rust Scanner |
| Alert to response | < 5s | SOAR Playbook Engine |
| Dashboard refresh | Real-time (< 100ms) | WebSocket + React |
| Threat intel enrichment | < 1s per IOC | Node.js + Python |
| Forensic image processing | 1 GB/min | C Imager + Volatility |

## 🔐 Security Controls

- **Zero Trust Architecture** — All inter-service communication authenticated via mTLS
- **RBAC with 4 tiers**: Viewer → Analyst → Administrator → Super Admin
- **Immutable Audit Logs** — All actions logged to write-once-read-many (WORM) storage
- **Data Encryption** — AES-256-GCM at rest, TLS 1.3 in transit, E2EE for sensitive playbooks
- **Air-Gapped Deployment** — Support for completely offline environments (defence/classified)
- **HSM Integration** — Hardware Security Module for key management
- **Data Residency** — Region-specific data storage for data-localisation compliance (India, EU, US)

## 🏭 Deployment Models

| Model | Description | Market |
|-------|-------------|--------|
| **SENTINEL Cloud** | SaaS multi-tenant | SMB, Mid-market |
| **SENTINEL Enterprise** | Self-hosted on-prem | Banks, Government, Defence |
| **SENTINEL Air-Gap** | No internet access | Classified, Defence PSUs |
| **SENTINEL Hybrid** | Cloud + on-prem edge | Large enterprises, CSOCs |

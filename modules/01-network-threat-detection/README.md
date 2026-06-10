# SENTINEL — Module 1: Network Threat Detection

> Real-time network packet sniffing, analysis, and threat detection engine.
> Built with Python 3.11, Scapy, FastAPI, scikit-learn, and PostgreSQL.

---

## 🚀 Quick Start (Demo Mode — No Root Required)

Perfect for interviews and demos. Generates realistic synthetic traffic.

```bash
# 1. Install dependencies
cd sentinel/modules/01-network-threat-detection
pip install -r requirements.txt

# 2. Start the engine (demo mode is default)
python run.py

# 3. Open the API
# http://localhost:8000/health
# http://localhost:8000/docs (Swagger UI)
# http://localhost:8000/api/v1/network/dashboard
```

## 🎯 Live Capture Mode (Requires Admin/Root)

Captures real network packets from your network interface.

```bash
# Windows (Run as Administrator)
python run.py --live

# Linux/Mac (sudo)
sudo python run.py --live
```

## 📡 API Endpoints

Once running, explore the full API at `http://localhost:8000/docs` (Swagger UI).

| Endpoint | Description |
|---|---|
| `GET /health` | System health check |
| `GET /api/v1/network/stats` | Sniffer & detection statistics |
| `GET /api/v1/network/packets` | Recent packets (paginated) |
| `GET /api/v1/network/alerts` | Threat alerts (filterable by severity/status) |
| `GET /api/v1/network/dashboard` | Dashboard metrics |
| `GET /api/v1/network/config` | Current configuration |
| `PUT /api/v1/network/config` | Update detection parameters |
| `WS /ws` | Real-time event stream (WebSocket) |

## 🎮 Demoing in Interviews

### 15-Minute Demo Script

```bash
# Terminal 1: Start the engine
python run.py --demo --pps 100

# Terminal 2: Watch alerts stream in real-time
watch -n 1 "curl -s http://localhost:8000/api/v1/network/alerts?severity=high | python -m json.tool"

# Terminal 3: Open Swagger UI in browser
# http://localhost:8000/docs
```

### What to Show Interviewers

1. **Live packet stream** — `GET /api/v1/network/packets` shows real packets
2. **Threat detection** — Port scans, DDoS, malware C2 being detected automatically
3. **ML anomaly detection** — The Isolation Forest model trains on normal traffic, then flags anomalies
4. **Dashboard metrics** — `GET /api/v1/network/dashboard` shows packets/sec, alerts, attack types
5. **WebSocket** — Connect to `ws://localhost:8000/ws` for real-time push events
6. **MITRE ATT&CK** — Alerts include technique IDs (T1046, T1498, T1048, T1571)

### Key Talking Points

- "We use Scapy for packet capture and convert raw bytes into structured 20-feature vectors"
- "Dual detection: signature-based rules for known attacks (port scans, DDoS) + Isolation Forest ML for anomalies"
- "Real-time architecture: packets → feature extraction → detection → WebSocket → dashboard in milliseconds"
- "MITRE ATT&CK mapped: every alert includes the corresponding technique ID"
- "Rate-limited alerting to prevent alert fatigue"
- "Thread-safe design: sniffer runs in its own thread, API in async event loop"

## 🏗️ Architecture

```
┌─────────────┐    ┌────────────────┐    ┌────────────────┐    ┌──────────┐
│  Packet      │    │  Feature       │    │  Signature     │    │          │
│  Source      │───▶│  Extractor     │───▶│  Detector      │───▶│  FastAPI  │
│  (Scapy/Demo)│    │  (20 features) │    │  (Rules)       │    │  Server   │
└─────────────┘    └────────────────┘    └────────────────┘    │  +        │
                           │                                    │ WebSocket │
                           ▼                                    │          │
                    ┌────────────────┐    ┌────────────────┐    └──────────┘
                    │  Anomaly       │    │  ML Model      │          │
                    │  Detector      │───▶│  (Isolation    │          │
                    │  (Heuristic)   │    │   Forest)      │          │
                    └────────────────┘    └────────────────┘          ▼
                                                              ┌──────────┐
                                                              │ Dashboard│
                                                              │ (React)  │
                                                              └──────────┘
```

## ⚙️ Configuration

All settings can be overridden via environment variables:

```bash
# Packet capture
export SNIFFER_INTERFACE=eth0
export SNIFFER_BPF_FILTER="ip or arp"
export SNIFFER_BUFFER_SIZE=5000

# Detection thresholds
export DETECTOR_PORT_SCAN_THRESHOLD=50
export DETECTOR_DDOS_THRESHOLD=1000
export DETECTOR_ANOMALY_THRESHOLD=0.7

# Demo mode
export DEMO_PPS=100
export DEMO_ATTACK_PROB=0.05

# API
export API_PORT=8000
export CORS_ORIGINS=http://localhost:3000

# Database (optional)
export DB_HOST=localhost
export DB_PORT=5432
export DB_NAME=sentinel
```

## 🧪 Running Tests

```bash
# Syntax check
python -m py_compile run.py

# Full demo test (30 seconds)
python run.py --demo --pps 100 --train 5

# Wait for training to complete, then check for alerts
curl -s http://localhost:8000/api/v1/network/alerts | python -m json.tool
```

## 📁 Project Structure

```
01-network-threat-detection/
├── __init__.py              # Package init
├── config.py                # Centralized configuration
├── requirements.txt         # Python dependencies
├── run.py                   # Entry point
├── README.md                # This file
├── sniffer/
│   ├── packet_sniffer.py    # Scapy real-time packet capture
│   └── feature_extractor.py # 20-dim feature vector extraction
├── detector/
│   ├── signature_detector.py # Rule-based threat detection
│   └── anomaly_detector.py   # Isolation Forest ML detection
├── api/
│   ├── models.py            # Pydantic request/response models
│   └── routes.py            # FastAPI REST + WebSocket endpoints
├── database/
│   ├── schema.py            # SQLAlchemy ORM models
│   └── connection.py        # Async PostgreSQL connection manager
└── demo/
    └── demo_runner.py       # Synthetic traffic generator
```

## 🛡️ Detection Capabilities

| Attack Type | Detection Method | MITRE ATT&CK |
|---|---|---|
| Port Scanning | Signature (rule-based) | T1046 |
| SYN Flood | Signature (rule-based) | T1498 |
| DDoS Attack | Signature (rule-based) | T1498 |
| Data Exfiltration | Signature (rule-based) | T1048 |
| Suspicious Port | Signature (rule-based) | T1571 |
| Malware C2 | Anomaly (ML + heuristic) | T1071 |
| Unknown Threats | Anomaly (Isolation Forest) | — |

## 📊 Tech Stack

| Component | Technology | Why |
|---|---|---|
| Packet Capture | Scapy | Most popular Python packet manipulation library |
| REST API | FastAPI | Async, auto-docs, production-ready |
| ML Detection | scikit-learn (Isolation Forest) | Industry standard for anomaly detection |
| Database | PostgreSQL + SQLAlchemy | Robust, scalable, async support |
| Frontend | React + Tailwind (in web/) | Modern, responsive dashboard |

## 🤝 Interview Tips

- **"Why Python + Scapy?"** — Rapid prototyping for security tools, Scapy is the industry standard for packet manipulation in Python
- **"Why not just use Snort/Suricata?"** — Those are fixed rule engines; SENTINEL adds ML-based anomaly detection that adapts to network baselines
- **"How do you handle scale?"** — Thread-safe packet buffer, async API, configurable batch sizes, connection pooling for PostgreSQL
- **"What about false positives?"** — Rate-limited alerting, configurable thresholds, confidence scoring, dual detection (signature + ML)

# Module 2: SIEM + AI Log Intelligence

> **10M+ EPS log processing with ML-powered triage and anomaly detection**

## Components

| Component | Language | Role |
|-----------|----------|------|
| `go-ingestor/` | Go | High-throughput log ingestion (HTTP, Syslog) with Kafka output |
| `java-analytics/` | Java | Kafka Streams correlation engine (windowed aggregation) |
| `python-ml/` | Python | ML-based log anomaly detection with 12+ MITRE ATT&CK patterns |

## Key Features

- **10M+ EPS ingestion** via Go's goroutine-based architecture
- **Real-time correlation** using Kafka Streams windowed joins
- **ML anomaly detection** with TF-IDF encoding + Isolation Forest
- **53 correlation rules** mapped to MITRE ATT&CK (T1078, T1110, T1059, T1505, etc.)
- **ES|QL query support** for log exploration

## Quick Start

```bash
# Python ML engine
cd python-ml
pip install -r requirements.txt
python -m src.detector --train logs/sample_logs.jsonl

# Go ingestor
cd go-ingestor
go run cmd/main.go --port 8100

# Java analytics
cd java-analytics
mvn compile exec:java -Dexec.mainClass="com.sentinel.siem.StreamProcessor"
```

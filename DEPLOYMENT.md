# SENTINEL Platform — Deployment Guide

> Deploy all 6 security modules across Docker Compose, Kubernetes, and production environments

## Table of Contents
1. [Quick Start (Docker Compose)](#1-quick-start-docker-compose)
2. [Local Development](#2-local-development)
3. [Kubernetes Deployment (Helm)](#3-kubernetes-deployment-helm)
4. [Production Deployment (Terraform)](#4-production-deployment-terraform)
5. [Module-Specific Setup](#5-module-specific-setup)
6. [Monitoring & Logging](#6-monitoring--logging)
7. [Troubleshooting](#7-troubleshooting)

---

## 1. Quick Start (Docker Compose)

### Prerequisites
- Docker Engine 24+ & Docker Compose v2
- 8GB+ RAM, 4+ CPU cores

### Start the Full Stack
```bash
cd sentinel
docker compose -f deploy/docker-compose.yml up -d
```

This starts all 6 modules + infrastructure:
| Service | Port | Description |
|---------|------|-------------|
| `api-gateway` | 8000 | Central FastAPI backend |
| `frontend` | 3000 | React dashboard |
| `siem-ingestor` | 8100 | Go SIEM log ingestor |
| `soar-orchestrator` | 8200 | Go SOAR incident engine |
| `threat-intel` | 8080 | Node.js IOC feed collector |
| `forensics-analyzer` | - | Python forensic analysis |
| `postgres` | 5432 | Main database |
| `redis` | 6379 | Cache & pub/sub |
| `elasticsearch` | 9200 | Log storage & search |
| `kafka` | 9092 | Event streaming |
| `prometheus` | 9090 | Metrics collection |
| `grafana` | 3001 | Dashboard visualizations |

### Verify Everything is Running
```bash
# Health check
curl http://localhost:8000/health

# Module 1: Network Detection
curl http://localhost:8000/api/v1/network/stats

# Module 2: SIEM
curl -X POST http://localhost:8000/api/v1/siem/ingest \
  -H "Content-Type: application/json" \
  -d '[{"source":"test","source_type":"syslog","message":"Test event","severity":"info"}]'

# Module 3: Vulnerability Scanner
curl -X POST http://localhost:8000/api/v1/vuln/scan \
  -H "Content-Type: application/json" \
  -d '["10.0.0.1","10.0.0.2"]'

# Module 4: Threat Intelligence
curl http://localhost:8000/api/v1/threat/iocs

# Module 5: SOAR
curl http://localhost:8000/api/v1/soar/incidents

# Module 6: Forensics
curl -X POST http://localhost:8000/api/v1/forensics/cases \
  -H "Content-Type: application/json" \
  -d '{"title":"Test Case","description":"Investigation","severity":"high"}'

# Frontend
open http://localhost:3000
```

---

## 2. Local Development

### Backend (API Gateway)
```bash
cd sentinel/web/backend
pip install -r requirements.txt
python src/main.py
# API at http://localhost:8000
```

### Frontend (React Dashboard)
```bash
cd sentinel/web/frontend
npm install
npm run dev
# Dashboard at http://localhost:3000
```

### Module 1: Network Threat Detection
```bash
cd sentinel/modules/01-network-threat-detection
pip install -r requirements.txt

# Demo mode (no root needed)
python run.py --demo --pps 100

# Live capture (root/admin)
sudo python run.py --live
```

### Module 2: SIEM AI Log Intelligence
```bash
# Python ML engine
cd modules/02-siem-ai-log-intelligence/python-ml
pip install -r requirements.txt
python -m src.detector --train logs/sample_logs.jsonl

# Go ingestor
cd go-ingestor
go run cmd/main.go --port 8100

# Java Kafka processor
cd java-analytics
mvn compile exec:java -Dexec.mainClass="com.sentinel.siem.StreamProcessor"
```

### Module 3: Vulnerability Scanner
```bash
# Rust scanner
cd modules/03-vulnerability-scanner/rust-scanner
cargo run -- --target 10.0.0.1 --ports 1-1024 --concurrency 200

# Python CVE reporter
cd python-reporter
pip install -r requirements.txt
python -m src.reporter --scan results.json --output report.html
```

### Module 4: Threat Intelligence
```bash
# Node.js feed collector
cd modules/04-threat-intelligence/nodejs-feeds
npm install
npm start

# Python darkweb monitor
cd python-darkweb
pip install -r requirements.txt
python -m src.monitor sample_leak.txt "company.com"
```

### Module 5: SOAR Incident Response
```bash
# Go orchestrator
cd modules/05-soar-incident-response/go-orchestrator
go run cmd/main.go --port 8200

# Python playbooks
cd python-playbooks
pip install -r requirements.txt
python -m src.playbooks --list

# Ansible playbooks
cd ansible-playbooks
ansible-playbook playbooks/block_ip.yml -e "target_ip=45.33.32.156"
```

### Module 6: Digital Forensics
```bash
# C imager (requires admin)
cd modules/06-digital-forensics/c-imager
make
sudo ./imager --output /data/evidence/memory.bin

# Python forensic analyzer
cd python-analyzer
pip install -r requirements.txt
python -m src.analyzer --input /data/evidence --output report.html
```

---

## 3. Kubernetes Deployment (Helm)

### Prerequisites
- Kubernetes 1.27+
- Helm 3.12+
- Ingress controller (nginx-ingress recommended)

### Deploy to Kind/Minikube (Local Dev)
```bash
# Deploy to local Kind cluster
make deploy-kind

# Or deploy to Minikube
make deploy-minikube

# Or manually using deploy script:
bash deploy/scripts/deploy-local.sh kind deploy
```

### Helm Chart (Coming Soon)
The Helm chart skeleton is at `deploy/helm/sentinel/`. Full chart with all 6 module deployments, PostgreSQL, Elasticsearch, and Kafka is in progress.

```bash
# Preview the chart (once populated)
helm lint deploy/helm/sentinel
helm template sentinel-test deploy/helm/sentinel --namespace sentinel-system
```

### Check Status
```bash
kubectl get pods -n sentinel-system -w
kubectl get svc -n sentinel-system
kubectl logs -n sentinel-system -l app=api-gateway
```

### Quick Local Cluster (Kind)
```bash
make deploy-kind
# Or manually:
bash deploy/scripts/deploy-local.sh kind deploy
```

### Minikube
```bash
make deploy-minikube
# Or:
bash deploy/scripts/deploy-local.sh minikube deploy
```

---

## 4. Production Deployment (Terraform)

### AWS Deployment
```bash
cd deploy/terraform

# Initialize
terraform init

# Plan (review resources)
terraform plan -var-file=environments/prod.tfvars

# Apply
terraform apply -var-file=environments/prod.tfvars

# Destroy (when needed)
terraform destroy -var-file=environments/prod.tfvars
```

This provisions:
- **EKS**: Managed Kubernetes cluster (3-10 nodes)
- **RDS**: PostgreSQL database (Multi-AZ)
- **ElastiCache**: Redis cluster
- **MSK**: Managed Kafka streaming
- **S3**: Evidence & artifact storage
- **ALB**: Application load balancer
- **Route53**: DNS management

---

## 5. Module-Specific Setup

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `API_HOST` | `0.0.0.0` | API bind address |
| `API_PORT` | `8000` | API server port |
| `DB_HOST` | `localhost` | PostgreSQL host |
| `DEMO_PPS` | `50` | Demo mode packets/sec |
| `DETECTOR_PORT_SCAN_THRESHOLD` | `50` | Port scan detection threshold |
| `DETECTOR_ANOMALY_THRESHOLD` | `0.7` | ML anomaly score threshold |
| `KAFKA_BROKERS` | `localhost:9092` | Kafka broker addresses |
| `STIX_FEED_URLS` | AlienVault, Abuse.ch | Threat intel feed URLs |
| `POLL_INTERVAL_MINUTES` | `60` | Feed poll interval |
| `PORT` (Go modules) | `8100`/`8200` | Module service port |

### Database Setup
```bash
# Run migrations
alembic -c database/migrations/alembic.ini upgrade head

# Seed sample data
python database/seeds/seed_data.py
```

---

## 6. Monitoring & Logging

### Prometheus Metrics
All modules expose metrics at `/metrics`:
- `sentinel_packets_total` — Packets captured
- `sentinel_alerts_total{alert_type}` — Alert counts
- `sentinel_events_ingested` — SIEM events ingested
- `sentinel_scans_completed` — Vulnerability scans
- `sentinel_iocs_collected` — Threat intel IOCs
- `sentinel_incidents_created` — SOAR incidents
- `sentinel_forensic_cases` — Forensic cases

### Grafana Dashboards
Pre-built dashboards available at `deploy/grafana/dashboards/`:
- `sentinel-overview.json` — Platform-wide overview
- `sentinel-network.json` — Network detection metrics
- `sentinel-siem.json` — SIEM pipeline performance
- `sentinel-threats.json` — Threat intelligence stats

### Logging
- All modules: stdout/stderr (JSON format in production)
- Centralized: Filebeat → Elasticsearch → Kibana
- Retention: 30 days (default), configurable via `LOG_RETENTION_DAYS`

---

## 7. Troubleshooting

### Common Issues

**Docker Compose fails to start**
```bash
# Check logs
docker compose logs api-gateway
docker compose logs postgres

# Rebuild
docker compose build --no-cache
docker compose up -d
```

**Frontend shows blank page**
```bash
# Check TypeScript errors
cd web/frontend
npx tsc --noEmit

# Clear node_modules and rebuild
rm -rf node_modules dist
npm install && npm run build
```

**Module tests fail**
```bash
# Run tests for specific module
cd modules/02-siem-ai-log-intelligence/python-ml
python -m pytest tests/ -v --tb=long

# Verify Python syntax
python -m py_compile src/detector.py
```

**Port conflicts**
```bash
# Find used ports
netstat -ano | findstr ":8000"
netstat -ano | findstr ":3000"

# Change ports via env variables
export API_PORT=8001
export REACT_PORT=3001
```

### Getting Help
- **Issues**: Open an issue in the project repository
- **Docs**: See `docs/` directory for detailed documentation

---

> **Architecture Note**: All 6 modules communicate through the central API Gateway. Each module has its own microservice with independent scaling, deployment, and health checks. The frontend connects exclusively to the API Gateway, never directly to individual modules.

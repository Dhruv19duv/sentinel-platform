# Changelog

All notable changes to the SENTINEL platform are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

---

## [1.0.0] — 2026-06-10

### Added

#### Core Modules
- **Module 1 — Network Threat Detection**: Rust packet sniffer (pcap-based), C++ IDS engine (DPDK-capable), Python ML anomaly detector (Isolation Forest + LOF ensemble)
- **Module 2 — SIEM + AI Log Intelligence**: Go log ingestor (10M+ EPS), Java Kafka Streams processor, Python ML triage engine
- **Module 3 — Vulnerability Scanner**: Rust TCP port scanner with concurrency limiting, Python CVE reporter with HTML/JSON report generation
- **Module 4 — Threat Intelligence**: Node.js STIX/TAXII feed collector, Python darkweb monitor with IOC extraction
- **Module 5 — SOAR Incident Response**: Go playbook orchestrator, Ansible automation playbooks, Python incident handler
- **Module 6 — Digital Forensics**: C memory imager with SHA-256 hashing, Python forensic analyzer with timeline generation

#### Infrastructure & Deployment
- **Helm chart**: Full Kubernetes deployment for all 6 modules with Bitnami dependency management
- **Terraform IaC**: AWS infrastructure (EKS, RDS, ElastiCache, MSK, S3) with multi-environment support
- **Docker support**: Multi-stage Dockerfiles for all 7 languages + docker-compose for local dev
- **ArgoCD GitOps**: Application manifests for multi-environment continuous deployment
- **CI/CD**: GitHub Actions pipeline with lint, test, build, security scan for all modules

#### Web Dashboard
- React + TypeScript frontend with real-time threat visualization
- FastAPI backend with PostgreSQL, Redis, Elasticsearch, Kafka integration
- MITRE ATT&CK Navigator integration
- Real-time compliance dashboards (ISO 27001, SOC 2, PCI-DSS)

#### Documentation
- Architecture, API, Compliance, and Database schema docs
- End-to-end integration test suite
- Local Kind/Minikube deployment script

### Security
- Supply-chain security: Dependency auditing, Trivy scanning, signed commits
- Zero-trust architecture: mTLS, encrypted storage, secure secrets management
- SBOM generation per build

[1.0.0]: https://github.com/yourorg/sentinel/releases/tag/v1.0.0

# Module 5: SOAR Incident Response

> **Automated playbook-driven incident response with Go orchestrator, Python playbooks, and Ansible automation**

## Components

| Component | Language | Role |
|-----------|----------|------|
| `go-orchestrator/` | Go | High-performance playbook execution engine |
| `python-playbooks/` | Python | Pre-built IR playbooks (C2 blocking, port scan, malware) |
| `ansible-playbooks/` | Ansible | Network device and endpoint remediation |

## Features

- **Automated triage**: Severity-based playbook assignment
- **50+ playbook categories**: C2 blocking, port scan investigation, malware containment
- **Parallel execution**: Go goroutine-based concurrent playbook execution
- **Ansible integration**: Network device (firewall, router) and endpoint remediation
- **MITRE ATT&CK mapped**: Each playbook maps to MITRE techniques
- **Audit trail**: Full execution history with rollback support

## Quick Start

```bash
# Go orchestrator
cd go-orchestrator
go run cmd/main.go --port 8200

# Python playbooks
cd python-playbooks
pip install -r requirements.txt
python -m src.playbooks --list

# Ansible
cd ansible-playbooks
ansible-playbook playbooks/block_ip.yml -e "target_ip=45.33.32.156"
```

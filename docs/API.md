# SENTINEL API Design

## 🏗️ Base URL

```
Production:  https://api.sentinel-platform.io/v1
Staging:     https://staging-api.sentinel-platform.io/v1
Local:       http://localhost:8000/v1
```

## 🔐 Authentication

All API requests require a Bearer token in the Authorization header:

```
Authorization: Bearer <jwt_token>
```

### Authentication Endpoints

```
POST   /v1/auth/login           # User login → JWT
POST   /v1/auth/refresh         # Refresh token
POST   /v1/auth/logout          # Invalidate session
POST   /v1/auth/mfa/setup       # Setup TOTP MFA
POST   /v1/auth/mfa/verify      # Verify MFA code
POST   /v1/auth/api-key         # Generate API key for integrations
```

## 📡 WebSocket API (Real-time)

```
wss://api.sentinel-platform.io/v1/ws?token=<jwt>
```

### WebSocket Event Types

| Event | Direction | Description |
|-------|-----------|-------------|
| `alert.new` | Server → Client | New security alert |
| `threat.update` | Server → Client | Threat intelligence update |
| `network.flow` | Server → Client | Real-time network flow |
| `siem.event` | Server → Client | Live SIEM event |
| `scan.progress` | Server → Client | Vulnerability scan progress |
| `incident.update` | Server → Client | Incident status change |
| `compliance.change` | Server → Client | Compliance status change |

## 📋 Core API Endpoints

### 1. Network Threat Detection

```
GET    /v1/network/status                     # Sniffer status & stats
GET    /v1/network/flows                      # Active network flows
GET    /v1/network/flows/:id                  # Flow details & packets
GET    /v1/network/alerts                     # Network alerts (paginated)
GET    /v1/network/alerts/:id                 # Alert details
GET    /v1/network/alerts/:id/pcaps           # Download PCAP evidence
GET    /v1/network/anomalies                  # ML-detected anomalies
GET    /v1/network/stats                      # Network traffic stats
POST   /v1/network/rules                      # Create detection rule
PUT    /v1/network/rules/:id                  # Update detection rule
DELETE /v1/network/rules/:id                  # Delete detection rule
POST   /v1/network/capture/start              # Start packet capture
POST   /v1/network/capture/stop               # Stop packet capture
```

### 2. SIEM + AI Log Intelligence

```
GET    /v1/siem/status                        # SIEM pipeline status
POST   /v1/siem/ingest                        # Ingest log events (batch)
GET    /v1/siem/search                        # Search logs (Elasticsearch DSL)
GET    /v1/siem/search/:id                    # Get saved search
POST   /v1/siem/search                        # Save search query
GET    /v1/siem/alerts                        # SIEM correlation alerts
GET    /v1/siem/alerts/:id                    # Alert details with evidence
GET    /v1/siem/dashboard                     # SIEM dashboard metrics
GET    /v1/siem/sources                       # Log source configuration
POST   /v1/siem/sources                       # Add log source
PUT    /v1/siem/sources/:id                   # Update log source
DELETE /v1/siem/sources/:id                   # Remove log source
POST   /v1/siem/correlation                   # Create correlation rule
GET    /v1/siem/anomalies                     # ML-detected log anomalies
GET    /v1/siem/triage/:alert_id              # AI triage recommendations
```

### 3. Vulnerability Scanner

```
GET    /v1/vuln/status                        # Scanner status
POST   /v1/vuln/scan                          # Start vulnerability scan
GET    /v1/vuln/scan/:id                      # Scan results
GET    /v1/vuln/scan/:id/progress             # Scan progress
POST   /v1/vuln/scan/:id/cancel              # Cancel scan
GET    /v1/vuln/findings                      # All findings (paginated)
GET    /v1/vuln/findings/:id                  # Finding details
GET    /v1/vuln/cve/:cve_id                   # CVE details & remediation
GET    /v1/vuln/dashboard                     # Vulnerability dashboard
POST   /v1/vuln/report                        # Generate vulnerability report
GET    /v1/vuln/reports                       # List generated reports
```

### 4. Threat Intelligence

```
GET    /v1/threat/status                      # Threat intel feed status
GET    /v1/threat/iocs                        # Browse IOCs (paginated)
GET    /v1/threat/iocs/:id                    # IOC details
POST   /v1/threat/iocs/lookup                 # Bulk IOC lookup
GET    /v1/threat/feeds                       # Configured feeds
POST   /v1/threat/feeds                       # Add threat feed
PUT    /v1/threat/feeds/:id                   # Update feed config
DELETE /v1/threat/feeds/:id                   # Remove feed
GET    /v1/threat/darkweb                     # Darkweb monitoring results
GET    /v1/threat/dashboard                   # Threat intel dashboard
GET    /v1/threat/stix/:bundle_id             # Export STIX bundle
POST   /v1/threat/taxii/discover              # TAXII 2.1 discovery
POST   /v1/threat/taxii/collections           # TAXII collection polling
```

### 5. SOAR Incident Response

```
GET    /v1/soar/status                        # SOAR engine status
GET    /v1/soar/incidents                     # All incidents (paginated)
GET    /v1/soar/incidents/:id                 # Incident details
PUT    /v1/soar/incidents/:id                 # Update incident
POST   /v1/soar/incidents/:id/assign         # Assign analyst
POST   /v1/soar/incidents/:id/escalate       # Escalate incident
POST   /v1/soar/incidents/:id/resolve        # Resolve incident
GET    /v1/soar/playbooks                     # Available playbooks
POST   /v1/soar/playbooks                     # Create playbook
PUT    /v1/soar/playbooks/:id                 # Update playbook
POST   /v1/soar/playbooks/:id/execute        # Execute playbook
POST   /v1/soar/playbooks/:id/test           # Dry-run playbook
GET    /v1/soar/actions/:incident_id          # Incident action history
POST   /v1/soar/actions/manual               # Manual action
```

### 6. Digital Forensics

```
GET    /v1/forensics/status                   # Forensics engine status
POST   /v1/forensics/cases                   # Create investigation case
GET    /v1/forensics/cases                    # List cases
GET    /v1/forensics/cases/:id                # Case details
PUT    /v1/forensics/cases/:id                # Update case
POST   /v1/forensics/evidence                # Submit evidence
GET    /v1/forensics/evidence/:id             # Evidence details
POST   /v1/forensics/analysis/start          # Start analysis
GET    /v1/forensics/analysis/:id             # Analysis results
GET    /v1/forensics/timeline/:case_id        # Event timeline
POST   /v1/forensics/report                  # Generate forensic report
GET    /v1/forensics/chain-of-custody/:id     # Chain of custody log
```

### 7. Compliance & Reporting

```
GET    /v1/compliance/status                  # Overall compliance status
GET    /v1/compliance/frameworks              # Supported frameworks
GET    /v1/compliance/:framework/status       # Framework-specific status
POST   /v1/compliance/:framework/report       # Generate compliance report
GET    /v1/compliance/:framework/evidence     # Evidence collection
GET    /v1/compliance/audit-log               # Compliance audit trail
GET    /v1/compliance/controls                # Control mappings
```

### 8. Administration

```
GET    /v1/admin/users                        # List users
POST   /v1/admin/users                        # Create user
PUT    /v1/admin/users/:id                    # Update user
DELETE /v1/admin/users/:id                    # Delete user
GET    /v1/admin/roles                        # List roles
POST   /v1/admin/roles                        # Create role
GET    /v1/admin/integrations                 # List integrations
POST   /v1/admin/integrations                 # Add integration
GET    /v1/admin/audit-logs                   # System audit log
GET    /v1/admin/health                       # System health check
GET    /v1/admin/metrics                      # Prometheus metrics
```

## 📦 Response Format

### Success Response
```json
{
  "status": "success",
  "data": { ... },
  "meta": {
    "page": 1,
    "per_page": 50,
    "total": 1234,
    "total_pages": 25
  }
}
```

### Error Response
```json
{
  "status": "error",
  "error": {
    "code": "RATE_LIMIT_EXCEEDED",
    "message": "Too many requests. Try again in 30 seconds.",
    "details": {
      "retry_after_seconds": 30,
      "limit": 1000,
      "window": "1 minute"
    }
  },
  "request_id": "req_abc123def456"
}
```

## ⚡ Rate Limiting

| Tier | Rate Limit |
|------|------------|
| Free | 100 req/min |
| Enterprise | 10,000 req/min |
| Internal | 100,000 req/min |

## 🔄 gRPC Service Definitions

Inter-service communication uses gRPC with Protobuf:

```protobuf
service NetworkThreatDetection {
  rpc StreamPackets(PacketFilter) returns (stream Packet);
  rpc DetectAnomalies(FlowData) returns (AnomalyScore);
  rpc GetAlerts(AlertQuery) returns (AlertList);
}

service SIEMService {
  rpc IngestEvents(stream LogEvent) returns (IngestResponse);
  rpc SearchLogs(SearchQuery) returns (stream LogResult);
  rpc GetTriageRecommendation(AlertContext) returns (TriageResult);
}

service SOARService {
  rpc ExecutePlaybook(PlaybookRequest) returns (PlaybookResult);
  rpc StreamIncidents(Empty) returns (stream Incident);
}
```

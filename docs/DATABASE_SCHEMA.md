# SENTINEL Database Schema

## 🗄️ Database Technologies

| Database | Purpose | Module |
|----------|---------|--------|
| **PostgreSQL** | Relational data, users, configs, incidents | Core platform |
| **Elasticsearch** | Log storage, SIEM events, full-text search | SIEM, all modules |
| **Redis** | Caching, session store, real-time queues | Dashboard, auth |
| **Neo4j** | Threat intelligence graph | Threat Intel |
| **MinIO/S3** | PCAP storage, forensic images, artifacts | Network, Forensics |
| **TimescaleDB** | Time-series metrics (optional) | Monitoring |

---

## 📐 PostgreSQL Schema

### Users & Authentication
```sql
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    role user_role NOT NULL DEFAULT 'viewer',
    organization_id UUID REFERENCES organizations(id),
    mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret VARCHAR(255),
    api_key_hash VARCHAR(255),
    is_active BOOLEAN DEFAULT TRUE,
    last_login TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TYPE user_role AS ENUM ('viewer', 'analyst', 'admin', 'super_admin');

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    domain VARCHAR(255),
    tier subscription_tier DEFAULT 'enterprise',
    max_users INTEGER DEFAULT 100,
    max_eps BIGINT DEFAULT 1000000,  -- events per second
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TYPE subscription_tier AS ENUM ('government', 'defence', 'enterprise', 'banking', 'healthcare');
```

### Network Threat Detection
```sql
CREATE TABLE network_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_type VARCHAR(100) NOT NULL,
    severity alert_severity NOT NULL,
    mitre_tactic_id VARCHAR(20),
    mitre_technique_id VARCHAR(20),
    source_ip INET NOT NULL,
    destination_ip INET NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(10),
    flow_id UUID REFERENCES network_flows(id),
    anomaly_score FLOAT,
    description TEXT,
    raw_payload BYTEA,
    pcap_path VARCHAR(500),
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    status alert_status DEFAULT 'open',
    assigned_to UUID REFERENCES users(id),
    resolved_at TIMESTAMPTZ
);

CREATE TYPE alert_severity AS ENUM ('critical', 'high', 'medium', 'low', 'info');
CREATE TYPE alert_status AS ENUM ('open', 'investigating', 'resolved', 'false_positive', 'escalated');

CREATE TABLE network_flows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    src_ip INET NOT NULL,
    dst_ip INET NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    protocol VARCHAR(10),
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    packets_sent BIGINT DEFAULT 0,
    packets_received BIGINT DEFAULT 0,
    start_time TIMESTAMPTZ NOT NULL,
    end_time TIMESTAMPTZ,
    duration INTERVAL,
    app_protocol VARCHAR(50),
    tls_version VARCHAR(20),
    tls_sni VARCHAR(255),
    dns_queries TEXT[],
    http_methods TEXT[],
    http_hosts TEXT[],
    threat_score FLOAT DEFAULT 0,
    is_encrypted BOOLEAN,
    metadata JSONB
);

CREATE INDEX idx_network_alerts_severity ON network_alerts(severity);
CREATE INDEX idx_network_alerts_detected_at ON network_alerts(detected_at DESC);
CREATE INDEX idx_network_alerts_source_ip ON network_alerts(source_ip);
CREATE INDEX idx_network_flows_start_time ON network_flows(start_time DESC);
CREATE INDEX idx_network_flows_threat_score ON network_flows(threat_score DESC);
```

### SIEM Events (Partitioned by time)
```sql
CREATE TABLE siem_events (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    timestamp TIMESTAMPTZ NOT NULL,
    source_type VARCHAR(100) NOT NULL,  -- syslog, windows_event, auditd, cloudtrail
    source_host VARCHAR(255),
    source_ip INET,
    log_level VARCHAR(20),
    event_category VARCHAR(100),
    event_id VARCHAR(100),
    raw_message TEXT,
    normalized_data JSONB,
    tags TEXT[],
    threat_score FLOAT DEFAULT 0,
    correlation_id UUID,
    mitre_technique_id VARCHAR(20),
    processed BOOLEAN DEFAULT FALSE,
    PRIMARY KEY (timestamp, id)
) PARTITION BY RANGE (timestamp);

-- Create monthly partitions
CREATE TABLE siem_events_2026_01 PARTITION OF siem_events
    FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
CREATE TABLE siem_events_2026_02 PARTITION OF siem_events
    FOR VALUES FROM ('2026-02-01') TO ('2026-03-01');
-- ... additional partitions

CREATE INDEX idx_siem_events_source_type ON siem_events(source_type);
CREATE INDEX idx_siem_events_event_category ON siem_events(event_category);
CREATE INDEX idx_siem_events_threat_score ON siem_events(threat_score DESC);
CREATE INDEX idx_siem_events_tags ON siem_events USING GIN(tags);

CREATE TABLE siem_correlation_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    rule_type VARCHAR(50) NOT NULL,  -- threshold, sequence, aggregate, ml
    mitre_tactic_id VARCHAR(20),
    mitre_technique_id VARCHAR(20),
    condition_json JSONB NOT NULL,   -- rule logic in JSON
    window_seconds INTEGER DEFAULT 300,
    threshold INTEGER DEFAULT 5,
    severity alert_severity DEFAULT 'medium',
    is_active BOOLEAN DEFAULT TRUE,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE siem_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_rule_id UUID REFERENCES siem_correlation_rules(id),
    severity alert_severity NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    event_ids UUID[],
    source_count INTEGER,
    first_event_time TIMESTAMPTZ,
    last_event_time TIMESTAMPTZ,
    mitre_tactic_id VARCHAR(20),
    mitre_technique_id VARCHAR(20),
    ai_triage_summary TEXT,
    ai_recommended_action TEXT,
    ai_confidence FLOAT,
    status alert_status DEFAULT 'open',
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

### Vulnerability Scanner
```sql
CREATE TABLE vuln_scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    target_spec JSONB NOT NULL,     -- IP ranges, domains, CIDRs
    scan_type VARCHAR(50) DEFAULT 'full',  -- full, quick, specific_ports
    status scan_status DEFAULT 'queued',
    progress FLOAT DEFAULT 0,
    total_targets INTEGER DEFAULT 0,
    scanned_targets INTEGER DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TYPE scan_status AS ENUM ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled');

CREATE TABLE vuln_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID REFERENCES vuln_scans(id),
    target_ip INET NOT NULL,
    target_port INTEGER,
    protocol VARCHAR(10),
    service_name VARCHAR(255),
    service_version VARCHAR(255),
    cve_id VARCHAR(20),
    cvss_score FLOAT,
    cvss_vector VARCHAR(100),
    cwe_id VARCHAR(20),
    risk_descriptor VARCHAR(500),
    description TEXT,
    remediation TEXT,
    proof_of_concept TEXT,
    exploit_available BOOLEAN DEFAULT FALSE,
    malware_related BOOLEAN DEFAULT FALSE,
    mitre_technique_id VARCHAR(20),
    status finding_status DEFAULT 'open',
    discovered_at TIMESTAMPTZ DEFAULT NOW(),
    remediated_at TIMESTAMPTZ
);

CREATE TYPE finding_status AS ENUM ('open', 'in_progress', 'remediated', 'accepted_risk', 'false_positive');
CREATE INDEX idx_vuln_findings_cvss ON vuln_findings(cvss_score DESC);
CREATE INDEX idx_vuln_findings_cve ON vuln_findings(cve_id);
```

### Threat Intelligence
```sql
CREATE TABLE threat_iocs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ioc_type VARCHAR(50) NOT NULL,   -- ip, domain, url, hash, email, registry
    ioc_value TEXT NOT NULL,
    threat_actor VARCHAR(255),
    malware_family VARCHAR(255),
    confidence FLOAT DEFAULT 0.5,
    severity alert_severity DEFAULT 'medium',
    source_feed VARCHAR(100),
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    tags TEXT[],
    stix_pattern TEXT,
    mitre_technique_id VARCHAR(20),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(ioc_type, ioc_value)
);

CREATE INDEX idx_threat_iocs_type_value ON threat_iocs(ioc_type, ioc_value);
CREATE INDEX idx_threat_iocs_severity ON threat_iocs(severity);
CREATE INDEX idx_threat_iocs_tags ON threat_iocs USING GIN(tags);

CREATE TABLE threat_feeds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    feed_type VARCHAR(50) NOT NULL,  -- stix, taxii, csv, json, custom
    source_url VARCHAR(500),
    poll_interval_minutes INTEGER DEFAULT 60,
    tls_client_cert TEXT,
    api_key_encrypted TEXT,
    last_poll_at TIMESTAMPTZ,
    last_poll_status VARCHAR(50),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE threat_graph (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_type VARCHAR(50) NOT NULL,  -- threat_actor, malware, campaign, tool, technique
    source_id VARCHAR(255) NOT NULL,
    relationship_type VARCHAR(100) NOT NULL,  -- uses, targets, mitigates, related_to
    target_type VARCHAR(50) NOT NULL,
    target_id VARCHAR(255) NOT NULL,
    confidence FLOAT,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    metadata JSONB
);
```

### SOAR Incidents
```sql
CREATE TABLE soar_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity alert_severity NOT NULL,
    status incident_status DEFAULT 'new',
    source_alert_ids UUID[],
    affected_assets JSONB,
    ioc_matches UUID[],
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    playbook_id UUID REFERENCES soar_playbooks(id),
    playbook_execution_id UUID,
    assigned_to UUID REFERENCES users(id),
    escalation_level INTEGER DEFAULT 0,
    sla_deadline TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    resolution_notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TYPE incident_status AS ENUM ('new', 'analyzing', 'containing', 'eradicating', 'recovering', 'resolved', 'closed');

CREATE TABLE soar_playbooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    mitre_tactic_id VARCHAR(20),
    mitre_technique_id VARCHAR(20),
    trigger_conditions JSONB,       -- when to auto-trigger
    steps JSONB NOT NULL,           -- playbook steps array
    timeout_seconds INTEGER DEFAULT 300,
    requires_approval BOOLEAN DEFAULT FALSE,
    is_active BOOLEAN DEFAULT TRUE,
    version INTEGER DEFAULT 1,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE soar_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID REFERENCES soar_incidents(id),
    playbook_id UUID REFERENCES soar_playbooks(id),
    step_index INTEGER,
    action_type VARCHAR(100) NOT NULL,  -- block_ip, quarantine, kill_process, notify
    action_params JSONB,
    status action_status DEFAULT 'pending',
    result TEXT,
    executed_by VARCHAR(100),        -- system or user_id
    executed_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE TYPE action_status AS ENUM ('pending', 'running', 'completed', 'failed', 'skipped', 'approved', 'rejected');
```

### Digital Forensics
```sql
CREATE TABLE forensics_cases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_number VARCHAR(50) UNIQUE NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    case_type VARCHAR(50) NOT NULL,  -- intrusion, malware, data_breach, insider
    severity alert_severity NOT NULL,
    status case_status DEFAULT 'open',
    investigator_id UUID REFERENCES users(id),
    incident_id UUID REFERENCES soar_incidents(id),
    chain_of_custody JSONB[],
    created_at TIMESTAMPTZ DEFAULT NOW(),
    closed_at TIMESTAMPTZ
);

CREATE TYPE case_status AS ENUM ('open', 'investigating', 'pending_review', 'closed', 'reopened');

CREATE TABLE forensics_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id UUID REFERENCES forensics_cases(id),
    evidence_type VARCHAR(50) NOT NULL,  -- disk_image, memory_dump, pcap, log, file
    source_device VARCHAR(255),
    acquisition_method VARCHAR(100),
    acquisition_time TIMESTAMPTZ,
    hash_sha256 VARCHAR(64) NOT NULL,
    hash_md5 VARCHAR(32),
    file_path VARCHAR(500),
    file_size_bytes BIGINT,
    chain_of_custody_entry JSONB,
    is_analyzed BOOLEAN DEFAULT FALSE,
    submitted_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

### Compliance
```sql
CREATE TABLE compliance_frameworks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,      -- ISO 27001, SOC 2, PCI-DSS, GDPR, IT Act
    version VARCHAR(20) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE
);

CREATE TABLE compliance_controls (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    framework_id UUID REFERENCES compliance_frameworks(id),
    control_id VARCHAR(50) NOT NULL,  -- A.5.1, CC6.1, 3.4.1
    control_name VARCHAR(500) NOT NULL,
    control_description TEXT,
    mitre_mappings TEXT[],
    test_procedure TEXT,
    evidence_requirements JSONB
);

CREATE TABLE compliance_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    framework_id UUID REFERENCES compliance_frameworks(id),
    organization_id UUID REFERENCES organizations(id),
    report_type VARCHAR(50) DEFAULT 'full',
    status report_status DEFAULT 'generating',
    control_results JSONB,
    overall_score FLOAT,
    findings JSONB,
    recommendations TEXT,
    generated_at TIMESTAMPTZ DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    pdf_path VARCHAR(500)
);

CREATE TYPE report_status AS ENUM ('generating', 'ready', 'expired', 'archived');
```

## 📊 Elasticsearch Index Mappings

### SIEM Events Index
```json
{
  "siem-events-*": {
    "settings": {
      "number_of_shards": 10,
      "number_of_replicas": 2,
      "refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "timestamp": { "type": "date" },
        "source_type": { "type": "keyword" },
        "source_host": { "type": "keyword" },
        "source_ip": { "type": "ip" },
        "log_level": { "type": "keyword" },
        "event_category": { "type": "keyword" },
        "event_id": { "type": "keyword" },
        "raw_message": { "type": "text" },
        "normalized_data": { "type": "object", "enabled": false },
        "tags": { "type": "keyword" },
        "threat_score": { "type": "float" },
        "mitre_technique_id": { "type": "keyword" }
      }
    }
  }
}
```

### Network Flows Index
```json
{
  "network-flows-*": {
    "settings": {
      "number_of_shards": 5,
      "number_of_replicas": 2
    },
    "mappings": {
      "properties": {
        "timestamp": { "type": "date" },
        "src_ip": { "type": "ip" },
        "dst_ip": { "type": "ip" },
        "src_port": { "type": "integer" },
        "dst_port": { "type": "integer" },
        "protocol": { "type": "keyword" },
        "bytes_total": { "type": "long" },
        "packets_total": { "type": "long" },
        "threat_score": { "type": "float" },
        "app_protocol": { "type": "keyword" },
        "tls_sni": { "type": "keyword" },
        "dns_queries": { "type": "keyword" },
        "http_hosts": { "type": "keyword" }
      }
    }
  }
}
```

## 🔄 Database Migration Strategy

1. **Flyway (PostgreSQL)** — Schema versioning for relational data
2. **Elasticsearch ILM** — Index lifecycle management for time-series data
3. **Redis Cluster** — Automatic failover and sharding
4. **MinIO Versioning** — Object locking for WORM compliance
5. **Neo4j Backups** — Periodic graph database snapshots

## 📈 Scaling Strategy

| Data Type | Growth Rate | Retention | Storage Engine |
|-----------|-------------|-----------|---------------|
| SIEM Events | 10M+ EPS | 90 days hot, 1 year warm | Elasticsearch + S3 |
| Network Flows | 1M+ FPS | 30 days | Elasticsearch |
| PCAP Files | 100 TB+/day | 7 days | MinIO + Compression |
| IOCs | 100K+/day | Indefinite | PostgreSQL + Neo4j |
| Compliance Reports | 1K+/month | 7 years | PostgreSQL + S3 |
| Audit Logs | 100K+/hour | 7 years | PostgreSQL (partitions) |

-- SENTINEL Platform — Threat Intelligence Schema
-- Migration 002: IOC database, threat feeds, STIX/TAXII support

CREATE TABLE threat_iocs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ioc_type VARCHAR(50) NOT NULL,
    ioc_value TEXT NOT NULL,
    threat_actor VARCHAR(255),
    malware_family VARCHAR(255),
    confidence FLOAT DEFAULT 0.5,
    severity VARCHAR(20) DEFAULT 'medium',
    source_feed VARCHAR(100),
    stix_pattern TEXT,
    mitre_technique_id VARCHAR(20),
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(ioc_type, ioc_value)
);

CREATE TABLE threat_feeds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    feed_type VARCHAR(50) NOT NULL,
    source_url VARCHAR(500),
    poll_interval_minutes INTEGER DEFAULT 60,
    last_poll_at TIMESTAMPTZ,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX idx_threat_iocs_type ON threat_iocs(ioc_type);
CREATE INDEX idx_threat_iocs_severity ON threat_iocs(severity);
CREATE INDEX idx_threat_iocs_active ON threat_iocs(is_active);

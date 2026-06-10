-- SENTINEL Platform — Compliance Schema
-- Migration 003: ISO 27001, SOC 2, PCI-DSS, GDPR, IT Act 2000

CREATE TABLE compliance_frameworks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    version VARCHAR(20) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE
);

CREATE TABLE compliance_controls (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    framework_id UUID REFERENCES compliance_frameworks(id),
    control_id VARCHAR(50) NOT NULL,
    control_name VARCHAR(500) NOT NULL,
    control_description TEXT,
    mitre_mappings TEXT[],
    evidence_requirements JSONB
);

CREATE TABLE compliance_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    framework_id UUID REFERENCES compliance_frameworks(id),
    report_type VARCHAR(50) DEFAULT 'full',
    status VARCHAR(50) DEFAULT 'generating',
    control_results JSONB,
    overall_score FLOAT,
    findings JSONB,
    generated_at TIMESTAMPTZ DEFAULT NOW(),
    pdf_path VARCHAR(500)
);

INSERT INTO compliance_frameworks (name, version) VALUES
    ('ISO 27001', '2022'),
    ('SOC 2', 'Type II'),
    ('PCI-DSS', 'v4.0'),
    ('GDPR', '2018'),
    ('IT Act 2000', '2008 Amendment');

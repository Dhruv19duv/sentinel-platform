"""
SENTINEL — Database Seed Data
Populates initial reference data for demo/testing.
"""
import json
import os
from datetime import datetime, timezone

SEED_DIR = os.path.dirname(os.path.abspath(__file__))

def seed_threat_indicators(db_path: str = None):
    """Insert demo threat indicators for development/testing."""
    indicators = [
        {"type": "ip", "value": "185.220.101.45", "confidence": "high", "source": "alienvault"},
        {"type": "ip", "value": "45.33.32.156", "confidence": "medium", "source": "abuse_ch"},
        {"type": "domain", "value": "malware-test.example.com", "confidence": "high", "source": "stix"},
        {"type": "url", "value": "http://evil.example.com/payload.dll", "confidence": "high", "source": "alienvault"},
        {"type": "hash", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "confidence": "medium", "source": "stix"},
    ]
    print(f"[seed] Loaded {len(indicators)} demo threat indicators")
    return indicators

def seed_sample_logs(output_path: str = None):
    """Generate sample SIEM log entries for testing."""
    logs = [
        {"timestamp": datetime.now(timezone.utc).isoformat(), "src_ip": "10.0.1.50", "event_type": "connection", "bytes_sent": 5120, "bytes_received": 102400, "protocol": "TCP", "port": 443, "tls_version": "TLSv1.3", "alert": False},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "src_ip": "192.168.1.100", "event_type": "dns_query", "query": "evil-c2.example.com", "response_code": "NXDOMAIN", "alert": True},
    ]
    print(f"[seed] Generated {len(logs)} sample log entries")
    return logs

if __name__ == "__main__":
    seed_threat_indicators()
    seed_sample_logs()
    print("[seed] Done.")

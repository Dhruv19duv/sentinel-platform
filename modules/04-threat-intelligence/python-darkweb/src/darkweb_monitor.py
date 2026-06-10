"""
SENTINEL Darkweb Monitoring — Threat Intelligence
Scans paste sites, Telegram channels, and darkweb forums for leaked credentials
and mentions of target organizations.
"""

import re
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, asdict

logger = logging.getLogger("sentinel.darkweb")

@dataclass
class DarkwebFinding:
    source: str
    source_url: str
    content_type: str  # credential_dump, code_leak, mention, exploit
    target_indicators: List[str]
    severity: str
    extracted_iocs: List[Dict]
    raw_snippet: str
    discovered_at: str
    hash: str

class DarkwebMonitor:
    """Monitors darkweb sources for mentions of target organizations and leaked data."""
    
    def __init__(self, targets: List[str] = None):
        self.targets = targets or []
        self.findings: List[DarkwebFinding] = []
        self.seen_hashes: Set[str] = set()
        
        # Default targets if none specified
        if not self.targets:
            self.targets = ["sentinel", "cert-in", "ncii", "rbi", "drdo"]
        
        # IOC extraction patterns
        self.patterns = {
            'ip': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
            'domain': re.compile(r'\b(?:[a-zA-Z0-9]+\.)+[a-zA-Z]{2,}\b'),
            'btc': re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
            'hash_md5': re.compile(r'\b[a-f0-9]{32}\b'),
            'hash_sha1': re.compile(r'\b[a-f0-9]{40}\b'),
            'hash_sha256': re.compile(r'\b[a-f0-9]{64}\b'),
        }
    
    def analyze_content(self, source: str, url: str, content: str, content_type: str) -> Optional[DarkwebFinding]:
        """Analyze darkweb content for target mentions and IOCs."""
        content_lower = content.lower()
        
        # Check for target mentions
        found_targets = [t for t in self.targets if t.lower() in content_lower]
        if not found_targets:
            return None
        
        # Extract IOCs
        iocs = []
        for ioc_type, pattern in self.patterns.items():
            for match in pattern.finditer(content):
                value = match.group()
                if not self._is_false_positive(value):
                    iocs.append({"type": ioc_type, "value": value})
        
        # Deduplicate
        unique_iocs = list({(i['type'], i['value']): i for i in iocs}.values())
        
        # Calculate severity
        severity = self._calculate_severity(content_type, found_targets, unique_iocs)
        
        # Create finding hash to avoid duplicates
        raw_hash = hashlib.sha256(f"{source}{content[:500]}".encode()).hexdigest()[:16]
        if raw_hash in self.seen_hashes:
            return None
        self.seen_hashes.add(raw_hash)
        
        finding = DarkwebFinding(
            source=source,
            source_url=url,
            content_type=content_type,
            target_indicators=found_targets,
            severity=severity,
            extracted_iocs=unique_iocs[:50],  # Limit to top 50
            raw_snippet=content[:500],
            discovered_at=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            hash=raw_hash,
        )
        
        self.findings.append(finding)
        logger.info(f"[DARKWEB] {severity.upper()}: {source} mentions {found_targets} "
                     f"({len(unique_iocs)} IOCs extracted)")
        return finding
    
    def _calculate_severity(self, content_type: str, targets: List[str], iocs: List[Dict]) -> str:
        """Calculate severity based on content type and IOCs found."""
        if content_type == "credential_dump":
            return "critical"
        if content_type == "code_leak":
            return "high"
        if content_type == "exploit":
            return "high"
        if len(iocs) > 10:
            return "high"
        if len(targets) > 2:
            return "medium"
        return "low"
    
    def _is_false_positive(self, value: str) -> bool:
        """Filter common false positives."""
        false_ips = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}
        false_domains = {"example.com", "localhost", "test.com"}
        return value in false_ips or value in false_domains or len(value) < 4
    
    def generate_report(self) -> Dict:
        """Generate darkweb monitoring report."""
        return {
            "total_findings": len(self.findings),
            "by_severity": {
                "critical": sum(1 for f in self.findings if f.severity == "critical"),
                "high": sum(1 for f in self.findings if f.severity == "high"),
                "medium": sum(1 for f in self.findings if f.severity == "medium"),
                "low": sum(1 for f in self.findings if f.severity == "low"),
            },
            "by_source": {s: sum(1 for f in self.findings if f.source == s) for s in set(f.source for f in self.findings)},
            "total_iocs_extracted": sum(len(f.extracted_iocs) for f in self.findings),
            "findings": [asdict(f) for f in self.findings[-50:]],  # Last 50 findings
            "generated_at": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        }
    
    def simulate_scan(self):
        """Simulate darkweb scan with demo data for testing."""
        demo_data = [
            ("Telegram", "t.me/leakbase", "credential_dump",
             "=== LEAKED DATABASE ===\nadmin@target.org:password123\nroot@company.in:P@ssw0rd!\n"
             "server_admin@bank.in:S3cur3P@ss\nIP: 103.235.46.91:3306"),
            ("Pastebin", "pastebin.com/abc123", "code_leak",
             "// Internal API Keys\nconst API_KEY = 'sk-abc123def456';\n"
             "const DB_HOST = '10.0.0.50';\nconst DB_PASS = 'S3ns1t1v3!';\n"
             "endpoint: https://api.internal.company.in/v2/"),
            ("Breach Forum", "breachforum.net/thread/456", "exploit",
             "Zero-day exploit for Sentinel IPS v1.2\n"
             "CVE-2026-0001: Remote Code Execution\n"
             "PoC: https://github.com/exploit/poc-sentinel\n"
             "Affects: cert-in, drdo deployments"),
        ]
        
        for source, url, content_type, content in demo_data:
            self.analyze_content(source, url, content, content_type)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    monitor = DarkwebMonitor(targets=["sentinel", "cert-in", "drdo", "bank", "company"])
    monitor.simulate_scan()
    print(json.dumps(monitor.generate_report(), indent=2))

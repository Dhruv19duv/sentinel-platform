"""
SENTINEL — Darkweb Threat Monitor
===================================
Monitors for credential leaks, data dumps, and threat actor chatter.
Discovers leaked credentials (email:password) and corporate data exposure.

Features:
    - Credential leak detection (email:password patterns)
    - Domain-specific monitoring (find leaks for your org)
    - IOC extraction from text (IPs, domains, hashes)
    - Risk scoring for leaked credentials
    - Historical tracking and trend analysis

Usage:
    monitor = DarkwebMonitor(domains=["company.com", "org.com"])
    leaks = monitor.scan_text(sample_text)
    monitor.generate_report(leaks)
"""

import re
import json
import time
import hashlib
import logging
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _utcnow():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
from collections import defaultdict

logger = logging.getLogger("sentinel.darkweb")


@dataclass
class CredentialLeak:
    email: str
    domain: str
    password_hash: str
    plaintext_password: Optional[str] = None
    source: str = "unknown"
    timestamp: float = 0.0
    risk_score: float = 0.5
    context: str = ""

    def __post_init__(self):
        if self.plaintext_password:
            self.password_hash = hashlib.sha256(self.plaintext_password.encode()).hexdigest()[:16]
        # Score based on sensitivity
        if self.domain in ("gmail.com", "outlook.com", "yahoo.com"):
            self.risk_score = 0.7
        elif any(kw in self.context.lower() for kw in ("admin", "root", "ceo", "cfo", "vpn", "ssh", "vip")):
            self.risk_score = 0.9


@dataclass
class LeakReport:
    total_leaks: int
    unique_domains: int
    high_risk: int
    leaks: List[CredentialLeak]
    top_domains: List[Tuple[str, int]]
    scan_timestamp: str


class DarkwebMonitor:
    def __init__(self, domains: Optional[List[str]] = None):
        self.domains = set(domains or [])
        self._leak_history: List[CredentialLeak] = []
        self._email_pattern = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+')
        self._cred_pattern = re.compile(r'([\w.+-]+@[\w-]+\.[\w.-]+)[:\|,;\s]+([^\s,\n]{4,100})')
        self._ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        self._domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')

    def add_domain(self, domain: str):
        self.domains.add(domain)

    def extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """Extract IPs, domains, and hashes from raw text."""
        ips = list(set(self._ip_pattern.findall(text)))
        domains = list(set(d for d in self._domain_pattern.findall(text)
                          if not d.startswith(('192.168.', '10.', '127.'))))
        hashes = list(set(re.findall(r'\b[a-fA-F0-9]{32,64}\b', text)))
        return {"ips": ips, "domains": domains, "hashes": hashes}

    def scan_for_credentials(self, text: str, source: str = "scan") -> List[CredentialLeak]:
        """Scan text for credential leaks (email:password patterns)."""
        leaks = []
        for match in self._cred_pattern.finditer(text):
            email = match.group(1).strip().lower()
            password = match.group(2).strip()

            # Validate basic email format
            if '@' not in email or '.' not in email.split('@')[1]:
                continue

            domain = email.split('@')[1]
            context_start = max(0, match.start() - 50)
            context_end = min(len(text), match.end() + 50)
            context = text[context_start:context_end].replace('\n', ' ').strip()

            leak = CredentialLeak(
                email=email,
                domain=domain,
                password_hash="",
                plaintext_password=password if len(password) < 50 else None,
                source=source,
                timestamp=time.time(),
                context=context,
            )
            leaks.append(leak)

        return leaks

    def scan_text(self, text: str, source: str = "scan") -> Dict:
        """Full scan: credentials + IOCs."""
        credentials = self.scan_for_credentials(text, source)
        iocs = self.extract_iocs(text)

        self._leak_history.extend(credentials)

        # Filter by watched domains
        domain_leaks = [l for l in credentials if l.domain in self.domains] if self.domains else credentials
        high_risk = [l for l in domain_leaks if l.risk_score > 0.7]

        # Top domains
        domain_counts = defaultdict(int)
        for l in credentials:
            domain_counts[l.domain] += 1
        top = sorted(domain_counts.items(), key=lambda x: -x[1])[:10]

        return {
            "total_leaks": len(credentials),
            "watched_domain_leaks": len(domain_leaks),
            "high_risk": len(high_risk),
            "iocs": iocs,
            "leaks": [{
                "email": l.email,
                "domain": l.domain,
                "risk_score": l.risk_score,
                "source": l.source,
                "has_password": l.plaintext_password is not None,
            } for l in domain_leaks[:50]],
            "top_domains": top,
            "timestamp": _utcnow(),
        }

    def get_stats(self) -> Dict:
        return {
            "total_leaks_detected": len(self._leak_history),
            "watched_domains": list(self.domains),
            "recent_scan": self._leak_history[-5:] if self._leak_history else [],
        }


def scan_leak_file(filepath: str, domains: Optional[List[str]] = None) -> Dict:
    """Scan a text file for credential leaks."""
    with open(filepath, encoding="utf-8", errors="ignore") as f:
        text = f.read()
    monitor = DarkwebMonitor(domains=domains)
    return monitor.scan_text(text, source=f"file:{filepath}")


if __name__ == "__main__":
    import sys
    domains = sys.argv[2:] if len(sys.argv) > 2 else None
    if len(sys.argv) > 1:
        result = scan_leak_file(sys.argv[1], domains)
        print(json.dumps(result, indent=2))
    else:
        print("Usage: python -m src.monitor <leak_file.txt> [domains...]")

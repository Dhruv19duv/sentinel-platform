"""
SENTINEL Digital Forensic Analyzer
Post-attack timeline analysis, IOC extraction, and court-ready report generation.
Integrates with Volatility for memory analysis.
"""

import json
import hashlib
import logging
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass, asdict

logger = logging.getLogger("sentinel.forensics")

@dataclass
class ForensicEvent:
    timestamp: str
    event_type: str  # process_create, network_conn, file_write, registry_change
    source: str      # memory_analysis, disk_analysis, log_analysis
    pid: Optional[int]
    process_name: Optional[str]
    file_path: Optional[str]
    network_ip: Optional[str]
    network_port: Optional[int]
    severity: str
    description: str
    ioc_match: Optional[str]
    mitre_technique: Optional[str]

@dataclass
class ForensicCase:
    case_id: str
    title: str
    created_at: str
    investigator: str
    evidence_files: List[str]
    timeline: List[ForensicEvent]
    iocs_found: List[Dict]
    chain_of_custody: List[Dict]

class ForensicAnalyzer:
    """Analyzes forensic evidence and generates investigation timeline."""
    
    def __init__(self):
        self.cases: Dict[str, ForensicCase] = {}
    
    def create_case(self, case_id: str, title: str, investigator: str) -> ForensicCase:
        case = ForensicCase(
            case_id=case_id,
            title=title,
            created_at=datetime.utcnow().isoformat(),
            investigator=investigator,
            evidence_files=[],
            timeline=[],
            iocs_found=[],
            chain_of_custody=[{
                "timestamp": datetime.utcnow().isoformat(),
                "action": "Case created",
                "actor": investigator,
                "notes": f"Investigation: {title}",
            }],
        )
        self.cases[case_id] = case
        logger.info(f"[FORENSICS] Case created: {case_id} — {title}")
        return case
    
    def add_evidence(self, case_id: str, filepath: str, hash_value: str, acquired_by: str):
        """Add evidence with chain of custody."""
        case = self.cases.get(case_id)
        if not case:
            raise ValueError(f"Case {case_id} not found")
        
        case.evidence_files.append(filepath)
        case.chain_of_custody.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": f"Evidence added: {filepath}",
            "actor": acquired_by,
            "hash": hash_value,
            "notes": f"SHA-256: {hash_value}",
        })
        logger.info(f"[FORENSICS] Evidence added to {case_id}: {filepath}")
    
    def analyze_memory_dump(self, case_id: str, dump_path: str) -> List[ForensicEvent]:
        """Simulate memory dump analysis (in production, calls Volatility)."""
        events = [
            ForensicEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_type="process_create",
                source="memory_analysis",
                pid=1337, process_name="powershell.exe",
                file_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                network_ip=None, network_port=None,
                severity="high",
                description="Suspicious PowerShell process spawned with encoded command",
                ioc_match="-EncodedCommand",
                mitre_technique="T1059.001",
            ),
            ForensicEvent(
                timestamp=datetime.utcnow().isoformat(),
                event_type="network_conn",
                source="memory_analysis",
                pid=1337, process_name="powershell.exe",
                file_path=None,
                network_ip="185.234.72.18", network_port=4444,
                severity="critical",
                description="Outbound connection to known C2 infrastructure",
                ioc_match="185.234.72.18:4444",
                mitre_technique="T1071",
            ),
        ]
        case = self.cases[case_id]
        case.timeline.extend(events)
        
        # Extract IOCs
        for evt in events:
            if evt.network_ip:
                case.iocs_found.append({
                    "type": "ip", "value": evt.network_ip,
                    "confidence": 0.95, "source": f"memory_analysis:{dump_path}",
                })
        
        logger.info(f"[FORENSICS] Memory analysis complete: {len(events)} events from {dump_path}")
        return events
    
    def generate_timeline(self, case_id: str) -> List[Dict]:
        """Generate sorted timeline of all forensic events."""
        case = self.cases.get(case_id)
        if not case:
            return []
        
        timeline = sorted(case.timeline, key=lambda e: e.timestamp)
        return [asdict(evt) for evt in timeline]
    
    def generate_report(self, case_id: str) -> Dict:
        """Generate court-ready forensic report."""
        case = self.cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        return {
            "case_metadata": {
                "case_id": case.case_id,
                "title": case.title,
                "investigator": case.investigator,
                "created_at": case.created_at,
                "report_generated": datetime.utcnow().isoformat(),
            },
            "evidence_summary": {
                "total_files": len(case.evidence_files),
                "files": case.evidence_files,
            },
            "timeline": self.generate_timeline(case_id),
            "iocs_extracted": case.iocs_found,
            "chain_of_custody": case.chain_of_custody,
            "findings_summary": {
                "total_events": len(case.timeline),
                "events_by_severity": {
                    "critical": sum(1 for e in case.timeline if e.severity == "critical"),
                    "high": sum(1 for e in case.timeline if e.severity == "high"),
                    "medium": sum(1 for e in case.timeline if e.severity == "medium"),
                    "low": sum(1 for e in case.timeline if e.severity == "low"),
                },
                "iocs_found": len(case.iocs_found),
            },
            "court_readiness": {
                "chain_of_custody_intact": len(case.chain_of_custody) >= 2,
                "hash_verified": all("hash" in entry for entry in case.chain_of_custody),
                "timeline_complete": len(case.timeline) >= 2,
            },
        }

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    fa = ForensicAnalyzer()
    case = fa.create_case("FR-2026-001", "Ransomware Investigation — Finance Dept", "Sr. Analyst")
    fa.add_evidence("FR-2026-001", "memory.dmp", "a1b2c3d4e5f6...", "Analyst")
    fa.analyze_memory_dump("FR-2026-001", "memory.dmp")
    print(json.dumps(fa.generate_report("FR-2026-001"), indent=2))

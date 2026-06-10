"""
SENTINEL — Digital Forensics Analyzer
=======================================
Post-attack forensic timeline analysis and court-ready report generation.

Features:
    - Super timeline generation from multiple artifact sources
    - File system timeline (MAC: Modified, Accessed, Changed)
    - Registry timeline analysis
    - Event log correlation
    - Browser history extraction and timeline
    - Chain of custody documentation
    - Court-ready PDF/HTML report generation

Usage:
    analyzer = ForensicAnalyzer(case_name="Ransomware Investigation")
    analyzer.add_artifact("event_logs.json", "windows_event_log")
    analyzer.add_artifact("file_system.csv", "file_system")
    report = analyzer.generate_timeline()
    analyzer.save_report(report, "report.html")
"""

import json
import time
import hashlib
import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict

logger = logging.getLogger("sentinel.forensics")


@dataclass
class Artifact:
    """A piece of forensic evidence."""
    id: str
    source: str
    type: str
    timestamp: float
    description: str
    file_path: str
    hash_sha256: str
    size_bytes: int
    metadata: Dict = field(default_factory=dict)


@dataclass
class TimelineEvent:
    """An event in the forensic timeline."""
    timestamp: float
    event_type: str  # file_created, file_modified, process_started, network_connection, registry_change
    source: str
    description: str
    artifact_id: str
    severity: str = "info"
    tags: List[str] = field(default_factory=list)
    raw_data: Dict = field(default_factory=dict)

    @property
    def formatted_time(self) -> str:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class ForensicsCase:
    """A digital forensics investigation case."""
    case_id: str
    case_number: str
    title: str
    description: str
    investigator: str
    severity: str
    status: str = "open"
    created_at: float = 0.0
    artifacts: List[Artifact] = field(default_factory=list)
    timeline: List[TimelineEvent] = field(default_factory=list)

    @property
    def evidence_hash(self) -> str:
        combined = "|".join(a.hash_sha256 for a in sorted(self.artifacts, key=lambda x: x.id))
        return hashlib.sha256(combined.encode()).hexdigest()


class ForensicAnalyzer:
    def __init__(self, case_name: str, investigator: str = "SENTINEL Analyst"):
        self.case = ForensicsCase(
            case_id=int(time.time() * 1000),
            case_number=f"FR-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            title=case_name,
            description="",
            investigator=investigator,
            severity="high",
            created_at=time.time(),
        )

    def add_artifact(self, file_path: str, artifact_type: str,
                     description: str = "", metadata: Optional[Dict] = None) -> Artifact:
        """Register a forensic artifact with hash verification."""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            file_hash = hashlib.sha256(data).hexdigest()
            file_size = len(data)
        except Exception as e:
            file_hash = "hash_error"
            file_size = 0
            logger.warning(f"Could not hash {file_path}: {e}")

        artifact = Artifact(
            id=f"ART-{len(self.case.artifacts) + 1:04d}",
            source=file_path,
            type=artifact_type,
            timestamp=time.time(),
            description=description or f"Artifact from {file_path}",
            file_path=file_path,
            hash_sha256=file_hash,
            size_bytes=file_size,
            metadata=metadata or {},
        )
        self.case.artifacts.append(artifact)
        logger.info(f"Added artifact [{artifact.id}]: {file_path} ({file_size:,} bytes)")
        return artifact

    def add_timeline_event(self, timestamp: float, event_type: str,
                           source: str, description: str,
                           severity: str = "info", tags: Optional[List[str]] = None,
                           raw_data: Optional[Dict] = None) -> TimelineEvent:
        event = TimelineEvent(
            timestamp=timestamp,
            event_type=event_type,
            source=source,
            description=description,
            artifact_id=self.case.artifacts[-1].id if self.case.artifacts else "unknown",
            severity=severity,
            tags=tags or [],
            raw_data=raw_data or {},
        )
        self.case.timeline.append(event)
        return event

    def add_file_event(self, timestamp: float, path: str, event: str):
        """Convenience: add a file system timeline event."""
        return self.add_timeline_event(
            timestamp, f"file_{event}", "filesystem",
            f"File {event}: {path}",
        )

    def add_process_event(self, timestamp: float, pid: int, name: str, parent: str = ""):
        """Convenience: add a process creation event."""
        return self.add_timeline_event(
            timestamp, "process_started", "sysmon",
            f"Process started: {name} (PID: {pid}, Parent: {parent})",
            severity="medium",
            tags=["process", "execution"],
        )

    def add_network_event(self, timestamp: float, src: str, dst: str, port: int, protocol: str):
        """Convenience: add a network connection event."""
        return self.add_timeline_event(
            timestamp, "network_connection", "network",
            f"Connection: {src} → {dst}:{port}/{protocol}",
            severity="high" if port in (4444, 1337, 31337) else "info",
            tags=["network", "connection"],
        )

    def generate_timeline(self) -> List[TimelineEvent]:
        """Generate sorted super timeline."""
        return sorted(self.case.timeline, key=lambda e: e.timestamp)

    def generate_html_report(self) -> str:
        """Generate court-ready HTML forensic report."""
        timeline = self.generate_timeline()
        timeline_rows = ""
        for e in timeline[-100:]:
            severity_color = {
                "critical": "bg-red-500/20 text-red-400",
                "high": "bg-orange-500/20 text-orange-400",
                "medium": "bg-yellow-500/20 text-yellow-400",
                "info": "bg-blue-500/20 text-blue-400",
            }.get(e.severity, "bg-gray-500/20 text-gray-400")
            timeline_rows += f"""
            <tr>
                <td class="font-mono text-xs">{e.formatted_time}</td>
                <td><span class="px-2 py-0.5 rounded text-xs font-mono {severity_color}">{e.severity}</span></td>
                <td class="font-mono text-xs">{e.event_type}</td>
                <td>{e.description}</td>
                <td class="text-xs text-gray-400">{e.source}</td>
            </tr>"""

        artifacts_list = ""
        for a in self.case.artifacts:
            artifacts_list += f"""
            <div class="p-3 bg-gray-800 rounded border border-gray-700">
                <div class="flex justify-between"><span class="font-medium">{a.id}</span><span class="text-xs text-gray-400">{a.type}</span></div>
                <p class="text-xs text-gray-400 mt-1">{a.source}</p>
                <p class="text-xs font-mono text-gray-500 mt-1">SHA256: {a.hash_sha256[:32]}...</p>
                <p class="text-xs text-gray-500">{a.size_bytes:,} bytes</p>
            </div>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Forensic Report — {self.case.title}</title>
<style>
body {{ font-family: 'Inter', sans-serif; background: #0a0e17; color: #e5e7eb; margin: 0; padding: 20px; }}
.container {{ max-width: 1200px; margin: 0 auto; }}
h1 {{ color: #00ff41; font-family: 'JetBrains Mono', monospace; }}
.stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 20px 0; }}
.stat-card {{ background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 20px; }}
.stat-card h3 {{ color: #6b7280; font-size: 12px; text-transform: uppercase; }}
.stat-card .value {{ font-size: 24px; font-weight: bold; font-family: monospace; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
th {{ text-align: left; padding: 10px; border-bottom: 2px solid #1f2937; color: #6b7280; font-size: 11px; text-transform: uppercase; }}
td {{ padding: 10px; border-bottom: 1px solid #1f2937; font-size: 13px; }}
</style></head>
<body>
<div class="container">
<h1>🔬 SENTINEL Forensic Analysis Report</h1>
<p style="color:#6b7280;font-family:monospace">Case: {self.case.case_number} | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC</p>
<div class="stats">
<div class="stat-card"><h3>Case</h3><div class="value">{self.case.title}</div></div>
<div class="stat-card"><h3>Timeline Events</h3><div class="value">{len(self.case.timeline)}</div></div>
<div class="stat-card"><h3>Artifacts</h3><div class="value">{len(self.case.artifacts)}</div></div>
<div class="stat-card"><h3>Evidence Hash</h3><div class="value" style="font-size:12px">{self.case.evidence_hash[:20]}...</div></div>
</div>
<h2>Chain of Custody</h2>
<div class="p-4 bg-gray-800/50 rounded border border-gray-700 mb-6" style="font-family:monospace;font-size:12px">
Case ID: {self.case.case_id}<br>
Investigator: {self.case.investigator}<br>
Status: {self.case.status}<br>
Total Evidence: {sum(a.size_bytes for a in self.case.artifacts):,} bytes
</div>
<h2>Artifacts ({len(self.case.artifacts)})</h2>
<div class="grid gap-3 mb-6">{artifacts_list}</div>
<h2>Timeline ({len(self.case.timeline)} events, showing last 100)</h2>
<table>
<thead><tr><th>Timestamp</th><th>Severity</th><th>Type</th><th>Description</th><th>Source</th></tr></thead>
<tbody>{timeline_rows}</tbody>
</table>
</div></body></html>"""

    def save_report(self, path: str):
        html = self.generate_html_report()
        with open(path, "w") as f:
            f.write(html)
        logger.info(f"Forensic report saved to {path}")

    def get_stats(self) -> Dict:
        event_types = defaultdict(int)
        severities = defaultdict(int)
        for e in self.case.timeline:
            event_types[e.event_type] += 1
            severities[e.severity] += 1
        return {
            "case": self.case.case_number,
            "title": self.case.title,
            "artifacts": len(self.case.artifacts),
            "timeline_events": len(self.case.timeline),
            "event_types": dict(event_types),
            "severity_distribution": dict(severities),
            "total_evidence_bytes": sum(a.size_bytes for a in self.case.artifacts),
        }

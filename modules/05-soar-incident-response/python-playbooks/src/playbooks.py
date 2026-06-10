"""
SENTINEL — SOAR Incident Response Playbooks
=============================================
Automated incident response playbooks for common security scenarios.

Playbooks:
    1. C2 Blocking: Block communication to known C2 infrastructure
    2. Port Scan Investigation: Investigate and block scanning IPs
    3. Malware Containment: Isolate infected endpoints
    4. Data Exfil Response: Block data exfiltration paths
    5. Brute Force Mitigation: Block and investigate brute force sources

Each playbook returns actions to execute (firewall blocks, host isolation, etc.).
"""

import json
import time
import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

logger = logging.getLogger("sentinel.soar")


class ActionType(Enum):
    FIREWALL_BLOCK = "firewall_block"
    HOST_ISOLATE = "host_isolate"
    PROCESS_KILL = "process_kill"
    SERVICE_STOP = "service_stop"
    ACCOUNT_DISABLE = "account_disable"
    EMAIL_QUARANTINE = "email_quarantine"
    DNS_SINKHOLE = "dns_sinkhole"
    ALERT_CREATE = "alert_create"
    TICKET_CREATE = "ticket_create"
    INVESTIGATION_START = "investigation_start"


@dataclass
class PlaybookAction:
    action_type: ActionType
    target: str
    params: Dict[str, Any] = field(default_factory=dict)
    description: str = ""
    rollback_command: Optional[str] = None
    priority: int = 5
    requires_approval: bool = False


@dataclass
class PlaybookResult:
    playbook_name: str
    incident_id: str
    started_at: float
    completed_at: float
    success: bool
    actions_taken: List[PlaybookAction]
    summary: str
    error: Optional[str] = None


class Incident:
    def __init__(self, incident_id: str, title: str, severity: str,
                 source_ip: str, alert_type: str, description: str):
        self.id = incident_id
        self.title = title
        self.severity = severity
        self.source_ip = source_ip
        self.alert_type = alert_type
        self.description = description
        self.created_at = time.time()
        self.tags: List[str] = []


class Playbook:
    def __init__(self, name: str, description: str, mitre_techniques: List[str],
                 severity_threshold: str = "medium"):
        self.name = name
        self.description = description
        self.mitre_techniques = mitre_techniques
        self.severity_threshold = severity_threshold

    def execute(self, incident: Incident) -> PlaybookResult:
        raise NotImplementedError


class C2BlockingPlaybook(Playbook):
    def __init__(self):
        super().__init__(
            name="C2 Communication Blocking",
            description="Block communication to known command & control infrastructure",
            mitre_techniques=["T1071", "T1572"],
            severity_threshold="high",
        )

    def execute(self, incident: Incident) -> PlaybookResult:
        start = time.time()
        actions = [
            PlaybookAction(
                ActionType.FIREWALL_BLOCK, target=incident.source_ip,
                params={"direction": "outbound", "protocol": "any", "port": "any"},
                description=f"Block outbound traffic from {incident.source_ip} to C2",
                priority=9, requires_approval=True,
            ),
            PlaybookAction(
                ActionType.HOST_ISOLATE, target=incident.source_ip,
                params={"method": "network_isolation"},
                description=f"Isolate host {incident.source_ip} for investigation",
                priority=8,
            ),
            PlaybookAction(
                ActionType.DNS_SINKHOLE, target="known_c2_domains",
                params={"action": "sinkhole"},
                description="Sinkhole known C2 domains", priority=7,
            ),
            PlaybookAction(
                ActionType.INVESTIGATION_START, target=incident.source_ip,
                params={"playbook": "c2_investigation"},
                description="Start C2 deep investigation", priority=6,
            ),
        ]
        return PlaybookResult(
            playbook_name=self.name, incident_id=incident.id,
            started_at=start, completed_at=time.time(), success=True,
            actions_taken=actions,
            summary=f"C2 blocking executed for {incident.source_ip} — "
                    f"{len(actions)} actions ({sum(1 for a in actions if a.requires_approval)} need approval)",
        )


class PortScanInvestigationPlaybook(Playbook):
    def __init__(self):
        super().__init__(
            name="Port Scan Investigation",
            description="Investigate and block port scanning sources",
            mitre_techniques=["T1046"],
            severity_threshold="medium",
        )

    def execute(self, incident: Incident) -> PlaybookResult:
        start = time.time()
        actions = [
            PlaybookAction(
                ActionType.FIREWALL_BLOCK, target=incident.source_ip,
                params={"direction": "inbound", "protocol": "TCP"},
                description=f"Block inbound TCP from scanning IP {incident.source_ip}",
                priority=7,
            ),
            PlaybookAction(
                ActionType.INVESTIGATION_START, target=incident.source_ip,
                params={"playbook": "port_scan_investigation"},
                description="Investigate scanning source", priority=5,
            ),
        ]
        return PlaybookResult(
            playbook_name=self.name, incident_id=incident.id,
            started_at=start, completed_at=time.time(), success=True,
            actions_taken=actions,
            summary=f"Port scan: {incident.source_ip} blocked and queued",
        )


class MalwareContainmentPlaybook(Playbook):
    def __init__(self):
        super().__init__(
            name="Malware Containment",
            description="Isolate and contain infected endpoint",
            mitre_techniques=["T1204", "T1059"],
            severity_threshold="high",
        )

    def execute(self, incident: Incident) -> PlaybookResult:
        start = time.time()
        actions = [
            PlaybookAction(
                ActionType.HOST_ISOLATE, target=incident.source_ip,
                params={"method": "full_isolation"},
                description=f"Full network isolation of {incident.source_ip}",
                priority=9, requires_approval=True,
            ),
            PlaybookAction(
                ActionType.PROCESS_KILL, target=incident.source_ip,
                params={"processes": ["powershell.exe", "cmd.exe", "wscript.exe"]},
                description="Kill suspicious processes", priority=8,
            ),
            PlaybookAction(
                ActionType.INVESTIGATION_START, target=incident.source_ip,
                params={"playbook": "malware_analysis"},
                description="Start malware analysis", priority=7,
            ),
        ]
        return PlaybookResult(
            playbook_name=self.name, incident_id=incident.id,
            started_at=start, completed_at=time.time(), success=True,
            actions_taken=actions,
            summary=f"Malware containment: {incident.source_ip} isolated",
        )


class SOAREngine:
    """Orchestrates incident response playbooks."""

    def __init__(self):
        self._playbooks: Dict[str, Playbook] = {
            "c2_blocking": C2BlockingPlaybook(),
            "port_scan": PortScanInvestigationPlaybook(),
            "malware": MalwareContainmentPlaybook(),
        }
        self._execution_history: List[PlaybookResult] = []
        self._active_incidents: Dict[str, Incident] = {}

    def register_playbook(self, name: str, playbook: Playbook):
        self._playbooks[name] = playbook

    def create_incident(self, title: str, severity: str, source_ip: str,
                        alert_type: str, description: str) -> Incident:
        incident_id = f"INC-{int(time.time())}-{len(self._active_incidents) + 1:04d}"
        incident = Incident(incident_id, title, severity, source_ip, alert_type, description)
        self._active_incidents[incident_id] = incident
        logger.info(f"Created incident {incident_id}: {title} [{severity}]")
        return incident

    def execute_playbook(self, playbook_name: str, incident_id: str) -> Optional[PlaybookResult]:
        if playbook_name not in self._playbooks:
            logger.error(f"Playbook '{playbook_name}' not found")
            return None
        if incident_id not in self._active_incidents:
            logger.error(f"Incident '{incident_id}' not found")
            return None
        playbook = self._playbooks[playbook_name]
        incident = self._active_incidents[incident_id]
        result = playbook.execute(incident)
        self._execution_history.append(result)
        logger.info(f"Playbook '{playbook_name}' executed for {incident_id}")
        return result

    def auto_assign(self, incident_id: str) -> List[PlaybookResult]:
        incident = self._active_incidents.get(incident_id)
        if not incident:
            return []
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        results = []
        for name, playbook in self._playbooks.items():
            ps = severity_order.get(playbook.severity_threshold, 3)
            s = severity_order.get(incident.severity, 3)
            if s <= ps:
                result = self.execute_playbook(name, incident_id)
                if result:
                    results.append(result)
        return results

    def get_stats(self) -> Dict:
        severities = {}
        for inc in self._active_incidents.values():
            severities[inc.severity] = severities.get(inc.severity, 0) + 1
        return {
            "active_incidents": len(self._active_incidents),
            "total_executions": len(self._execution_history),
            "severity_distribution": severities,
            "playbooks": list(self._playbooks.keys()),
            "recent_results": [
                {"playbook": r.playbook_name, "incident": r.incident_id,
                 "success": r.success, "actions": len(r.actions_taken),
                 "summary": r.summary}
                for r in self._execution_history[-5:]
            ],
        }

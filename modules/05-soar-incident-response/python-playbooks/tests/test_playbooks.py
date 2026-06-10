"""Tests for the SOAR Incident Response Playbooks."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.playbooks import (
    SOAREngine, C2BlockingPlaybook, PortScanInvestigationPlaybook,
    MalwareContainmentPlaybook, Incident, ActionType, PlaybookResult,
)


def test_create_incident():
    engine = SOAREngine()
    inc = engine.create_incident("Test C2", "critical", "10.0.0.15",
                                 "malware_c2", "C2 beacon detected")
    assert inc.id.startswith("INC-")
    assert inc.severity == "critical"
    assert inc.source_ip == "10.0.0.15"


def test_execute_c2_playbook():
    engine = SOAREngine()
    inc = engine.create_incident("C2 Beacon", "critical", "10.0.0.15",
                                 "malware_c2", "C2 communication detected")
    result = engine.execute_playbook("c2_blocking", inc.id)
    assert result is not None
    assert result.success is True
    assert len(result.actions_taken) >= 3


def test_execute_port_scan_playbook():
    engine = SOAREngine()
    inc = engine.create_incident("Port Scan", "high", "45.33.32.156",
                                 "port_scan", "Port scan detected")
    result = engine.execute_playbook("port_scan", inc.id)
    assert result is not None
    assert result.success is True
    assert any(a.action_type == ActionType.FIREWALL_BLOCK for a in result.actions_taken)


def test_execute_malware_playbook():
    engine = SOAREngine()
    inc = engine.create_incident("Malware", "critical", "10.0.0.50",
                                 "malware", "Malware detected")
    result = engine.execute_playbook("malware", inc.id)
    assert result is not None
    assert result.success is True
    assert any(a.action_type == ActionType.HOST_ISOLATE for a in result.actions_taken)


def test_unknown_playbook_returns_none():
    engine = SOAREngine()
    result = engine.execute_playbook("nonexistent", "INC-001")
    assert result is None


def test_unknown_incident_returns_none():
    engine = SOAREngine()
    result = engine.execute_playbook("c2_blocking", "INC-9999")
    assert result is None


def test_auto_assign_critical():
    engine = SOAREngine()
    inc = engine.create_incident("Critical Incident", "critical", "10.0.0.1",
                                 "malware_c2", "Critical alert")
    results = engine.auto_assign(inc.id)
    # Should execute all playbooks with threshold <= critical
    assert len(results) >= 2  # at least port_scan + c2_blocking trigger


def test_auto_assign_low():
    engine = SOAREngine()
    inc = engine.create_incident("Low Incident", "low", "10.0.0.1",
                                 "info", "Low severity")
    results = engine.auto_assign(inc.id)
    # Low severity should not trigger any high/critical playbooks
    assert len(results) == 0


def test_playbook_actions_have_priority():
    engine = SOAREngine()
    inc = engine.create_incident("Test", "critical", "10.0.0.1",
                                 "malware_c2", "Test")
    result = engine.execute_playbook("c2_blocking", inc.id)
    assert all(1 <= a.priority <= 10 for a in result.actions_taken)


def test_c2_playbook_requires_approval():
    playbook = C2BlockingPlaybook()
    inc = Incident("INC-001", "C2 Test", "high", "10.0.0.1",
                   "malware_c2", "C2 test")
    result = playbook.execute(inc)
    assert any(a.requires_approval for a in result.actions_taken)


def test_register_custom_playbook():
    from src.playbooks import Playbook
    engine = SOAREngine()
    custom = Playbook("Custom", "Custom playbook", ["T9999"], "medium")
    engine.register_playbook("custom", custom)


def test_get_stats():
    engine = SOAREngine()
    inc = engine.create_incident("Test", "high", "10.0.0.1",
                                 "port_scan", "Test")
    engine.execute_playbook("port_scan", inc.id)
    stats = engine.get_stats()
    assert stats["active_incidents"] >= 1
    assert stats["total_executions"] >= 1
    assert "playbooks" in stats

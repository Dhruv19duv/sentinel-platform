"""Tests for the Digital Forensics Analyzer."""

import sys
import os
import tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.analyzer import ForensicAnalyzer, TimelineEvent, Artifact, ForensicsCase


def test_create_case():
    fa = ForensicAnalyzer("Test Investigation")
    assert fa.case.title == "Test Investigation"
    assert fa.case.status == "open"
    assert fa.case.case_number.startswith("FR-")


def test_add_timeline_event():
    fa = ForensicAnalyzer("Test")
    # Need an artifact first for artifact_id reference
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"test data")
        temp_path = f.name
    fa.add_artifact(temp_path, "test")
    evt = fa.add_timeline_event(1000000.0, "file_created", "filesystem",
                                "File created: /tmp/test.txt")
    assert evt.event_type == "file_created"
    assert evt.severity == "info"
    os.unlink(temp_path)


def test_add_file_event():
    fa = ForensicAnalyzer("Test")
    evt = fa.add_file_event(2000000.0, "/etc/passwd", "modified")
    assert "modified" in evt.description


def test_add_process_event():
    fa = ForensicAnalyzer("Test")
    evt = fa.add_process_event(3000000.0, 1234, "powershell.exe", "explorer.exe")
    assert "powershell.exe" in evt.description
    assert evt.severity == "medium"


def test_add_network_event():
    fa = ForensicAnalyzer("Test")
    evt = fa.add_network_event(4000000.0, "10.0.0.1", "185.234.72.18", 4444, "TCP")
    assert "185.234.72.18" in evt.description
    assert evt.severity == "high"  # Port 4444 is suspicious


def test_generate_timeline():
    fa = ForensicAnalyzer("Test")
    fa.add_file_event(3000000.0, "/tmp/a", "created")
    fa.add_file_event(1000000.0, "/tmp/b", "created")
    fa.add_file_event(2000000.0, "/tmp/c", "modified")
    timeline = fa.generate_timeline()
    assert len(timeline) == 3
    # Should be sorted by timestamp
    assert timeline[0].timestamp == 1000000.0
    assert timeline[2].timestamp == 3000000.0


def test_generate_html_report():
    fa = ForensicAnalyzer("Test Case")
    fa.add_file_event(1000000.0, "/tmp/test.txt", "created")
    fa.add_process_event(2000000.0, 4567, "cmd.exe")
    html = fa.generate_html_report()
    assert "<!DOCTYPE html>" in html
    assert "SENTINEL" in html
    assert "Test Case" in html
    assert "Timeline" in html


def test_artifact_hash():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(b"hello world")
        temp_path = f.name
    fa = ForensicAnalyzer("Hash Test")
    art = fa.add_artifact(temp_path, "test")
    assert len(art.hash_sha256) == 64
    assert art.size_bytes == 11
    os.unlink(temp_path)


def test_evidence_hash():
    fa = ForensicAnalyzer("Evidence Test")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(b"evidence1")
        p1 = f.name
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(b"evidence2")
        p2 = f.name
    fa.add_artifact(p1, "test")
    fa.add_artifact(p2, "test")
    assert len(fa.case.evidence_hash) == 64
    os.unlink(p1)
    os.unlink(p2)


def test_timeline_event_formatted_time():
    evt = TimelineEvent(
        timestamp=1000000000.0, event_type="test", source="test",
        description="test", artifact_id="ART-001",
    )
    assert "2001" in evt.formatted_time  # 1000000000 ≈ 2001-09-09


def test_severity_colors():
    fa = ForensicAnalyzer("Severity Test")
    evt_info = fa.add_timeline_event(1.0, "test", "src", "info", "info")
    evt_crit = fa.add_timeline_event(2.0, "test", "src", "critical", "critical")
    assert evt_info.severity == "info"
    assert evt_crit.severity == "critical"


def test_get_stats():
    fa = ForensicAnalyzer("Stats Test")
    fa.add_file_event(1.0, "/tmp/a", "created")
    fa.add_file_event(2.0, "/tmp/b", "modified")
    stats = fa.get_stats()
    assert stats["timeline_events"] == 2
    assert stats["title"] == "Stats Test"


def test_empty_forensics_case():
    fc = ForensicsCase(
        case_id="test", case_number="FR-TEST", title="Empty",
        description="", investigator="Tester", severity="low",
    )
    assert fc.evidence_hash is not None
    assert len(fc.artifacts) == 0

"""Tests for the SIEM AI Log Anomaly Detector."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import time
from src.detector import SIEMDetector, LogEvent, LogPreprocessor, MITRE_PATTERNS


def test_log_preprocessor_cleans_ip():
    pre = LogPreprocessor()
    result = pre.clean("Connection from 192.168.1.1 port 22")
    assert "<IP>" in result
    assert "192.168.1.1" not in result


def test_log_preprocessor_cleans_email():
    pre = LogPreprocessor()
    result = pre.clean("User admin@example.com logged in")
    assert "<EMAIL>" in result


def test_log_preprocessor_cleans_paths():
    pre = LogPreprocessor()
    result = pre.clean("File modified: /etc/shadow")
    assert "<PATH>" in result


def test_siem_detector_initial_state():
    d = SIEMDetector()
    stats = d.get_stats()
    assert stats["is_trained"] is False
    assert stats["total_events"] == 0


def test_signature_detection_invalid_credentials():
    d = SIEMDetector()
    log = LogEvent(time.time(), "10.0.0.50", "auth.log",
                   "Failed password for root from 45.33.32.156 port 22 ssh2")
    alerts = d.analyze(log)
    assert len(alerts) > 0
    assert alerts[0].mitre_technique in ("T1078", "T1110")


def test_signature_detection_sql_injection():
    d = SIEMDetector()
    log = LogEvent(time.time(), "10.0.0.80", "web.log",
                   "SQL injection detected: ' OR 1=1-- in login field")
    alerts = d.analyze(log)
    assert len(alerts) > 0
    assert alerts[0].mitre_technique == "T1505"


def test_signature_detection_credential_theft():
    d = SIEMDetector()
    log = LogEvent(time.time(), "10.0.0.15", "sysmon",
                   "Process access: lsass.exe by unknown process")
    alerts = d.analyze(log)
    assert len(alerts) > 0
    assert alerts[0].mitre_technique == "T1003"


def test_signature_detection_c2_beacon():
    d = SIEMDetector()
    log = LogEvent(time.time(), "10.0.0.15", "network",
                   "Outbound connection to known C2 server detected")
    alerts = d.analyze(log)
    assert len(alerts) > 0
    assert alerts[0].mitre_technique == "T1071"


def test_clean_log_no_alert():
    d = SIEMDetector()
    log = LogEvent(time.time(), "10.0.0.1", "syslog",
                   "User logged in successfully from 10.0.0.1")
    alerts = d.analyze(log)
    assert len(alerts) == 0


def test_mitre_patterns_coverage():
    assert len(MITRE_PATTERNS) >= 12
    for tech_id, rule in MITRE_PATTERNS.items():
        assert "pattern" in rule
        assert "severity" in rule
        assert "title" in rule


def test_collect_training_and_train():
    d = SIEMDetector()
    for i in range(150):
        log = LogEvent(time.time(), "10.0.0.1", "syslog",
                       f"Normal log entry number {i} from server")
        d.collect_training(log)
    result = d.train()
    assert result is True
    assert d.get_stats()["is_trained"] is True


def test_log_event_from_dict():
    log = LogEvent.from_dict({
        "timestamp": 1234567890.0,
        "source": "10.0.0.50",
        "source_type": "windows",
        "message": "Event ID 4625: Logon failure",
        "severity": "error",
    })
    assert log.source == "10.0.0.50"
    assert log.source_type == "windows"
    assert log.severity == "error"


def test_alert_dict_format():
    from src.detector import SIEMAlert
    alert = SIEMAlert(
        id="SIEM-001", alert_type="siem_correlation", severity="high",
        title="Test Alert", description="Test", timestamp=time.time(),
        source_ip="10.0.0.1", mitre_technique="T1078", confidence=0.85,
    )
    d = alert.dict()
    assert d["id"] == "SIEM-001"
    assert d["mitre_technique"] == "T1078"
    assert d["detection_method"] == "siem_ml"

"""
SENTINEL — SIEM AI Log Anomaly Detector
=========================================
Machine learning engine for log anomaly detection.

Two-stage detection:
1. Signature-based: 12 MITRE ATT&CK regex patterns
2. ML-based: TF-IDF + Isolation Forest for unknown anomalies

Usage:
    detector = SIEMDetector()
    detector.collect_training(log_event)  # Feed normal logs
    detector.train()                       # Train Isolation Forest
    alerts = detector.analyze(log_event)   # Detect anomalies
"""

import re
import json
import time
import hashlib
import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _utc_iso(ts=None):
    if ts is None:
        dt = datetime.now(timezone.utc)
    else:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.isoformat().replace('+00:00', 'Z')

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("sentinel.siem.ml")

# MITRE ATT&CK log signatures
MITRE_PATTERNS = {
    "T1078": {"pattern": r"(Failed|Invalid).*(login|password|credentials)", "severity": "high", "title": "Invalid Credentials"},
    "T1110": {"pattern": r"SSH.*(Failed|Invalid).*(root|admin)", "severity": "high", "title": "Brute Force Attempt"},
    "T1059": {"pattern": r"powershell.*-exec|cmd.*/c|bash.*-c|wscript|python.*-c", "severity": "medium", "title": "Script Execution"},
    "T1505": {"pattern": r"SQL.*injection|UNION.*SELECT|' OR 1=1|NoSQL.*injection", "severity": "critical", "title": "Injection Attack"},
    "T1048": {"pattern": r"(curl|wget|nc|scp).*(http|ftp|tcp|ssh)", "severity": "high", "title": "Data Exfiltration Tool"},
    "T1003": {"pattern": r"lsass|mimikatz|secretsdump|hashcat|sam\.dll", "severity": "critical", "title": "Credential Theft"},
    "T1566": {"pattern": r"phishing|suspicious.*(attachment|link)|malicious.*URL", "severity": "high", "title": "Phishing Attempt"},
    "T1190": {"pattern": r"(CVE-\d{4}-\d{4,7})|exploit.*attempt|vuln.*scan", "severity": "critical", "title": "Exploit Attempt"},
    "T1574": {"pattern": r"DLL.*inject|process.*hollow|code.*inject", "severity": "critical", "title": "Code Injection"},
    "T1021": {"pattern": r"RDP.*(connection|login)|winrm|psremote|mstsc", "severity": "medium", "title": "Remote Access"},
    "T1090": {"pattern": r"proxy|tor|socks|vpn.*connect|tunnel|ngrok", "severity": "medium", "title": "Proxy/Tunnel"},
    "T1071": {"pattern": r"(C2|beacon|call.?home|reverse.*shell|callback)", "severity": "critical", "title": "C2 Beacon"},
}


@dataclass
class LogEvent:
    timestamp: float
    source: str
    source_type: str
    message: str
    severity: str = "info"
    raw_data: Dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Dict) -> "LogEvent":
        return cls(
            timestamp=d.get("timestamp", time.time()),
            source=d.get("source", "unknown"),
            source_type=d.get("source_type", "syslog"),
            message=d.get("message", ""),
            severity=d.get("severity", "info"),
            raw_data=d.get("raw_data", {}),
        )


@dataclass
class SIEMAlert:
    id: str
    alert_type: str
    severity: str
    title: str
    description: str
    timestamp: float
    source_ip: str
    mitre_technique: Optional[str] = None
    confidence: float = 0.0

    def dict(self) -> Dict:
        return {
            "id": self.id,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "timestamp": _utc_iso(self.timestamp),
            "source_ip": self.source_ip,
            "mitre_technique": self.mitre_technique,
            "confidence": self.confidence,
            "detection_method": "siem_ml",
        }


class LogPreprocessor:
    """Normalizes log messages by replacing variable data with tokens."""

    def __init__(self):
        self._ip = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        self._ts = re.compile(r'\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}')
        self._path = re.compile(r'(/[a-zA-Z0-9._-]+)+')
        self._hash = re.compile(r'[a-f0-9]{32,64}')
        self._email = re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+')
        self._num = re.compile(r'\b\d+\b')

    def clean(self, message: str) -> str:
        msg = message.lower()
        msg = self._ip.sub('<IP>', msg)
        msg = self._ts.sub('<TS>', msg)
        msg = self._path.sub('<PATH>', msg)
        msg = self._hash.sub('<HASH>', msg)
        msg = self._email.sub('<EMAIL>', msg)
        msg = self._num.sub('<NUM>', msg)
        return msg


class SIEMDetector:
    def __init__(self):
        self._vectorizer = TfidfVectorizer(max_features=5000, ngram_range=(1, 3))
        self._model: Optional[IsolationForest] = None
        self._preprocessor = LogPreprocessor()
        self._is_trained = False
        self._training_data: List[str] = []
        self._alert_counter = 0
        self._total_events = 0
        self._anomaly_count = 0

    def _gen_id(self) -> str:
        self._alert_counter += 1
        return f"SIEM-{int(time.time())}-{self._alert_counter:04d}"

    def _signature_check(self, log: LogEvent) -> Optional[SIEMAlert]:
        msg = log.message.lower()
        for tech_id, rule in MITRE_PATTERNS.items():
            if re.search(rule["pattern"], msg, re.IGNORECASE):
                return SIEMAlert(
                    id=self._gen_id(),
                    alert_type="siem_correlation",
                    severity=rule["severity"],
                    title=rule["title"],
                    description=f"[{tech_id}] {rule['title']}: {log.source} - {msg[:200]}",
                    timestamp=log.timestamp,
                    source_ip=log.source,
                    mitre_technique=tech_id,
                    confidence=0.85,
                )
        return None

    def collect_training(self, log: LogEvent):
        cleaned = self._preprocessor.clean(log.message)
        self._training_data.append(cleaned)
        if len(self._training_data) > 50000:
            self._training_data.pop(0)

    def train(self) -> bool:
        if len(self._training_data) < 100:
            logger.warning(f"SIEM ML: need 100+ samples (got {len(self._training_data)})")
            return False
        X = self._vectorizer.fit_transform(self._training_data).toarray()
        self._model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1)
        self._model.fit(X)
        self._is_trained = True
        logger.info(f"SIEM ML trained: {len(self._training_data)} samples, {X.shape[1]} features")
        return True

    def analyze(self, log: LogEvent) -> List[SIEMAlert]:
        alerts: List[SIEMAlert] = []
        self._total_events += 1

        # Stage 1: Signature
        sig = self._signature_check(log)
        if sig:
            alerts.append(sig)

        # Stage 2: ML anomaly
        if self._is_trained and self._model:
            cleaned = self._preprocessor.clean(log.message)
            try:
                X = self._vectorizer.transform([cleaned]).toarray()
                score = self._model.decision_function(X)[0]
                normalized = 1.0 - (score + 0.5)
                if normalized > 0.7:
                    self._anomaly_count += 1
                    alerts.append(SIEMAlert(
                        id=self._gen_id(),
                        alert_type="log_anomaly",
                        severity="medium",
                        title="Anomalous Log Pattern",
                        description=f"ML anomaly score {normalized:.2f} from {log.source}",
                        timestamp=log.timestamp,
                        source_ip=log.source,
                        mitre_technique="T1071",
                        confidence=float(normalized),
                    ))
            except Exception as e:
                logger.debug(f"ML error: {e}")

        return alerts

    def get_stats(self) -> Dict:
        return {
            "is_trained": self._is_trained,
            "total_events": self._total_events,
            "anomalies": self._anomaly_count,
            "anomaly_rate": round(self._anomaly_count / max(self._total_events, 1), 4),
            "training_samples": len(self._training_data),
        }

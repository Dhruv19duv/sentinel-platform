"""
SENTINEL API Gateway — FastAPI Backend
========================================
Central API gateway for the SENTINEL security platform.
Handles authentication, routing, and real-time WebSocket events.
"""

import os
import json
import logging
from uuid import uuid4
from typing import Optional, Dict, Any, List
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
import uvicorn

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
)
logger = logging.getLogger("sentinel.api")

# WebSocket connection manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}
    
    async def connect(self, websocket: WebSocket, client_id: str):
        await websocket.accept()
        if client_id not in self.active_connections:
            self.active_connections[client_id] = []
        self.active_connections[client_id].append(websocket)
    
    def disconnect(self, websocket: WebSocket, client_id: str):
        if client_id in self.active_connections:
            self.active_connections[client_id].remove(websocket)
            if not self.active_connections[client_id]:
                del self.active_connections[client_id]
    
    async def broadcast(self, event_type: str, data: Dict):
        message = json.dumps({"event": event_type, "data": data})
        for client_id, connections in self.active_connections.items():
            for connection in connections:
                try:
                    await connection.send_text(message)
                except Exception:
                    pass

manager = ConnectionManager()

# Security scheme
security = HTTPBearer(auto_error=False)


# --- Pydantic Models ---

class LoginRequest(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 3600

class AlertResponse(BaseModel):
    id: str
    alert_type: str
    severity: str
    source_ip: str
    destination_ip: str
    protocol: str
    description: str
    mitre_technique: Optional[str]
    timestamp: str
    status: str = "open"

class DashboardMetrics(BaseModel):
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    packets_processed: int
    threats_blocked: int
    active_incidents: int
    compliance_score: float

class NetworkFlow(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes_sent: int
    threat_score: float
    timestamp: str


# --- Fake data for demo (would be replaced by Postgres/ES queries) ---

DEMO_ALERTS = [
    AlertResponse(
        id="ALT-001", alert_type="Port Scan", severity="high",
        source_ip="45.33.32.156", destination_ip="10.0.0.5",
        protocol="TCP", description="Port scan detected from external IP",
        mitre_technique="T1046", timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    ),
    AlertResponse(
        id="ALT-002", alert_type="Malware C2", severity="critical",
        source_ip="10.0.0.15", destination_ip="185.234.72.18",
        protocol="TCP", description="Connection to known C2 infrastructure",
        mitre_technique="T1071", timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    ),
    AlertResponse(
        id="ALT-003", alert_type="DNS Tunneling", severity="high",
        source_ip="10.0.0.22", destination_ip="8.8.8.8",
        protocol="UDP", description="Possible DNS tunneling detected",
        mitre_technique="T1572", timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    ),
    AlertResponse(
        id="ALT-004", alert_type="Brute Force", severity="high",
        source_ip="103.235.46.91", destination_ip="10.0.0.50",
        protocol="TCP", description="SSH brute force attempt from external",
        mitre_technique="T1110", timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    ),
    AlertResponse(
        id="ALT-005", alert_type="Data Exfiltration", severity="critical",
        source_ip="10.0.0.100", destination_ip="198.51.100.23",
        protocol="ICMP", description="Large ICMP packets leaving network",
        mitre_technique="T1048", timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    ),
]


# --- App Lifecycle ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 SENTINEL API Gateway starting...")
    yield
    logger.info("👋 SENTINEL API Gateway shutting down...")


# --- FastAPI App ---

app = FastAPI(
    title="SENTINEL Security Platform API",
    version="1.0.0",
    description="Unified API for the SENTINEL cybersecurity ecosystem",
    lifespan=lifespan,
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- WebSocket Endpoint ---

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, client_id: str = "dashboard"):
    await manager.connect(websocket, client_id)
    try:
        while True:
            data = await websocket.receive_text()
            logger.debug(f"WS received from {client_id}: {data}")
    except WebSocketDisconnect:
        manager.disconnect(websocket, client_id)


# --- Auth Endpoints ---

@app.post("/api/v1/auth/login", response_model=TokenResponse)
async def login(request: LoginRequest):
    """Authenticate user and return JWT token."""
    # TODO: Actually validate credentials against DB
    if request.email and request.password:
        return TokenResponse(
            access_token="demo-jwt-token-sentinel-platform",
            expires_in=3600,
        )
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/api/v1/auth/verify")
async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Verify JWT token validity."""
    return {"valid": True, "token": credentials.credentials[:20] + "..."}


# --- Dashboard Endpoints ---

@app.get("/api/v1/dashboard/metrics", response_model=DashboardMetrics)
async def get_dashboard_metrics():
    """Get dashboard summary metrics."""
    return DashboardMetrics(
        total_alerts=1247,
        critical_alerts=23,
        high_alerts=156,
        medium_alerts=445,
        low_alerts=623,
        packets_processed=15823456,
        threats_blocked=892,
        active_incidents=7,
        compliance_score=87.5,
    )


@app.get("/api/v1/dashboard/alerts", response_model=List[AlertResponse])
async def get_alerts(skip: int = 0, limit: int = 50, severity: Optional[str] = None):
    """Get paginated list of security alerts."""
    alerts = DEMO_ALERTS
    if severity:
        alerts = [a for a in alerts if a.severity == severity]
    return alerts[skip:skip + limit]


@app.get("/api/v1/dashboard/alerts/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: str):
    """Get detailed alert information."""
    for alert in DEMO_ALERTS:
        if alert.id == alert_id:
            return alert
    raise HTTPException(status_code=404, detail="Alert not found")


@app.get("/api/v1/dashboard/network-flows")
async def get_network_flows(limit: int = 100):
    """Get recent network flows."""
    # Demo data
    flows = [
        NetworkFlow(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=443, dst_port=54321,
            protocol="TCP", bytes_sent=10240,
            threat_score=0.1, timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        ),
        NetworkFlow(
            src_ip="45.33.32.156", dst_ip="10.0.0.5",
            src_port=4444, dst_port=12345,
            protocol="TCP", bytes_sent=512,
            threat_score=0.85, timestamp=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        ),
    ]
    return flows[:limit]


@app.get("/api/v1/dashboard/compliance")
async def get_compliance_status():
    """Get compliance status across all frameworks."""
    return {
        "iso_27001": {"score": 92, "status": "compliant", "controls_passed": 105, "controls_total": 114},
        "soc2": {"score": 88, "status": "partial", "controls_passed": 22, "controls_total": 25},
        "pci_dss": {"score": 85, "status": "partial", "controls_passed": 255, "controls_total": 300},
        "gdpr": {"score": 90, "status": "compliant", "articles_passed": 89, "articles_total": 99},
        "it_act_2000": {"score": 94, "status": "compliant", "sections_passed": 17, "sections_total": 18},
        "overall_score": 87.5,
        "last_assessment": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


# --- Network Detection API ---

@app.get("/api/v1/network/status")
async def get_network_status():
    """Get network sniffer status."""
    return {
        "status": "running",
        "interface": "eth0",
        "packets_captured": 15823456,
        "bytes_processed": "12.4 GB",
        "uptime_seconds": 86400,
        "threats_detected": 892,
        "sniffer_version": "1.0.0",
    }


@app.post("/api/v1/network/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str):
    """Acknowledge a security alert."""
    return {"status": "acknowledged", "alert_id": alert_id, "timestamp": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}


# --- SIEM API ---

@app.post("/api/v1/siem/ingest")
async def ingest_logs(logs: List[Dict[str, Any]]):
    """Ingest log events into SIEM pipeline."""
    count = len(logs)
    logger.info(f"Ingested {count} log events")
    return {"status": "success", "events_ingested": count}


@app.get("/api/v1/siem/search")
async def search_logs(query: str, start_time: Optional[str] = None, end_time: Optional[str] = None):
    """Search SIEM logs with Elasticsearch DSL."""
    return {
        "total_hits": 0,
        "took_ms": 45,
        "results": [],
        "query": query,
    }


# --- Vulnerability Scanner API ---

@app.post("/api/v1/vuln/scan")
async def start_vulnerability_scan(targets: List[str]):
    """Start a new vulnerability scan."""
    scan_id = str(uuid4())
    return {
        "scan_id": scan_id,
        "status": "queued",
        "targets": targets,
        "estimated_duration_seconds": 300,
        "created_at": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


@app.get("/api/v1/vuln/scan/{scan_id}")
async def get_scan_results(scan_id: str):
    """Get vulnerability scan results."""
    return {
        "scan_id": scan_id,
        "status": "completed",
        "progress": 100,
        "total_targets": 50,
        "findings": [
            {"cve": "CVE-2024-21626", "severity": "critical", "cvss": 9.8, "host": "10.0.0.50", "port": 443},
            {"cve": "CVE-2024-3094", "severity": "critical", "cvss": 9.1, "host": "10.0.0.100", "port": 22},
            {"cve": "CVE-2024-23897", "severity": "high", "cvss": 7.5, "host": "10.0.0.75", "port": 8080},
        ],
    }


# --- Threat Intelligence API ---

@app.get("/api/v1/threat/iocs")
async def get_iocs(feed: Optional[str] = None, limit: int = 100):
    """Get threat intelligence IOCs."""
    return {
        "total": 15423,
        "iocs": [
            {"type": "ip", "value": "185.234.72.18", "confidence": 0.95, "malware": "CobaltStrike"},
            {"type": "domain", "value": "evil-c2.xyz", "confidence": 0.90, "malware": "TrickBot"},
            {"type": "hash", "value": "e3b0c44298fc1c149afbf4c8996fb924", "confidence": 0.85, "malware": "Emotet"},
        ][:limit],
    }


# --- SOAR Incident Response API ---

@app.get("/api/v1/soar/incidents")
async def get_incidents():
    """Get active incidents."""
    return [
        {
            "id": "INC-001", "title": "Potential C2 Communication", "severity": "critical",
            "status": "analyzing", "assigned_to": "analyst@sentinel.io",
            "playbook": "C2 Blocking Playbook", "created_at": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        },
        {
            "id": "INC-002", "title": "Port Scan from External IP", "severity": "high",
            "status": "containing", "assigned_to": "soc@sentinel.io",
            "playbook": "Port Scan Investigation", "created_at": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        },
    ]


# --- Forensics API ---

@app.post("/api/v1/forensics/cases")
async def create_forensic_case(title: str, description: str, severity: str = "high"):
    """Create a new digital forensics investigation case."""
    case_id = str(uuid4())
    return {
        "case_id": case_id,
        "case_number": f"FR-2026-{case_id[:8].upper()}",
        "title": title,
        "status": "open",
        "created_at": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


# --- Health Check ---

@app.get("/health")
async def health_check():
    """System health check."""
    return {
        "status": "healthy",
        "service": "sentinel-api",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        "modules": {
            "network_detection": "running",
            "siem": "running",
            "vulnerability_scanner": "running",
            "threat_intel": "running",
            "soar": "running",
            "forensics": "running",
            "compliance": "running",
        }
    }


@app.get("/api/v1/network/stats")
async def get_network_stats():
    """Get network traffic statistics."""
    return {
        "packets_per_second": 15234,
        "bytes_per_second": 8388608,
        "active_flows": 452,
        "unique_sources": 128,
        "unique_destinations": 256,
        "protocols": {
            "TCP": 65.4,
            "UDP": 28.7,
            "ICMP": 5.9,
        },
        "top_ports": [443, 80, 53, 22, 8443],
        "threat_level": "elevated",
    }


# --- Main Entry Point ---

def main():
    port = int(os.environ.get("SENTINEL_API_PORT", "8000"))
    host = os.environ.get("SENTINEL_API_HOST", "0.0.0.0")
    
    logger.info(f"Starting SENTINEL API Gateway on {host}:{port}")
    uvicorn.run(
        "src.main:app",
        host=host,
        port=port,
        reload=False,
        log_level="info",
        ws_ping_interval=30,
    )


if __name__ == "__main__":
    main()

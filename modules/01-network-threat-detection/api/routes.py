"""
SENTINEL — API Route Handlers
==============================
FastAPI route definitions for the Network Threat Detection module.

Endpoints:
    GET    /health                    - System health check
    GET    /api/v1/network/stats      - Sniffer & detection stats
    GET    /api/v1/network/packets    - Recent packets (paginated)
    GET    /api/v1/network/alerts     - Threat alerts (paginated, filterable)
    PUT    /api/v1/network/alerts/{id} - Update alert status
    GET    /api/v1/network/detector   - Detection configuration
    PUT    /api/v1/network/detector   - Update detection parameters
    GET    /api/v1/network/flows      - Active network flows
    WS     /ws                        - Real-time event stream
"""

import time
import json
import logging
from typing import Optional, List
from datetime import datetime, timezone


def _utc_iso(dt=None):
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.isoformat().replace('+00:00', 'Z')

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query, HTTPException
from pydantic import ValidationError

from .models import (
    PacketResponse, PacketListResponse,
    AlertResponse, AlertListResponse, AlertActionRequest,
    SnifferStatusResponse, DetectionStatsResponse, DashboardMetrics,
    DetectionConfigUpdate, ConfigResponse, HealthResponse,
)
from sniffer.packet_sniffer import CapturedPacket, get_packet_buffer
from sniffer.feature_extractor import FeatureExtractor
from config import config

logger = logging.getLogger("sentinel.api")

# WebSocket connections for real-time streaming
active_websockets: list = []


def create_router(sniffer=None, sig_detector=None, anom_detector=None, db_manager=None, feature_extractor=None):
    """
    Factory function that creates API routes with injected dependencies.
    
    This allows the routes to access the running sniffer, detectors,
    and database without using global state.
    """
    router = APIRouter()
    
    # ── Store references ──────────────────────────────────────
    deps = {
        "sniffer": sniffer,
        "sig_detector": sig_detector,
        "anom_detector": anom_detector,
        "db": db_manager,
        "feature_extractor": feature_extractor,
    }
    
    # Track alerts in memory (backed by DB when available)
    alerts_buffer: list = []
    alert_id_counter: list = [0]  # mutable counter for closures
    
    
    # ── Helper: broadcast to all WebSocket clients ────────────
    async def broadcast(event_type: str, data: dict):
        """Send an event to all connected WebSocket clients."""
        message = json.dumps({"event": event_type, "data": data})
        dead_sockets = []
        for ws in active_websockets:
            try:
                await ws.send_text(message)
            except Exception:
                dead_sockets.append(ws)
        for ws in dead_sockets:
            active_websockets.remove(ws)
    
    
    # ── Helper: convert CapturedPacket to API response ────────
    def packet_to_response(p: CapturedPacket, idx: int = 0) -> PacketResponse:
        return PacketResponse(
            id=f"PKT-{int(p.timestamp * 1000)}-{idx}",
            timestamp=_utc_iso(datetime.fromtimestamp(p.timestamp, tz=timezone.utc)),
            src_ip=p.src_ip,
            dst_ip=p.dst_ip,
            src_port=p.src_port,
            dst_port=p.dst_port,
            protocol=p.protocol,
            packet_size=p.packet_size,
            payload_size=p.payload_size,
            ttl=p.ttl,
            flags=p.flags,
            is_anomaly=False,
            threat_score=0.0,
        )
    
    def alert_to_response(a) -> AlertResponse:
        return AlertResponse(
            id=a.id,
            alert_type=a.alert_type,
            severity=a.severity,
            title=a.title,
            description=a.description,
            timestamp=_utc_iso(datetime.fromtimestamp(a.timestamp, tz=timezone.utc)),
            source_ip=a.source_ip,
            destination_ip=a.destination_ip,
            protocol=a.protocol,
            source_port=a.source_port,
            destination_port=a.destination_port,
            mitre_technique=a.mitre_technique,
            confidence=a.confidence,
            detection_method=a.raw_data.get("method", "signature") if a.raw_data else "signature",
            status=a.status,
        )
    
    
    # ── Health Check ───────────────────────────────────────────
    @router.get("/health")
    async def health_check():
        sniffer_running = deps["sniffer"].is_running if deps["sniffer"] else False
        model_trained = deps["anom_detector"].is_trained if deps["anom_detector"] else False
        db_connected = deps["db"].is_connected if deps["db"] else False
        
        return HealthResponse(
            timestamp=_utc_iso(),
            sniffer_running=sniffer_running,
            model_trained=model_trained,
            database_connected=db_connected,
            uptime=deps["sniffer"].uptime if deps["sniffer"] else 0,
            packet_count=deps["sniffer"].packet_count if deps["sniffer"] else 0,
        )
    
    
    # ── Sniffer Status ─────────────────────────────────────────
    @router.get("/api/v1/network/stats", response_model=SnifferStatusResponse)
    async def get_stats():
        stats = deps["sniffer"].get_stats() if deps["sniffer"] else {
            "packets_captured": 0, "packets_per_second": 0,
            "bytes_processed": 0, "protocols": {},
            "uptime_seconds": 0, "interface": "unknown",
            "is_running": False,
        }
        return SnifferStatusResponse(**stats)
    
    
    # ── Recent Packets ────────────────────────────────────────
    @router.get("/api/v1/network/packets", response_model=PacketListResponse)
    async def get_packets(page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500)):
        packets = get_packet_buffer()
        total = len(packets)
        start = (page - 1) * page_size
        end = start + page_size
        
        # Return newest first (reversed)
        page_packets = list(reversed(packets))[start:end]
        
        return PacketListResponse(
            packets=[packet_to_response(p, i) for i, p in enumerate(page_packets)],
            total=total,
            page=page,
            page_size=page_size,
        )
    
    
    # ── Threat Alerts ─────────────────────────────────────────
    @router.get("/api/v1/network/alerts", response_model=AlertListResponse)
    async def get_alerts(
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=200),
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ):
        filtered = alerts_buffer
        
        if severity:
            filtered = [a for a in filtered if a.severity == severity]
        if status:
            filtered = [a for a in filtered if a.status == status]
        
        total = len(filtered)
        start = (page - 1) * page_size
        end = start + page_size
        page_alerts = filtered[start:end]
        
        return AlertListResponse(
            alerts=[alert_to_response(a) for a in page_alerts],
            total=total,
            page=page,
            page_size=page_size,
            filters={"severity": severity, "status": status},
        )
    
    @router.get("/api/v1/network/alerts/{alert_id}", response_model=AlertResponse)
    async def get_alert(alert_id: str):
        for a in alerts_buffer:
            if a.id == alert_id:
                return alert_to_response(a)
        raise HTTPException(status_code=404, detail="Alert not found")
    
    @router.put("/api/v1/network/alerts/{alert_id}")
    async def update_alert(alert_id: str, action: AlertActionRequest):
        for a in alerts_buffer:
            if a.id == alert_id:
                a.status = action.action
                return {"status": "ok", "message": f"Alert {alert_id} {action.action}d"}
        raise HTTPException(status_code=404, detail="Alert not found")
    
    
    # ── Dashboard Metrics ─────────────────────────────────────
    @router.get("/api/v1/network/dashboard", response_model=DashboardMetrics)
    async def get_dashboard():
        stats = deps["sniffer"].get_stats() if deps["sniffer"] else {}
        anom_stats = deps["anom_detector"].get_stats() if deps["anom_detector"] else {}
        
        critical = len([a for a in alerts_buffer if a.severity == "critical" and a.status == "open"])
        high = len([a for a in alerts_buffer if a.severity == "high" and a.status == "open"])
        
        # Count by attack type
        attack_types = {}
        for a in alerts_buffer:
            attack_types[a.alert_type] = attack_types.get(a.alert_type, 0) + 1
        
        return DashboardMetrics(
            packets_per_second=stats.get("packets_per_second", 0),
            active_alerts=len(alerts_buffer),
            critical_alerts=critical,
            threats_blocked=critical + high,
            total_packets=stats.get("packets_captured", 0),
            unique_flows=stats.get("unique_flows", 0),
            anomaly_score=anom_stats.get("anomaly_detection_rate", 0),
            top_protocols=stats.get("protocols", {}),
            top_attack_types=[
                {"type": k, "count": v}
                for k, v in sorted(attack_types.items(), key=lambda x: -x[1])[:5]
            ],
            recent_activity=[],
        )
    
    
    # ── Detection Configuration ───────────────────────────────
    @router.get("/api/v1/network/config", response_model=ConfigResponse)
    async def get_config():
        return ConfigResponse(
            sniffer_interface=config.sniffer.interface or "auto",
            port_scan_threshold=config.detector.port_scan_threshold,
            anomaly_threshold=config.detector.anomaly_threshold,
            ddos_threshold=config.detector.ddos_packet_threshold,
            alert_cooldown=config.detector.alert_cooldown,
            demo_mode=config.demo.enabled,
        )
    
    @router.put("/api/v1/network/config")
    async def update_config(update: DetectionConfigUpdate):
        if update.port_scan_threshold is not None:
            config.detector.port_scan_threshold = update.port_scan_threshold
        if update.anomaly_threshold is not None:
            config.detector.anomaly_threshold = update.anomaly_threshold
        if update.ddos_packet_threshold is not None:
            config.detector.ddos_packet_threshold = update.ddos_packet_threshold
        if update.alert_cooldown is not None:
            config.detector.alert_cooldown = update.alert_cooldown
        return {"status": "ok", "message": "Configuration updated"}
    
    
    # ── WebSocket: Real-Time Events ──────────────────────────
    @router.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await websocket.accept()
        active_websockets.append(websocket)
        logger.info(f"WebSocket client connected (total: {len(active_websockets)})")
        
        try:
            while True:
                # Keep connection alive by reading messages
                data = await websocket.receive_text()
                if data == "ping":
                    await websocket.send_text(json.dumps({"event": "pong"}))
        except WebSocketDisconnect:
            pass
        finally:
            if websocket in active_websockets:
                active_websockets.remove(websocket)
            logger.info(f"WebSocket client disconnected (remaining: {len(active_websockets)})")
    
    
    # ── Alert ingestion (called by engine, not exposed via HTTP) ──
    async def ingest_alert(alert) -> None:
        """Add an alert to the buffer and broadcast via WebSocket."""
        alerts_buffer.append(alert)
        
        # Also try to persist to database
        if deps["db"] and deps["db"].is_connected:
            try:
                await deps["db"].insert_alert({
                    "id": alert.id,
                    "alert_type": alert.alert_type,
                    "severity": alert.severity,
                    "title": alert.title,
                    "description": alert.description,
                    "timestamp": datetime.fromtimestamp(alert.timestamp, tz=timezone.utc),
                    "source_ip": alert.source_ip,
                    "destination_ip": alert.destination_ip,
                    "protocol": alert.protocol,
                    "source_port": alert.source_port,
                    "destination_port": alert.destination_port,
                    "mitre_technique": alert.mitre_technique,
                    "confidence": alert.confidence,
                    "detection_method": alert.raw_data.get("method", "signature") if alert.raw_data else "signature",
                    "raw_data": alert.raw_data,
                    "status": "open",
                })
            except Exception as e:
                logger.debug(f"DB insert failed: {e}")
        
        # Broadcast to WebSocket clients
        await broadcast("new_alert", alert_to_response(alert).model_dump())
        
        logger.info(f"Alert: [{alert.severity.upper()}] {alert.title} — {alert.source_ip} → {alert.destination_ip}")
    
    
    # Register the ingestion function on the router for external access
    router.ingest_alert = ingest_alert
    
    return router

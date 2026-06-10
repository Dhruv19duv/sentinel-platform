"""
SENTINEL — API Data Models
===========================
Pydantic models for request/response validation and serialization.
These define the contract between the backend API and frontend dashboard.
"""

from typing import Dict, List, Optional
from datetime import datetime

from pydantic import BaseModel, Field


# ============================================================
# Packet Models
# ============================================================

class PacketResponse(BaseModel):
    """Serialized packet data sent to the frontend."""
    id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_size: int
    payload_size: int
    ttl: int
    flags: List[str]
    is_anomaly: bool
    threat_score: float = 0.0


class PacketListResponse(BaseModel):
    """Paginated list of packets."""
    packets: List[PacketResponse]
    total: int
    page: int
    page_size: int


# ============================================================
# Alert Models
# ============================================================

class AlertResponse(BaseModel):
    """Serialized threat alert for the dashboard."""
    id: str
    alert_type: str
    severity: str
    title: str
    description: str
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    mitre_technique: Optional[str] = None
    confidence: float = 0.0
    detection_method: str = "signature"  # signature or anomaly
    status: str = "open"


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""
    alerts: List[AlertResponse]
    total: int
    page: int
    page_size: int
    filters: Optional[Dict] = None


class AlertActionRequest(BaseModel):
    """Request to update alert status."""
    action: str = Field(..., pattern="^(acknowledge|resolve|dismiss)$")
    comment: Optional[str] = None


# ============================================================
# Stats Models
# ============================================================

class SnifferStatusResponse(BaseModel):
    """Current sniffer status."""
    is_running: bool
    interface: str
    packets_captured: int
    packets_per_second: float
    bytes_processed: int
    uptime_seconds: float
    protocols: Dict[str, int]


class DetectionStatsResponse(BaseModel):
    """Detection statistics."""
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    signature_alerts: int
    anomaly_alerts: int
    anomaly_detection_rate: float
    model_trained: bool
    training_samples: int


class DashboardMetrics(BaseModel):
    """Dashboard summary metrics."""
    packets_per_second: float
    active_alerts: int
    critical_alerts: int
    threats_blocked: int
    total_packets: int
    unique_flows: int
    anomaly_score: float
    top_protocols: Dict[str, float]
    top_attack_types: List[Dict]
    recent_activity: List[PacketResponse]


# ============================================================
# Settings Models
# ============================================================

class DetectionConfigUpdate(BaseModel):
    """Update detection configuration parameters."""
    port_scan_threshold: Optional[int] = None
    anomaly_threshold: Optional[float] = None
    ddos_packet_threshold: Optional[int] = None
    alert_cooldown: Optional[int] = None


class ConfigResponse(BaseModel):
    """Current configuration values."""
    sniffer_interface: str = "auto"
    port_scan_threshold: int = 50
    anomaly_threshold: float = 0.7
    ddos_threshold: int = 1000
    alert_cooldown: int = 30
    demo_mode: bool = True


# ============================================================
# Health Models
# ============================================================

class HealthResponse(BaseModel):
    """System health check response."""
    status: str = "healthy"
    module: str = "network-threat-detection"
    version: str = "1.0.0"
    timestamp: str
    sniffer_running: bool
    model_trained: bool
    database_connected: bool
    uptime: float
    packet_count: int

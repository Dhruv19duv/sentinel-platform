"""
SENTINEL — Database Schema
===========================
SQLAlchemy ORM models for Module 1: Network Threat Detection.

Tables:
    - captured_packets: Raw packet data (sampled for storage efficiency)
    - threat_alerts: Detected threats from both detectors
    - network_flows: Aggregated flow statistics
"""

import uuid
from datetime import datetime, timezone


def _utcnow():
    return datetime.now(timezone.utc)

from sqlalchemy import (
    Column, Integer, BigInteger, Float, String, Text, Boolean,
    DateTime, JSON, Index, UniqueConstraint, create_engine
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class CapturedPacketDB(Base):
    """Persistent storage for sampled packet data."""
    __tablename__ = "captured_packets"
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)  # IPv6 max 45 chars
    dst_ip = Column(String(45), nullable=False, index=True)
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0)
    protocol = Column(String(10), nullable=False, index=True)
    packet_size = Column(Integer, nullable=False)
    payload_size = Column(Integer, default=0)
    ttl = Column(Integer, default=64)
    flags = Column(JSON, default=list)  # TCP flags array
    is_ipv6 = Column(Boolean, default=False)
    mac_src = Column(String(17), nullable=True)
    mac_dst = Column(String(17), nullable=True)
    threat_score = Column(Float, default=0.0)
    is_anomaly = Column(Boolean, default=False)
    
    # Index for common queries
    __table_args__ = (
        Index("idx_packets_time_range", "timestamp", "src_ip", "dst_ip"),
        Index("idx_packets_protocol_time", "protocol", "timestamp"),
    )


class ThreatAlertDB(Base):
    """Detected threat alerts from all detection engines."""
    __tablename__ = "threat_alerts"
    
    id = Column(String(36), primary_key=True)
    alert_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    timestamp = Column(DateTime, nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    protocol = Column(String(10), nullable=False)
    source_port = Column(Integer, default=0)
    destination_port = Column(Integer, default=0)
    mitre_technique = Column(String(20), nullable=True)
    confidence = Column(Float, default=0.0)
    detection_method = Column(String(20), nullable=False)  # "signature" or "anomaly"
    raw_data = Column(JSON, nullable=True)  # Additional context
    status = Column(String(20), default="open", index=True)  # open, acknowledged, resolved
    acknowledged_by = Column(String(100), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    
    __table_args__ = (
        Index("idx_alerts_status_severity", "status", "severity", "timestamp"),
        Index("idx_alerts_source", "source_ip", "timestamp"),
    )


class NetworkFlowDB(Base):
    """Aggregated network flow statistics."""
    __tablename__ = "network_flows"
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(10), nullable=False)
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    total_packets = Column(BigInteger, default=0)
    total_bytes = Column(BigInteger, default=0)
    packets_per_second = Column(Float, default=0.0)
    bytes_per_second = Column(Float, default=0.0)
    mean_packet_size = Column(Float, default=0.0)
    threat_score = Column(Float, default=0.0)
    is_suspicious = Column(Boolean, default=False)
    
    __table_args__ = (
        UniqueConstraint("src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                         name="uq_network_flow_5tuple"),
        Index("idx_flows_time_range", "last_seen", "threat_score"),
    )


async def create_tables(engine) -> None:
    """Create all tables if they don't exist."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

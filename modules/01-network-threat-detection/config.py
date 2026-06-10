"""
SENTINEL — Module 1 Configuration
==================================
Centralized configuration with environment variable overrides.
"""

import os
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class SnifferConfig:
    """Packet sniffer configuration."""
    interface: Optional[str] = os.environ.get("SNIFFER_INTERFACE", None)  # None = auto-detect
    promiscuous: bool = os.environ.get("SNIFFER_PROMISCUOUS", "true").lower() == "true"
    capture_timeout: int = int(os.environ.get("SNIFFER_TIMEOUT", "0"))  # 0 = continuous
    max_packets: int = int(os.environ.get("SNIFFER_MAX_PACKETS", "0"))  # 0 = unlimited
    packet_buffer_size: int = int(os.environ.get("SNIFFER_BUFFER_SIZE", "1000"))
    bpf_filter: str = os.environ.get("SNIFFER_BPF_FILTER", "ip or arp")
    store_packets: bool = os.environ.get("SNIFFER_STORE_PACKETS", "true").lower() == "true"


@dataclass
class DetectorConfig:
    """Threat detection configuration."""
    # Signature detection
    port_scan_threshold: int = int(os.environ.get("DETECTOR_PORT_SCAN_THRESHOLD", "50"))
    port_scan_window: int = int(os.environ.get("DETECTOR_PORT_SCAN_WINDOW", "10"))  # seconds
    ddos_packet_threshold: int = int(os.environ.get("DETECTOR_DDOS_THRESHOLD", "1000"))
    ddos_window: int = int(os.environ.get("DETECTOR_DDOS_WINDOW", "5"))  # seconds
    suspicious_ports: List[int] = field(default_factory=lambda: [4444, 5555, 6666, 7777, 8443, 1337, 31337, 12345, 54321])

    # Anomaly detection
    anomaly_contamination: float = float(os.environ.get("DETECTOR_ANOMALY_CONTAMINATION", "0.1"))
    anomaly_threshold: float = float(os.environ.get("DETECTOR_ANOMALY_THRESHOLD", "0.7"))
    model_path: str = os.environ.get("DETECTOR_MODEL_PATH", "models/anomaly_detector.joblib")

    # General
    alert_cooldown: int = int(os.environ.get("DETECTOR_ALERT_COOLDOWN", "30"))  # seconds per source IP


@dataclass
class APIConfig:
    """API server configuration."""
    host: str = os.environ.get("API_HOST", "0.0.0.0")
    port: int = int(os.environ.get("API_PORT", "8000"))
    cors_origins: List[str] = field(default_factory=lambda: os.environ.get("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173").split(","))
    debug: bool = os.environ.get("API_DEBUG", "false").lower() == "true"
    workers: int = int(os.environ.get("API_WORKERS", "1"))


@dataclass
class DatabaseConfig:
    """PostgreSQL database configuration."""
    host: str = os.environ.get("DB_HOST", "localhost")
    port: int = int(os.environ.get("DB_PORT", "5432"))
    database: str = os.environ.get("DB_NAME", "sentinel")
    username: str = os.environ.get("DB_USER", "sentinel")
    password: str = os.environ.get("DB_PASSWORD", "sentinel")
    pool_size: int = int(os.environ.get("DB_POOL_SIZE", "10"))
    max_overflow: int = int(os.environ.get("DB_MAX_OVERFLOW", "20"))

    @property
    def url(self) -> str:
        return f"postgresql+asyncpg://{self.username}:{self.password}@{self.host}:{self.port}/{self.database}"

    @property
    def sync_url(self) -> str:
        return f"postgresql+psycopg2://{self.username}:{self.password}@{self.host}:{self.port}/{self.database}"


@dataclass
class DemoConfig:
    """Demo/simulation mode configuration."""
    enabled: bool = os.environ.get("DEMO_MODE", "true").lower() == "true"
    packets_per_second: int = int(os.environ.get("DEMO_PPS", "50"))
    attack_probability: float = float(os.environ.get("DEMO_ATTACK_PROB", "0.05"))
    duration_seconds: int = int(os.environ.get("DEMO_DURATION", "300"))
    inject_port_scans: bool = os.environ.get("DEMO_INJECT_PORT_SCANS", "true").lower() == "true"
    inject_ddos: bool = os.environ.get("DEMO_INJECT_DDOS", "true").lower() == "true"
    inject_malware: bool = os.environ.get("DEMO_INJECT_MALWARE", "true").lower() == "true"


@dataclass
class Config:
    """Root configuration."""
    sniffer: SnifferConfig = field(default_factory=SnifferConfig)
    detector: DetectorConfig = field(default_factory=DetectorConfig)
    api: APIConfig = field(default_factory=APIConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    demo: DemoConfig = field(default_factory=DemoConfig)


# Singleton config instance
config = Config()

"""
SENTINEL — Module 1: Network Threat Detection
==============================================
Real-time network packet sniffing, analysis, and threat detection engine.

Components:
    - sniffer:       Scapy-based packet capture with feature extraction
    - detector:      Signature + ML-based threat detection
    - api:           FastAPI REST + WebSocket server
    - database:      PostgreSQL persistence layer
    - demo:          Synthetic traffic generator for interviews/demos

Architecture:
    Packets → Feature Extraction → Signature Detection → Alert Generation → API → Dashboard
                                 → Anomaly Detection ↗
"""

__version__ = "1.0.0"

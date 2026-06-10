"""
SENTINEL — Packet Feature Extractor
=====================================
Transforms raw packet data into numerical feature vectors for ML-based
anomaly detection and statistical analysis.

Feature Engineering:
    - Per-packet features: size, ports, TTL, protocol, flags
    - Flow features: packets per second, bytes per second, connection rate
    - Statistical features: entropy, mean, std of packet sizes
    - Time-based features: inter-arrival times, burst detection
"""

import time
import math
import statistics
from typing import Dict, List, Optional, Tuple
from collections import defaultdict, deque
from dataclasses import dataclass, field

import numpy as np

from sniffer.packet_sniffer import CapturedPacket
from config import config

import logging

logger = logging.getLogger("sentinel.features")


@dataclass
class FlowFeatures:
    """
    Features extracted from a network flow (5-tuple).
    
    A flow is defined by (src_ip, dst_ip, src_port, dst_port, protocol).
    These features are updated incrementally as packets arrive.
    """
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    
    # Time-based features
    first_seen: float = 0.0
    last_seen: float = 0.0
    duration: float = 0.0
    inter_arrival_times: List[float] = field(default_factory=list)
    
    # Packet count features
    total_packets: int = 0
    total_bytes: int = 0
    packets_per_second: float = 0.0
    bytes_per_second: float = 0.0
    
    # Size-based features
    packet_sizes: List[int] = field(default_factory=list)
    mean_packet_size: float = 0.0
    std_packet_size: float = 0.0
    min_packet_size: float = 0.0
    max_packet_size: float = 0.0
    
    # Flag-based features
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    
    # Threat scoring
    threat_score: float = 0.0
    is_suspicious: bool = False


class FeatureExtractor:
    """
    Extracts numerical features from packet streams for ML detection.
    
    Maintains a sliding window of recent packets and flows, updating
    statistical features incrementally as new packets arrive.
    
    Usage:
        extractor = FeatureExtractor(window_seconds=60)
        extractor.update(packet)
        features = extractor.get_flow_features("10.0.0.1", "8.8.8.8")
        vector = extractor.get_feature_vector(packet)
    """
    
    # Names of features in the output vector (for model interpretability)
    FEATURE_NAMES = [
        "packet_size",
        "payload_ratio",
        "ttl",
        "src_port_entropy",
        "dst_port_entropy",
        "flow_packets_per_sec",
        "flow_bytes_per_sec",
        "flow_mean_packet_size",
        "flow_std_packet_size",
        "flow_duration",
        "inter_arrival_time",
        "syn_ratio",
        "rst_ratio",
        "unique_dst_ports_1min",
        "unique_src_ips_1min",
        "packets_to_same_dst_1min",
        "is_suspicious_port",
        "is_syn_only",
        "packet_size_zscore",
        "burst_score",
    ]
    
    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        self._flows: Dict[str, FlowFeatures] = {}
        self._recent_packets: deque = deque(maxlen=10000)
        self._recent_times: deque = deque(maxlen=10000)
        self._window_packets: List[CapturedPacket] = []
        self._last_cleanup: float = time.time()
    
    def _flow_key(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str) -> str:
        """Generate a unique 5-tuple flow key."""
        return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
    
    def _get_or_create_flow(self, packet: CapturedPacket) -> FlowFeatures:
        """Get existing flow or create a new one."""
        key = self._flow_key(packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port, packet.protocol)
        
        if key not in self._flows:
            self._flows[key] = FlowFeatures(
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                src_port=packet.src_port,
                dst_port=packet.dst_port,
                protocol=packet.protocol,
                first_seen=packet.timestamp,
            )
        
        return self._flows[key]
    
    def _cleanup_old_flows(self) -> None:
        """Remove flows that haven't been seen in the window period."""
        now = time.time()
        cutoff = now - self.window_seconds
        stale_keys = [
            key for key, flow in self._flows.items()
            if flow.last_seen < cutoff
        ]
        for key in stale_keys:
            del self._flows[key]
        
        # Trim window packets
        self._window_packets = [
            p for p in self._window_packets
            if p.timestamp > cutoff
        ]
    
    def _is_suspicious_port(self, port: int) -> bool:
        """Check if a port is commonly associated with malicious activity."""
        return port in config.detector.suspicious_ports
    
    def update(self, packet: CapturedPacket) -> FlowFeatures:
        """
        Update feature extractor state with a new packet.
        
        Args:
            packet: A parsed CapturedPacket
            
        Returns:
            Updated FlowFeatures for this packet's flow
        """
        now = packet.timestamp
        
        # Periodic cleanup
        if now - self._last_cleanup > 30:
            self._cleanup_old_flows()
            self._last_cleanup = now
        
        # Add to window
        self._window_packets.append(packet)
        self._recent_packets.append(packet)
        self._recent_times.append(now)
        
        # Update flow
        flow = self._get_or_create_flow(packet)
        flow.last_seen = now
        flow.total_packets += 1
        flow.total_bytes += packet.packet_size
        flow.duration = now - flow.first_seen
        
        # Packet sizes
        flow.packet_sizes.append(packet.packet_size)
        flow.mean_packet_size = statistics.mean(flow.packet_sizes) if flow.packet_sizes else 0
        flow.min_packet_size = min(flow.packet_sizes) if flow.packet_sizes else 0
        flow.max_packet_size = max(flow.packet_sizes) if flow.packet_sizes else 0
        if len(flow.packet_sizes) > 1:
            flow.std_packet_size = statistics.stdev(flow.packet_sizes)
        
        # Inter-arrival time
        if flow.inter_arrival_times:
            iat = now - flow.last_seen
            flow.inter_arrival_times.append(iat)
        else:
            flow.inter_arrival_times.append(0)
        
        # Rates
        if flow.duration > 0:
            flow.packets_per_second = flow.total_packets / flow.duration
            flow.bytes_per_second = flow.total_bytes / flow.duration
        
        # TCP flags
        if packet.protocol == "TCP":
            if "SYN" in packet.flags and "ACK" not in packet.flags:
                flow.syn_count += 1
            if "RST" in packet.flags:
                flow.rst_count += 1
            if "FIN" in packet.flags:
                flow.fin_count += 1
            if "ACK" in packet.flags:
                flow.ack_count += 1
        
        return flow
    
    def get_window_stats(self) -> Dict:
        """
        Get aggregate statistics for the current time window.
        
        Returns:
            Dict with keys: total_packets, total_flows, protocols, top_talkers
        """
        now = time.time()
        cutoff = now - self.window_seconds
        window_packets = [p for p in self._window_packets if p.timestamp > cutoff]
        
        if not window_packets:
            return {"total_packets": 0, "total_flows": 0, "protocols": {}, "top_talkers": []}
        
        protocols = defaultdict(int)
        talkers = defaultdict(int)
        
        for p in window_packets:
            protocols[p.protocol] += 1
            talkers[p.src_ip] += 1
        
        return {
            "total_packets": len(window_packets),
            "total_flows": len(self._flows),
            "protocols": dict(sorted(protocols.items(), key=lambda x: -x[1])),
            "top_talkers": sorted(talkers.items(), key=lambda x: -x[1])[:10],
            "window_seconds": self.window_seconds,
        }
    
    def get_feature_vector(self, packet: CapturedPacket) -> np.ndarray:
        """
        Generate a numerical feature vector for ML anomaly detection.
        
        This is the primary method used by the anomaly detector.
        Returns a 20-dimensional feature vector.
        
        Args:
            packet: A parsed CapturedPacket
            
        Returns:
            numpy array of shape (20,) with normalized features
        """
        flow = self._get_or_create_flow(packet)
        now = packet.timestamp
        cutoff = now - self.window_seconds
        
        # Count recent packets to same destination
        recent_to_dst = sum(
            1 for p in self._window_packets
            if p.timestamp > cutoff and p.dst_ip == packet.dst_ip
        )
        
        # Count unique ports and sources
        unique_ports = set(
            p.dst_port for p in self._window_packets
            if p.timestamp > cutoff and p.src_ip == packet.src_ip
        )
        unique_srcs = set(
            p.src_ip for p in self._window_packets
            if p.timestamp > cutoff and p.dst_ip == packet.dst_ip
        )
        
        # Inter-arrival time
        iat = flow.inter_arrival_times[-1] if flow.inter_arrival_times else 0
        
        # Syn ratio
        syn_ratio = flow.syn_count / max(flow.total_packets, 1)
        rst_ratio = flow.rst_count / max(flow.total_packets, 1)
        
        # Calculate z-score for packet size (detect outliers)
        packet_sizes_flow = flow.packet_sizes
        if len(packet_sizes_flow) > 1:
            mean_sz = statistics.mean(packet_sizes_flow)
            std_sz = statistics.stdev(packet_sizes_flow)
            z_score = (packet.packet_size - mean_sz) / max(std_sz, 0.001)
        else:
            z_score = 0.0
        
        # Burst score: ratio of packets in last second vs average rate
        packets_last_sec = sum(
            1 for p in self._window_packets
            if p.timestamp > now - 1
        )
        avg_rate = len(self._window_packets) / max(self.window_seconds, 1)
        burst_score = packets_last_sec / max(avg_rate, 0.1)
        
        # Build feature vector (normalized to reasonable ranges)
        features = np.array([
            min(packet.packet_size / 1500.0, 1.0),                    # 0. packet_size (normalized to MTU)
            min(packet.payload_size / max(packet.packet_size, 1), 1.0),  # 1. payload_ratio
            min(packet.ttl / 255.0, 1.0),                              # 2. ttl
            min(len(unique_ports) / 100.0, 1.0),                       # 3. src_port_entropy
            min(len(unique_ports) / 100.0, 1.0),                       # 4. dst_port_entropy
            min(flow.packets_per_second / 1000.0, 1.0),                # 5. flow_packets_per_sec
            min(flow.bytes_per_second / 100000.0, 1.0),                # 6. flow_bytes_per_sec
            min(flow.mean_packet_size / 1500.0, 1.0),                  # 7. flow_mean_packet_size
            min(flow.std_packet_size / 1500.0, 1.0),                   # 8. flow_std_packet_size
            min(flow.duration / 3600.0, 1.0),                          # 9. flow_duration
            min(iat / 10.0, 1.0),                                      # 10. inter_arrival_time
            syn_ratio,                                                  # 11. syn_ratio
            rst_ratio,                                                  # 12. rst_ratio
            min(len(unique_ports) / 100.0, 1.0),                       # 13. unique_dst_ports_1min
            min(len(unique_srcs) / 100.0, 1.0),                        # 14. unique_src_ips_1min
            min(recent_to_dst / 1000.0, 1.0),                          # 15. packets_to_same_dst_1min
            1.0 if self._is_suspicious_port(packet.dst_port) else 0.0, # 16. is_suspicious_port
            1.0 if (packet.protocol == "TCP" and "SYN" in packet.flags and "ACK" not in packet.flags) else 0.0,  # 17. is_syn_only
            min(abs(z_score) / 5.0, 1.0),                              # 18. packet_size_zscore
            min(burst_score / 10.0, 1.0),                              # 19. burst_score
        ], dtype=np.float32)
        
        return features

"""
Feature extractor for network flow data.
Transforms raw packet features into ML-ready feature vectors.
"""

import numpy as np
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

@dataclass
class FlowFeatures:
    """Extracted features from a network flow for ML model input."""
    # Flow metadata
    src_port: int
    dst_port: int
    protocol: int  # TCP=6, UDP=17, ICMP=1
    
    # Packet statistics
    packet_size: int
    packets_per_second: float
    bytes_per_second: float
    packet_size_mean: float
    packet_size_std: float
    packet_size_min: int
    packet_size_max: int
    
    # Time-based features
    flow_duration_seconds: float
    inter_arrival_time_mean: float
    inter_arrival_time_std: float
    inter_arrival_time_min: float
    inter_arrival_time_max: float
    
    # TCP-specific features
    syn_count: int
    fin_count: int
    rst_count: int
    ack_count: int
    syn_ack_ratio: float
    
    # Payload features
    payload_entropy: float
    payload_size: int
    payload_byte_mean: float
    payload_byte_std: float
    
    # Port features
    is_well_known_port: bool  # 0-1023
    is_registered_port: bool  # 1024-49151
    is_dynamic_port: bool     # 49152-65535
    
    def to_vector(self) -> np.ndarray:
        """Convert features to numpy array for model input."""
        return np.array([
            self.src_port, self.dst_port, self.protocol,
            self.packet_size, self.packets_per_second, self.bytes_per_second,
            self.packet_size_mean, self.packet_size_std,
            self.packet_size_min, self.packet_size_max,
            self.flow_duration_seconds,
            self.inter_arrival_time_mean, self.inter_arrival_time_std,
            self.inter_arrival_time_min, self.inter_arrival_time_max,
            self.syn_count, self.fin_count, self.rst_count, self.ack_count,
            self.syn_ack_ratio,
            self.payload_entropy, self.payload_size,
            self.payload_byte_mean, self.payload_byte_std,
            float(self.is_well_known_port),
            float(self.is_registered_port),
            float(self.is_dynamic_port),
        ]).reshape(1, -1)


class FeatureExtractor:
    """Extracts ML features from raw packet data."""
    
    FEATURE_NAMES = [
        'src_port', 'dst_port', 'protocol',
        'packet_size', 'packets_per_second', 'bytes_per_second',
        'packet_size_mean', 'packet_size_std',
        'packet_size_min', 'packet_size_max',
        'flow_duration_seconds',
        'inter_arrival_time_mean', 'inter_arrival_time_std',
        'inter_arrival_time_min', 'inter_arrival_time_max',
        'syn_count', 'fin_count', 'rst_count', 'ack_count',
        'syn_ack_ratio',
        'payload_entropy', 'payload_size',
        'payload_byte_mean', 'payload_byte_std',
        'is_well_known_port', 'is_registered_port', 'is_dynamic_port',
    ]
    
    def __init__(self):
        self._flow_buffer: Dict[str, List[Dict]] = {}
    
    def extract(self, packet: Dict[str, Any]) -> FlowFeatures:
        """Extract features from a single parsed packet."""
        src_port = packet.get('src_port', 0)
        dst_port = packet.get('dst_port', 0)
        protocol = self._protocol_to_int(packet.get('protocol', 'TCP'))
        
        # Get flow buffer for this 5-tuple
        flow_key = self._flow_key(packet)
        if flow_key not in self._flow_buffer:
            self._flow_buffer[flow_key] = []
        self._flow_buffer[flow_key].append(packet)
        
        # Limit buffer size and clean old entries
        if len(self._flow_buffer[flow_key]) > 1000:
            self._flow_buffer[flow_key] = self._flow_buffer[flow_key][-500:]
        
        flow_packets = self._flow_buffer[flow_key]
        
        # Compute features
        packet_sizes = [p.get('packet_size', 0) for p in flow_packets]
        timestamps = [p.get('timestamp_ns', 0) for p in flow_packets]
        
        flow_duration = 0.0
        iat_values = [0.0]
        if len(timestamps) > 1:
            flow_duration = (timestamps[-1] - timestamps[0]) / 1e9  # ns to seconds
            iat_values = [
                (timestamps[i] - timestamps[i-1]) / 1e9
                for i in range(1, len(timestamps))
            ]
        
        tcp_flags = packet.get('tcp_flags', {}) or {}
        
        return FlowFeatures(
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            packet_size=packet.get('packet_size', 0),
            packets_per_second=len(flow_packets) / max(flow_duration, 0.001),
            bytes_per_second=sum(packet_sizes) / max(flow_duration, 0.001),
            packet_size_mean=float(np.mean(packet_sizes)),
            packet_size_std=float(np.std(packet_sizes)) if len(packet_sizes) > 1 else 0.0,
            packet_size_min=min(packet_sizes),
            packet_size_max=max(packet_sizes),
            flow_duration_seconds=flow_duration,
            inter_arrival_time_mean=float(np.mean(iat_values)),
            inter_arrival_time_std=float(np.std(iat_values)) if len(iat_values) > 1 else 0.0,
            inter_arrival_time_min=min(iat_values),
            inter_arrival_time_max=max(iat_values),
            syn_count=sum(1 for p in flow_packets
                         if p.get('tcp_flags', {}).get('syn', False)),
            fin_count=sum(1 for p in flow_packets
                         if p.get('tcp_flags', {}).get('fin', False)),
            rst_count=sum(1 for p in flow_packets
                         if p.get('tcp_flags', {}).get('rst', False)),
            ack_count=sum(1 for p in flow_packets
                         if p.get('tcp_flags', {}).get('ack', False)),
            # Calculate syn_ack_ratio from actual flow data
            # Ratio of SYN packets to ACK packets — anomalies have imbalanced ratios
            syn_ack_ratio=float(
                np.divide(
                    sum(1 for p in flow_packets
                        if p.get('tcp_flags', {}).get('syn', False) and not p.get('tcp_flags', {}).get('ack', False)),
                    max(sum(1 for p in flow_packets
                           if p.get('tcp_flags', {}).get('ack', False)), 1)
                )
            ),
            payload_entropy=packet.get('payload_entropy', 0.0),
            payload_size=packet.get('packet_size', 0),
            payload_byte_mean=float(np.mean(packet_sizes)),
            payload_byte_std=float(np.std(packet_sizes)) if len(packet_sizes) > 1 else 0.0,
            is_well_known_port=dst_port < 1024,
            is_registered_port=1024 <= dst_port < 49152,
            is_dynamic_port=dst_port >= 49152,
        )
    
    def _protocol_to_int(self, protocol: str) -> int:
        mapping = {'TCP': 6, 'UDP': 17, 'ICMP': 1, 'ICMPv6': 58}
        return mapping.get(protocol.upper(), 0)
    
    def _flow_key(self, packet: Dict) -> str:
        """Create 5-tuple flow key for packet tracking."""
        return f"{packet.get('src_ip')}:{packet.get('src_port')}-" \
               f"{packet.get('dst_ip')}:{packet.get('dst_port')}-" \
               f"{packet.get('protocol')}"
    
    def get_feature_stats(self) -> Dict:
        """Return feature statistics for monitoring."""
        return {
            "total_flows_tracked": len(self._flow_buffer),
            "feature_count": len(self.FEATURE_NAMES),
            "feature_names": self.FEATURE_NAMES,
        }

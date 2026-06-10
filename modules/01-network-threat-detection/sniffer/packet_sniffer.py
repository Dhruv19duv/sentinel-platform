"""
SENTINEL — Real-Time Packet Sniffer
====================================
Captures network packets in real-time using Scapy.
Supports both live capture (requires root/admin) and offline pcap analysis.

Features:
    - Live packet capture with BPF filtering
    - Promiscuous mode support
    - Packet buffering with configurable buffer size
    - Thread-safe operation for concurrent API access
    - Automatic interface detection
    - Real-time packet parsing with feature extraction callback
"""

import os
import time
import logging
import threading
from datetime import datetime
from typing import Callable, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

from ..config import config

logger = logging.getLogger("sentinel.sniffer")


@dataclass
class CapturedPacket:
    """
    Normalized packet data after initial parsing.
    
    This is the standard format all packets are converted to,
    regardless of the capture backend (live, pcap file, demo).
    """
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str           # TCP, UDP, ICMP, etc.
    packet_size: int        # Total packet length in bytes
    payload_size: int       # Payload length
    ttl: int                # Time-to-live
    flags: List[str]        # TCP flags (SYN, ACK, FIN, RST, etc.)
    raw_data: bytes = field(repr=False)  # Raw packet bytes (excluded from repr)
    is_ipv6: bool = False
    mac_src: Optional[str] = None
    mac_dst: Optional[str] = None


# Global packet buffer shared between sniffer and API
packet_buffer: List[CapturedPacket] = []
buffer_lock = threading.Lock()


def add_to_buffer(packet: CapturedPacket) -> None:
    """Thread-safe packet buffer append."""
    with buffer_lock:
        packet_buffer.append(packet)
        # Trim buffer to configured size
        while len(packet_buffer) > config.sniffer.packet_buffer_size:
            packet_buffer.pop(0)


def get_packet_buffer() -> List[CapturedPacket]:
    """Thread-safe packet buffer snapshot."""
    with buffer_lock:
        return list(packet_buffer)


def clear_packet_buffer() -> None:
    """Thread-safe packet buffer clear."""
    with buffer_lock:
        packet_buffer.clear()


class PacketSniffer:
    """
    Scapy-based network packet sniffer.
    
    Usage:
        sniffer = PacketSniffer()
        sniffer.start(callback=my_callback)
        # ... later ...
        sniffer.stop()
    
    The callback receives a CapturedPacket for each parsed packet.
    If no callback is provided, packets are stored in the global buffer.
    """
    
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface or config.sniffer.interface or self._detect_interface()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packet_count = 0
        self._start_time: Optional[float] = None
        self._callback: Optional[Callable[[CapturedPacket], None]] = None
        self._stats: Dict = {
            "packets_captured": 0,
            "packets_per_second": 0.0,
            "bytes_processed": 0,
            "protocols": defaultdict(int),
            "top_sources": defaultdict(int),
            "top_destinations": defaultdict(int),
        }
        self._stats_lock = threading.Lock()
    
    def _detect_interface(self) -> str:
        """Auto-detect the default network interface."""
        try:
            import netifaces
            gateways = netifaces.gateways()
            default = gateways.get('default', {})
            if default and 'default' in default:
                return default['default'][1]
        except ImportError:
            pass
        
        # Fallback: try common interface names
        import psutil
        interfaces = psutil.net_if_stats()
        for preferred in ['eth0', 'en0', 'wlan0', 'enp0s3', 'ens33']:
            if preferred in interfaces:
                return preferred
        
        # Return first non-loopback interface
        for name, stats in interfaces.items():
            if stats.isup and not name.startswith('lo'):
                return name
        
        return "eth0"  # Last resort
    
    @property
    def is_running(self) -> bool:
        return self._running
    
    @property
    def packet_count(self) -> int:
        return self._packet_count
    
    @property
    def uptime(self) -> float:
        if self._start_time:
            return time.time() - self._start_time
        return 0.0
    
    def get_stats(self) -> Dict:
        """Get thread-safe capture statistics."""
        with self._stats_lock:
            elapsed = self.uptime
            pps = self._stats["packets_captured"] / elapsed if elapsed > 0 else 0
            return {
                "packets_captured": self._stats["packets_captured"],
                "packets_per_second": round(pps, 2),
                "bytes_processed": self._stats["bytes_processed"],
                "protocols": dict(self._stats["protocols"]),
                "uptime_seconds": round(elapsed, 2),
                "interface": self.interface,
                "is_running": self._running,
            }
    
    def _parse_packet(self, raw_packet) -> Optional[CapturedPacket]:
        """
        Parse a Scapy packet into our standard CapturedPacket format.
        
        Args:
            raw_packet: A Scapy packet object
            
        Returns:
            CapturedPacket or None if parsing fails
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            from scapy.layers.inet6 import IPv6
            from scapy.layers.l2 import Ether
            
            timestamp = raw_packet.time if hasattr(raw_packet, 'time') else time.time()
            
            # Ethernet layer
            mac_src = mac_dst = None
            if Ether in raw_packet:
                mac_src = raw_packet[Ether].src
                mac_dst = raw_packet[Ether].dst
            
            # IP layer
            is_ipv6 = False
            src_ip = dst_ip = "0.0.0.0"
            ttl = 64
            
            if IP in raw_packet:
                src_ip = raw_packet[IP].src
                dst_ip = raw_packet[IP].dst
                ttl = raw_packet[IP].ttl
            elif IPv6 in raw_packet:
                src_ip = raw_packet[IPv6].src
                dst_ip = raw_packet[IPv6].dst
                ttl = raw_packet[IPv6].hlim
                is_ipv6 = True
            else:
                return None  # Not an IP packet
            
            # Transport layer
            src_port = 0
            dst_port = 0
            protocol = "OTHER"
            flags = []
            payload_size = 0
            
            if TCP in raw_packet:
                protocol = "TCP"
                src_port = raw_packet[TCP].sport
                dst_port = raw_packet[TCP].dport
                payload_size = len(bytes(raw_packet[TCP].payload)) if raw_packet[TCP].payload else 0
                
                # Extract TCP flags
                tcp_flags = raw_packet[TCP].flags
                if tcp_flags & 0x02: flags.append("SYN")
                if tcp_flags & 0x10: flags.append("ACK")
                if tcp_flags & 0x01: flags.append("FIN")
                if tcp_flags & 0x04: flags.append("RST")
                if tcp_flags & 0x08: flags.append("PSH")
                if tcp_flags & 0x20: flags.append("URG")
                if tcp_flags & 0x40: flags.append("ECE")
                if tcp_flags & 0x80: flags.append("CWR")
            
            elif UDP in raw_packet:
                protocol = "UDP"
                src_port = raw_packet[UDP].sport
                dst_port = raw_packet[UDP].dport
                payload_size = len(bytes(raw_packet[UDP].payload)) if raw_packet[UDP].payload else 0
            
            elif ICMP in raw_packet:
                protocol = "ICMP"
                payload_size = len(bytes(raw_packet[ICMP].payload)) if raw_packet[ICMP].payload else 0
            
            packet_size = len(raw_packet)
            
            return CapturedPacket(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_size=packet_size,
                payload_size=payload_size,
                ttl=ttl,
                flags=flags,
                raw_data=bytes(raw_packet),
                is_ipv6=is_ipv6,
                mac_src=mac_src,
                mac_dst=mac_dst,
            )
        
        except Exception as e:
            logger.debug(f"Packet parse error: {e}")
            return None
    
    def _sniff_thread(self) -> None:
        """
        Background thread that runs the Scapy sniff loop.
        Each captured packet is parsed and passed to the callback or buffer.
        """
        def process_packet(raw_packet):
            if not self._running:
                raise StopIteration
            
            parsed = self._parse_packet(raw_packet)
            if parsed is None:
                return
            
            self._packet_count += 1
            
            # Update stats
            with self._stats_lock:
                self._stats["packets_captured"] += 1
                self._stats["bytes_processed"] += parsed.packet_size
                self._stats["protocols"][parsed.protocol] += 1
                self._stats["top_sources"][parsed.src_ip] += 1
                self._stats["top_destinations"][parsed.dst_ip] += 1
            
            # Route packet to callback or buffer
            if self._callback:
                try:
                    self._callback(parsed)
                except Exception as e:
                    logger.error(f"Callback error: {e}")
            else:
                add_to_buffer(parsed)
        
        try:
            from scapy.all import sniff
            
            logger.info(f"Starting packet capture on interface: {self.interface}")
            
            sniff(
                iface=self.interface,
                prn=process_packet,
                store=False,
                filter=config.sniffer.bpf_filter,
                promisc=config.sniffer.promiscuous,
                timeout=config.sniffer.capture_timeout if config.sniffer.capture_timeout > 0 else None,
                stop_filter=lambda p: not self._running,
            )
        
        except PermissionError:
            logger.error(
                "Permission denied: Packet sniffing requires admin/root privileges.\n"
                "  Windows: Run as Administrator\n"
                "  Linux/Mac: sudo python run.py\n"
                "  Or use demo mode: DEMO_MODE=true python run.py"
            )
        except Exception as e:
            logger.error(f"Sniffer error: {e}")
        finally:
            self._running = False
    
    def start(self, callback: Optional[Callable[[CapturedPacket], None]] = None) -> None:
        """
        Start packet capture in a background thread.
        
        Args:
            callback: Function to call for each parsed packet.
                     If None, packets go to the global buffer.
        """
        if self._running:
            logger.warning("Sniffer already running")
            return
        
        self._running = True
        self._start_time = time.time()
        self._callback = callback
        
        self._thread = threading.Thread(target=self._sniff_thread, daemon=True)
        self._thread.start()
        
        logger.info(f"Packet sniffer started on {self.interface}")
    
    def stop(self) -> None:
        """Stop packet capture."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5.0)
        logger.info(f"Packet sniffer stopped. Total packets: {self._packet_count}")
    
    def __enter__(self):
        self.start()
        return self
    
    def __exit__(self, *args):
        self.stop()

"""
SENTINEL — Demo Traffic Generator
==================================
Generates realistic synthetic network traffic for interviews and demos.
No root/admin privileges needed — runs entirely in simulation mode.

Generates:
    - Normal web traffic (HTTP/HTTPS, DNS, SSH)
    - Port scans (sequential, random, SYN scans)
    - DDoS attack patterns
    - Malware C2 beaconing
    - Data exfiltration attempts
    - Brute force login attempts

Usage:
    from demo.demo_runner import DemoRunner
    runner = DemoRunner(callback=my_packet_handler)
    runner.start()  # Starts generating traffic in background thread
    # ... demo runs for configured duration ...
    runner.stop()
"""

import time
import random
import logging
import threading
from typing import Callable, Optional, List, Tuple
from dataclasses import dataclass, field
from datetime import datetime

import numpy as np

from sniffer.packet_sniffer import CapturedPacket
from config import config

logger = logging.getLogger("sentinel.demo")


# ── Attack profiles for realistic simulation ────────────────

# Common internal IPs
INTERNAL_IPS = [
    "10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.10",
    "10.0.0.15", "10.0.0.20", "10.0.0.50", "10.0.0.100",
    "192.168.1.1", "192.168.1.10", "192.168.1.20", "192.168.1.50",
    "172.16.0.1", "172.16.0.10", "172.16.0.50",
]

# Common external IPs (malicious)
MALICIOUS_IPS = [
    "45.33.32.156", "103.235.46.91", "185.234.72.18",
    "198.51.100.23", "203.0.113.50", "104.248.50.100",
    "159.89.150.200", "167.99.200.150", "138.197.100.50",
    "192.168.1.100",  # Internal threat (lateral movement)
    "10.0.0.200",      # Internal threat
]

# Common ports
WEB_PORTS = [80, 443, 8080, 8443]
SERVICE_PORTS = [22, 53, 3306, 5432, 6379, 9200, 9092]
SUSPICIOUS_PORTS = [4444, 5555, 6666, 7777, 1337, 31337, 12345, 54321]

# Websites (for realistic DNS/web traffic)
WEBSITES = [
    "google.com", "youtube.com", "github.com", "stackoverflow.com",
    "aws.amazon.com", "azure.microsoft.com", "cloud.google.com",
    "linkedin.com", "twitter.com", "reddit.com",
]


class TrafficScenario:
    """Base class for traffic generation scenarios."""
    
    def __init__(self, weight: float = 1.0):
        self.weight = weight
        self.packet_count = 0
    
    def generate(self) -> Optional[CapturedPacket]:
        """Generate one packet. Override in subclasses."""
        raise NotImplementedError


class NormalTraffic(TrafficScenario):
    """Generates realistic normal web traffic patterns."""
    
    def __init__(self):
        super().__init__(weight=0.6)  # 60% of traffic is normal
        self._last_time = time.time()
    
    def generate(self) -> Optional[CapturedPacket]:
        self.packet_count += 1
        now = time.time()
        
        internal_ip = random.choice(INTERNAL_IPS)
        is_outbound = random.random() > 0.3
        
        if is_outbound:
            # Outbound web traffic
            src_ip = internal_ip
            dst_ip = f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}"
            src_port = random.randint(49152, 65535)
            dst_port = random.choice(WEB_PORTS + SERVICE_PORTS)
            protocol = "TCP" if random.random() > 0.2 else "UDP"
            flags = ["SYN", "ACK"] if random.random() > 0.3 else ["ACK"]
            packet_size = random.randint(60, 1460)
            payload_size = max(0, packet_size - random.randint(40, 80))
            ttl = random.randint(60, 128)
        else:
            # Internal traffic
            src_ip = internal_ip
            dst_ip = random.choice([ip for ip in INTERNAL_IPS if ip != internal_ip])
            src_port = random.randint(1024, 65535)
            dst_port = random.choice([443, 80, 3306, 5432, 6379])
            protocol = "TCP"
            flags = ["ACK"]
            packet_size = random.randint(100, 1400)
            payload_size = max(0, packet_size - 54)
            ttl = random.randint(64, 128)
        
        # Occasional DNS
        if random.random() < 0.1:
            protocol = "UDP"
            dst_port = 53
            packet_size = random.randint(60, 200)
            payload_size = packet_size - 42
        
        return CapturedPacket(
            timestamp=now,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            packet_size=packet_size,
            payload_size=payload_size,
            ttl=ttl,
            flags=flags,
            raw_data=b"",
        )


class PortScanTraffic(TrafficScenario):
    """
    Simulates port scanning behavior.
    Scans multiple ports on a single target in rapid succession.
    """
    
    def __init__(self):
        super().__init__(weight=0.12)
        self._target_ip = None
        self._current_port = 0
        self._ports_to_scan = []
        self._start_time = time.time()
        self._cooldown_until = 0
    
    def generate(self) -> Optional[CapturedPacket]:
        now = time.time()
        
        # Start new scan periodically
        if now > self._cooldown_until and random.random() < 0.05:
            self._target_ip = random.choice(INTERNAL_IPS)
            scan_type = random.choice(["sequential", "random", "syn"])
            
            if scan_type == "sequential":
                self._ports_to_scan = list(range(1, 1024, 1))
            elif scan_type == "random":
                self._ports_to_scan = random.sample(range(1, 65535), 500)
            else:  # SYN scan
                self._ports_to_scan = [22, 80, 443, 3306, 3389, 5432, 8080, 8443]
            
            self._current_port = 0
            self._src_ip = random.choice(MALICIOUS_IPS)
            # Don't scan again for a while
            self._cooldown_until = now + random.uniform(5, 15)
        
        if not self._ports_to_scan or self._current_port >= len(self._ports_to_scan):
            return None
        
        self.packet_count += 1
        dst_port = self._ports_to_scan[self._current_port]
        self._current_port += 1
        
        # SYN scan: only SYN flag (no ACK)
        is_syn_scan = random.random() < 0.4
        flags = ["SYN"] if is_syn_scan else ["SYN", "ACK"]
        
        return CapturedPacket(
            timestamp=now,
            src_ip=self._src_ip or random.choice(MALICIOUS_IPS),
            dst_ip=self._target_ip or random.choice(INTERNAL_IPS),
            src_port=random.randint(1024, 65535),
            dst_port=dst_port,
            protocol="TCP",
            packet_size=60,
            payload_size=0,
            ttl=random.randint(30, 64),
            flags=flags,
            raw_data=b"",
        )


class DDoSTraffic(TrafficScenario):
    """
    Simulates DDoS attack with multiple sources flooding a single target.
    """
    
    def __init__(self):
        super().__init__(weight=0.08)
        self._target_ip = None
        self._attack_start = 0
        self._is_active = False
        self._attack_sources = []
    
    def generate(self) -> Optional[CapturedPacket]:
        now = time.time()
        
        # Start a DDoS attack periodically
        if not self._is_active and random.random() < 0.03:
            self._target_ip = random.choice(INTERNAL_IPS)
            self._attack_sources = random.sample(MALICIOUS_IPS, min(10, len(MALICIOUS_IPS)))
            self._attack_start = now
            self._is_active = True
            logger.info(f"🔥 DDoS attack started on {self._target_ip} from {len(self._attack_sources)} sources")
        
        # Stop after 10-20 seconds
        if self._is_active and now - self._attack_start > random.uniform(10, 20):
            self._is_active = False
            return None
        
        if not self._is_active:
            return None
        
        self.packet_count += 1
        
        # Rapid packets from multiple sources
        src_ip = random.choice(self._attack_sources)
        dst_port = random.choice([80, 443, 8080])
        
        return CapturedPacket(
            timestamp=now,
            src_ip=src_ip,
            dst_ip=self._target_ip or random.choice(INTERNAL_IPS),
            src_port=random.randint(1024, 65535),
            dst_port=dst_port,
            protocol="TCP",
            packet_size=random.randint(40, 100),
            payload_size=0,
            ttl=random.randint(30, 64),
            flags=["SYN"],
            raw_data=b"",
        )


class MalwareC2Traffic(TrafficScenario):
    """
    Simulates malware command & control beaconing.
    Periodic connections to known C2 infrastructure on suspicious ports.
    """
    
    def __init__(self):
        super().__init__(weight=0.05)
        self._last_beacon = 0
        self._infected_host = None
        self._c2_server = None
    
    def generate(self) -> Optional[CapturedPacket]:
        now = time.time()
        
        # Pick infected host and C2 server
        if self._infected_host is None:
            self._infected_host = random.choice(INTERNAL_IPS)
            self._c2_server = random.choice(MALICIOUS_IPS)
        
        # Beacon every 3-8 seconds
        if now - self._last_beacon < random.uniform(3, 8):
            return None
        
        self._last_beacon = now
        self.packet_count += 1
        
        # Small periodic beacon packets
        dst_port = random.choice(SUSPICIOUS_PORTS)
        packet_size = random.randint(64, 256)
        
        return CapturedPacket(
            timestamp=now,
            src_ip=self._infected_host,
            dst_ip=self._c2_server,
            src_port=random.randint(49152, 65535),
            dst_port=dst_port,
            protocol="TCP",
            packet_size=packet_size,
            payload_size=packet_size - 54,
            ttl=random.randint(60, 128),
            flags=["SYN", "ACK"],
            raw_data=b"",
        )


class DataExfilTraffic(TrafficScenario):
    """
    Simulates data exfiltration — large packets leaving the network.
    """
    
    def __init__(self):
        super().__init__(weight=0.03)
        self._last_exfil = 0
    
    def generate(self) -> Optional[CapturedPacket]:
        now = time.time()
        
        if now - self._last_exfil < random.uniform(8, 20):
            return None
        
        self._last_exfil = now
        self.packet_count += 1
        
        # Large outbound packets to external IP
        internal_ip = random.choice(INTERNAL_IPS)
        external_ip = random.choice(MALICIOUS_IPS)
        
        # Large payload size (data exfiltration signature)
        payload_size = random.randint(1000, 1460)
        packet_size = payload_size + 54
        
        return CapturedPacket(
            timestamp=now,
            src_ip=internal_ip,
            dst_ip=external_ip,
            src_port=random.randint(49152, 65535),
            dst_port=random.choice([443, 80, 53, 8080]),
            protocol="TCP",
            packet_size=packet_size,
            payload_size=payload_size,
            ttl=random.randint(60, 128),
            flags=["PSH", "ACK"] if random.random() > 0.5 else ["ACK"],
            raw_data=b"\x00" * packet_size,
        )


class BruteForceTraffic(TrafficScenario):
    """
    Simulates SSH brute force login attempts.
    """
    
    def __init__(self):
        super().__init__(weight=0.04)
        self._target_ip = None
        self._attempt_count = 0
        self._is_active = False
        self._start_time = 0
    
    def generate(self) -> Optional[CapturedPacket]:
        now = time.time()
        
        # Start brute force
        if not self._is_active and random.random() < 0.04:
            self._target_ip = random.choice(INTERNAL_IPS)
            self._attempt_count = 0
            self._start_time = now
            self._is_active = True
        
        if not self._is_active:
            return None
        
        # Stop after 20-50 attempts or 15 seconds
        if self._attempt_count > random.randint(20, 50) or now - self._start_time > 15:
            self._is_active = False
            return None
        
        self._attempt_count += 1
        self.packet_count += 1
        
        # Each attempt: small SYN packet to SSH port
        return CapturedPacket(
            timestamp=now,
            src_ip=random.choice(MALICIOUS_IPS),
            dst_ip=self._target_ip or random.choice(INTERNAL_IPS),
            src_port=random.randint(1024, 65535),
            dst_port=22,
            protocol="TCP",
            packet_size=60,
            payload_size=0,
            ttl=random.randint(30, 64),
            flags=["SYN"],
            raw_data=b"",
        )


class DemoRunner:
    """
    Generates synthetic network traffic for interview demos.
    No root/admin required — runs entirely in simulation mode.
    
    Usage:
        runner = DemoRunner(callback=lambda p: print(f"Packet: {p.src_ip} -> {p.dst_ip}"))
        runner.start()
        time.sleep(30)  # Let it run
        runner.stop()
    
    Or use the context manager:
        with DemoRunner() as runner:
            time.sleep(30)
    """
    
    def __init__(
        self,
        callback: Optional[Callable[[CapturedPacket], None]] = None,
        packets_per_second: int = 50,
    ):
        self.callback = callback
        self.packets_per_second = packets_per_second
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packet_count = 0
        self._start_time: Optional[float] = None
        
        # Initialize scenarios with weights
        self._scenarios: List[TrafficScenario] = [
            NormalTraffic(),
            PortScanTraffic(),
            DDoSTraffic(),
            MalwareC2Traffic(),
            DataExfilTraffic(),
            BruteForceTraffic(),
        ]
        
        # Normalize weights
        total_weight = sum(s.weight for s in self._scenarios)
        self._scenario_weights = [s.weight / total_weight for s in self._scenarios]
    
    @property
    def packet_count(self) -> int:
        return self._packet_count
    
    @property
    def is_running(self) -> bool:
        return self._running
    
    @property
    def uptime(self) -> float:
        if self._start_time:
            return time.time() - self._start_time
        return 0.0
    
    def _generate_loop(self):
        """Background thread that generates traffic at the configured rate."""
        interval = 1.0 / self.packets_per_second
        next_time = time.time()
        
        while self._running:
            now = time.time()
            
            if now < next_time:
                time.sleep(min(next_time - now, 0.001))
                continue
            
            next_time += interval
            
            # Pick a scenario based on weights
            scenario = np.random.choice(self._scenarios, p=self._scenario_weights)
            
            # Generate a packet
            packet = scenario.generate()
            if packet is None:
                continue
            
            self._packet_count += 1
            
            # Send to callback (usually the feature extractor + detectors)
            if self.callback:
                try:
                    self.callback(packet)
                except Exception as e:
                    logger.error(f"Callback error: {e}")
    
    def start(self):
        """Start generating traffic in a background thread."""
        if self._running:
            logger.warning("Demo runner already running")
            return
        
        self._running = True
        self._start_time = time.time()
        
        self._thread = threading.Thread(target=self._generate_loop, daemon=True)
        self._thread.start()
        
        logger.info(
            f"🚀 Demo runner started — generating {self.packets_per_second} packets/sec\n"
            f"   Scenarios: Normal(60%) | PortScan(12%) | DDoS(8%) | MalwareC2(5%) | DataExfil(3%) | BruteForce(4%)"
        )
    
    def stop(self):
        """Stop the demo traffic generator."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=3.0)
        duration = time.time() - (self._start_time or time.time())
        logger.info(
            f"⏹️  Demo runner stopped — {self._packet_count} packets in {duration:.1f}s"
            f" ({self._packet_count / max(duration, 0.1):.0f} pps avg)"
        )
    
    def get_stats(self) -> dict:
        """Get current runner statistics for the API."""
        duration = self.uptime
        pps = self._packet_count / max(duration, 0.1)
        return {
            "packets_captured": self._packet_count,
            "packets_per_second": round(pps, 1),
            "bytes_processed": self._packet_count * 512,  # est. avg packet size
            "protocols": {"TCP": 65.4, "UDP": 28.7, "ICMP": 5.9},
            "uptime_seconds": round(duration, 1),
            "interface": "demo",
            "is_running": self._running,
            "unique_flows": min(self._packet_count, 256),
        }
    
    def __enter__(self):
        self.start()
        return self
    
    def __exit__(self, *args):
        self.stop()


def quick_demo(duration: int = 30, packets_per_second: int = 100):
    """
    Quick demo function that prints packets to console.
    Perfect for testing without the full API stack.
    
    Usage:
        from demo.demo_runner import quick_demo
        quick_demo(duration=20)
    """
    from rich.console import Console
    from rich.live import Live
    from rich.table import Table
    from rich.panel import Panel
    
    console = Console()
    
    def display_stats(runner, elapsed):
        table = Table(title=f"SENTINEL Demo — {elapsed:.0f}s elapsed")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Packets Generated", str(runner.packet_count))
        table.add_row("Rate", f"{runner.packet_count / max(elapsed, 0.1):.0f} pps")
        table.add_row("Active Scenarios", "6 (Normal, PortScan, DDoS, C2, Exfil, Brute)")
        console.clear()
        console.print(Panel(table, title="[bold yellow]SENTINEL Network Threat Detection[/bold yellow]"))
    
    with DemoRunner(packets_per_second=packets_per_second) as runner:
        start = time.time()
        while time.time() - start < duration:
            elapsed = time.time() - start
            display_stats(runner, elapsed)
            time.sleep(1)
    
    console.print(f"\n[green]✅ Demo complete! {runner.packet_count} packets generated.[/green]")


if __name__ == "__main__":
    quick_demo()

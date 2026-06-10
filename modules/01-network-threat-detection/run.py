#!/usr/bin/env python3
"""
SENTINEL — Module 1: Network Threat Detection
==============================================
Entry point. Starts the packet sniffer, detection engines, API server,
and optional demo mode for interviews.

Usage:
    # Full demo mode (no root needed):
    python run.py --demo

    # Live capture (requires admin/root on Windows, sudo on Linux):
    sudo python run.py --live

    # Custom settings:
    python run.py --demo --pps 200 --duration 60 --port 8000

    # See all options:
    python run.py --help
"""

import os
import sys
import time
import json
import asyncio
import logging
import argparse
from datetime import datetime
from typing import Optional

# Ensure module is importable from this directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import config
from sniffer.packet_sniffer import PacketSniffer, CapturedPacket, get_packet_buffer
from sniffer.feature_extractor import FeatureExtractor
from detector.signature_detector import SignatureDetector, ThreatAlert
from detector.anomaly_detector import AnomalyDetector
from api.routes import create_router
from database.connection import DatabaseManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("sentinel")


class NetworkDetectionEngine:
    """
    Orchestrates packet capture, feature extraction, and threat detection.
    
    This is the main engine that wires everything together:
    Sniffer → FeatureExtractor → SignatureDetector + AnomalyDetector → Alerts → API
    """
    
    def __init__(self, demo_mode: bool = True):
        self.demo_mode = demo_mode
        self.sniffer: Optional[PacketSniffer] = None
        self.feature_extractor = FeatureExtractor()
        self.sig_detector = SignatureDetector()
        self.anom_detector = AnomalyDetector()
        self.db = DatabaseManager()
        self.router = None
        self._demo_runner = None
        self._packet_handler = None
        self._alert_count = 0
    
    def _handle_packet(self, packet: CapturedPacket):
        """
        Process each packet through the detection pipeline.
        Called by both the live sniffer and demo runner.
        """
        # 1. Extract features and update flow state
        self.feature_extractor.update(packet)
        
        # 2. Signature-based detection (deterministic rules)
        alerts = self.sig_detector.analyze_packet(packet)
        
        # 3. ML-based anomaly detection
        anomaly_result = self.anom_detector.predict(packet)
        
        # 4. Collect training samples for the ML model
        if not self.anom_detector.is_trained and not anomaly_result.is_anomaly:
            self.anom_detector.collect_training_sample(packet)
        
        # 5. Generate alerts from anomaly detector
        if anomaly_result.is_anomaly:
            anomaly_alert = ThreatAlert(
                id=f"ANOM-{int(packet.timestamp * 1000)}-{self._alert_count}",
                alert_type="anomaly_detection",
                severity="medium" if anomaly_result.anomaly_score > 0.8 else "low",
                title="Anomalous Network Behavior Detected",
                description=f"ML model flagged packet from {packet.src_ip} (score: {anomaly_result.anomaly_score:.2f})",
                timestamp=packet.timestamp,
                source_ip=packet.src_ip,
                destination_ip=packet.dst_ip,
                protocol=packet.protocol,
                source_port=packet.src_port,
                destination_port=packet.dst_port,
                mitre_technique="T1071",
                confidence=anomaly_result.anomaly_score,
                raw_data={
                    "method": "anomaly",
                    "contributing_features": anomaly_result.contributing_features,
                    "anomaly_score": anomaly_result.anomaly_score,
                },
            )
            alerts.append(anomaly_alert)
        
        # 6. Send alerts to API (WebSocket broadcast)
        if self.router and alerts:
            for alert in alerts:
                self._alert_count += 1
                asyncio.run_coroutine_threadsafe(
                    self.router.ingest_alert(alert),
                    self._loop,
                )
    
    async def start(self, port: int = 8000, demo_pps: int = 50, train_seconds: int = 15):
        """
        Start all engine components.
        
        Args:
            port: API server port
            demo_pps: Packets per second in demo mode
            train_seconds: Seconds to collect training data before training ML model
        """
        self._loop = asyncio.get_event_loop()
        
        # 1. Connect to database (optional — works without it)
        await self.db.connect()
        if not self.db.is_connected:
            logger.info("Database unavailable — running with in-memory storage only")
        
        # 2. Start packet source (live sniffer or demo)
        if self.demo_mode:
            from demo.demo_runner import DemoRunner
            self._demo_runner = DemoRunner(
                callback=self._handle_packet,
                packets_per_second=demo_pps,
            )
            self._demo_runner.start()
        else:
            self.sniffer = PacketSniffer()
            self.sniffer.start(callback=self._handle_packet)
        
        logger.info("Packet capture started. Collecting training data...")
        
        # 3. Collect training data for ML model
        await asyncio.sleep(train_seconds)
        
        # 4. Train the anomaly detection model
        self.anom_detector.set_feature_extractor(self.feature_extractor)
        self.anom_detector.train()
        
        # 5. Save the trained model
        if self.anom_detector.is_trained:
            self.anom_detector.save_model()
        
        # 6. Create API router with all dependencies
        self.router = create_router(
            sniffer=self.sniffer or self._demo_runner,
            sig_detector=self.sig_detector,
            anom_detector=self.anom_detector,
            db_manager=self.db,
            feature_extractor=self.feature_extractor,
        )
        
        # 7. Start FastAPI server
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware
        import uvicorn
        
        app = FastAPI(
            title="SENTINEL Network Threat Detection",
            version="1.0.0",
            description="Real-time network packet analysis and threat detection API",
        )
        
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
        app.include_router(self.router)
        
        # Print status
        print(f"""
╔══════════════════════════════════════════════════╗
║          SENTINEL — Module 1 Running             ║
╠══════════════════════════════════════════════════╣
║  Mode:      {'DEMO' if self.demo_mode else 'LIVE CAPTURE':<30} ║
║  API:       http://localhost:{port:<7}                    ║
║  WebSocket: ws://localhost:{port:<7}/ws                ║
║  Dashboard: http://localhost:3000                       ║
║  Health:    http://localhost:{port:<7}/health            ║
║                                                         ║
║  ML Model:  {'TRAINED' if self.anom_detector.is_trained else 'TRAINING...':<30} ║
║  Database:  {'CONNECTED' if self.db.is_connected else 'IN-MEMORY':<30} ║
╚══════════════════════════════════════════════════╝
""")
        
        # 8. Run server (blocking)
        config_obj = uvicorn.Config(
            app,
            host="0.0.0.0",
            port=port,
            log_level="warning",
            ws_ping_interval=30,
        )
        server = uvicorn.Server(config_obj)
        await server.serve()
    
    async def stop(self):
        """Gracefully stop all engine components."""
        if self._demo_runner:
            self._demo_runner.stop()
        if self.sniffer:
            self.sniffer.stop()
        await self.db.disconnect()
        logger.info("SENTINEL Module 1 stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="SENTINEL — Module 1: Network Threat Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py --demo                    # Demo mode for interviews
  python run.py --demo --pps 200          # Faster demo
  python run.py --live                    # Live capture (requires admin/sudo)
  python run.py --demo --port 8080        # Custom port
  python run.py --demo --train 30         # Longer ML training
        """,
    )
    
    parser.add_argument(
        "--demo", action="store_true", default=True,
        help="Run in demo mode with synthetic traffic (default, no root needed)",
    )
    parser.add_argument(
        "--live", action="store_true",
        help="Run with live packet capture (requires admin/sudo)",
    )
    parser.add_argument(
        "--port", type=int, default=8000,
        help="API server port (default: 8000)",
    )
    parser.add_argument(
        "--pps", type=int, default=50,
        help="Packets per second in demo mode (default: 50)",
    )
    parser.add_argument(
        "--train", type=int, default=15,
        help="Seconds of training data collection before ML activates (default: 15)",
    )
    parser.add_argument(
        "--duration", type=int, default=0,
        help="Auto-stop after N seconds (0 = run until Ctrl+C)",
    )
    
    args = parser.parse_args()
    
    # Determine mode
    if args.live:
        args.demo = False
    
    print(f"""
╔═══════════════════════════════════════════╗
║      SENTINEL Cybersecurity Platform       ║
║      Module 1: Network Threat Detection    ║
╚═══════════════════════════════════════════╝
""")
    
    # Run the engine
    engine = NetworkDetectionEngine(demo_mode=args.demo)
    
    try:
        asyncio.run(engine.start(
            port=args.port,
            demo_pps=args.pps,
            train_seconds=args.train,
        ))
    except KeyboardInterrupt:
        print("\n\nShutting down...")
    finally:
        asyncio.run(engine.stop())
        print("Goodbye!")


if __name__ == "__main__":
    main()

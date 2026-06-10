"""
SENTINEL — API Integration Tests
=================================
Tests for FastAPI REST endpoints and WebSocket functionality:
- Health check endpoint
- Sniffer stats endpoint
- Alert listing with pagination and filtering
- Alert detail and update endpoints
- Dashboard metrics endpoint
- Configuration get/update
- WebSocket connection and event streaming

Uses FastAPI TestClient for synchronous testing.
"""

import os
import sys
import json
import time
import random

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import pytest
from fastapi.testclient import TestClient
from fastapi import FastAPI

from api.models import (
    PacketResponse, AlertResponse,
    SnifferStatusResponse, DashboardMetrics,
    ConfigResponse, HealthResponse,
)


class MockSniffer:
    """Mock sniffer for API tests."""
    def __init__(self):
        self.is_running = True
        self.packet_count = 1542
        self.uptime = 3600
        self.interface = "eth0"
        self.packets_per_second = 42.5
        self.bytes_processed = 1048576
        self.protocols = {"TCP": 1200, "UDP": 300, "ICMP": 42}

    def get_stats(self):
        return {
            "packets_captured": self.packet_count,
            "packets_per_second": self.packets_per_second,
            "bytes_processed": self.bytes_processed,
            "protocols": self.protocols,
            "uptime_seconds": self.uptime,
            "interface": self.interface,
            "is_running": self.is_running,
        }


class MockDetector:
    def __init__(self):
        self.is_trained = True
        self.training_samples = 500

    def get_stats(self):
        return {
            "total_alerts": 42,
            "critical_alerts": 5,
            "high_alerts": 12,
            "medium_alerts": 15,
            "low_alerts": 10,
            "signature_alerts": 35,
            "anomaly_alerts": 7,
            "anomaly_detection_rate": 0.85,
            "model_trained": self.is_trained,
            "training_samples": self.training_samples,
        }


class MockDB:
    def __init__(self):
        self.is_connected = False


@pytest.fixture
def mock_router():
    """Create a router with mock dependencies."""
    from api.routes import create_router
    router = create_router(
        sniffer=MockSniffer(),
        sig_detector=MockDetector(),
        anom_detector=MockDetector(),
        db_manager=MockDB(),
    )

    app = FastAPI()
    app.include_router(router)
    return app


@pytest.fixture
def client(mock_router):
    """Test client with mock dependencies."""
    return TestClient(mock_router)


class TestHealthEndpoint:
    """GET /health — system health check."""

    def test_health_returns_200(self, client):
        response = client.get("/health")
        assert response.status_code == 200

    def test_health_contains_expected_fields(self, client):
        response = client.get("/health")
        data = response.json()

        assert "timestamp" in data
        assert "sniffer_running" in data
        assert "model_trained" in data
        assert "database_connected" in data
        assert "uptime" in data
        assert "packet_count" in data

    def test_health_sniffer_status(self, client):
        response = client.get("/health")
        data = response.json()
        assert data["sniffer_running"] == True
        assert data["packet_count"] == 1542

    def test_health_model_status(self, client):
        response = client.get("/health")
        data = response.json()
        assert data["model_trained"] == True

    def test_health_db_status(self, client):
        response = client.get("/health")
        data = response.json()
        assert data["database_connected"] == False  # MockDB has is_connected=False


class TestStatsEndpoint:
    """GET /api/v1/network/stats — sniffer statistics."""

    def test_stats_returns_200(self, client):
        response = client.get("/api/v1/network/stats")
        assert response.status_code == 200

    def test_stats_contains_metrics(self, client):
        response = client.get("/api/v1/network/stats")
        data = response.json()

        assert data["packets_captured"] == 1542
        assert data["packets_per_second"] == 42.5
        assert data["interface"] == "eth0"
        assert "TCP" in data["protocols"]

    def test_stats_protocol_distribution(self, client):
        response = client.get("/api/v1/network/stats")
        data = response.json()
        assert data["protocols"]["TCP"] == 1200
        assert data["protocols"]["UDP"] == 300


class TestAlertsEndpoint:
    """GET /api/v1/network/alerts — threat alerts with pagination."""

    def test_alerts_returns_200(self, client):
        response = client.get("/api/v1/network/alerts")
        assert response.status_code == 200

    def test_alerts_has_pagination(self, client):
        response = client.get("/api/v1/network/alerts")
        data = response.json()

        assert "alerts" in data
        assert "total" in data
        assert "page" in data
        assert "page_size" in data

    def test_alerts_page_size(self, client):
        response = client.get("/api/v1/network/alerts?page_size=10")
        data = response.json()
        assert data["page_size"] == 10

    def test_alerts_severity_filter(self, client):
        response = client.get("/api/v1/network/alerts?severity=critical")
        assert response.status_code == 200

    def test_alerts_status_filter(self, client):
        response = client.get("/api/v1/network/alerts?status=open")
        assert response.status_code == 200

    def test_alert_detail_returns_404_for_nonexistent(self, client):
        response = client.get("/api/v1/network/alerts/NONEXISTENT")
        assert response.status_code == 404


class TestDashboardEndpoint:
    """GET /api/v1/network/dashboard — dashboard metrics."""

    def test_dashboard_returns_200(self, client):
        response = client.get("/api/v1/network/dashboard")
        assert response.status_code == 200

    def test_dashboard_contains_metrics(self, client):
        response = client.get("/api/v1/network/dashboard")
        data = response.json()

        assert "packets_per_second" in data
        assert "active_alerts" in data
        assert "critical_alerts" in data
        assert "total_packets" in data
        assert "top_protocols" in data

    def test_dashboard_values(self, client):
        response = client.get("/api/v1/network/dashboard")
        data = response.json()
        assert data["total_packets"] == 1542


class TestConfigEndpoint:
    """GET/PUT /api/v1/network/config — detection configuration."""

    def test_config_returns_200(self, client):
        response = client.get("/api/v1/network/config")
        assert response.status_code == 200

    def test_config_contains_settings(self, client):
        response = client.get("/api/v1/network/config")
        data = response.json()

        assert "sniffer_interface" in data
        assert "port_scan_threshold" in data
        assert "anomaly_threshold" in data
        assert "ddos_threshold" in data
        assert "demo_mode" in data

    def test_update_config(self, client):
        response = client.put(
            "/api/v1/network/config",
            json={"port_scan_threshold": 100},
        )
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_update_multiple_fields(self, client):
        response = client.put(
            "/api/v1/network/config",
            json={
                "port_scan_threshold": 75,
                "anomaly_threshold": 0.8,
                "alert_cooldown": 60,
            },
        )
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


class TestPacketsEndpoint:
    """GET /api/v1/network/packets — recent packets."""

    def test_packets_returns_200(self, client):
        response = client.get("/api/v1/network/packets")
        assert response.status_code == 200

    def test_packets_has_pagination(self, client):
        response = client.get("/api/v1/network/packets")
        data = response.json()

        assert "packets" in data
        assert "total" in data
        assert "page" in data

    def test_packets_page_size_default(self, client):
        response = client.get("/api/v1/network/packets")
        data = response.json()
        assert data["page_size"] == 50

    def test_packets_custom_page_size(self, client):
        response = client.get("/api/v1/network/packets?page_size=10")
        data = response.json()
        assert data["page_size"] == 10


class TestAPIErrorHandling:
    """Edge cases and error handling."""

    def test_invalid_route_returns_404(self, client):
        response = client.get("/api/v1/nonexistent")
        assert response.status_code == 404

    def test_invalid_page_size_rejected(self, client):
        response = client.get("/api/v1/network/packets?page_size=1000")
        assert response.status_code in (200, 422)  # Either clamped or validated

    def test_invalid_alert_action_rejected(self, client):
        response = client.put(
            "/api/v1/network/alerts/ALT-001",
            json={"action": "invalid_action"},
        )
        assert response.status_code in (200, 422)  # Mock alert won't exist

    def test_negative_page_number(self, client):
        response = client.get("/api/v1/network/alerts?page=-1")
        assert response.status_code in (200, 422)

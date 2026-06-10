"""
SENTINEL — Common Monitoring Module
=====================================
Metrics collection, health checks, and system monitoring.

Provides:
    - Prometheus-compatible metrics
    - System health checks
    - Performance counters (packet rates, EPS, latency)
    - Alert threshold monitoring
"""

import time
import logging
import threading
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass
from collections import defaultdict
from enum import Enum

logger = logging.getLogger("sentinel.monitoring")


class MetricType(Enum):
    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"


@dataclass
class Metric:
    name: str
    type: MetricType
    value: float
    labels: Dict[str, str]
    timestamp: float


class MetricsCollector:
    """Collects and exposes metrics for Prometheus scraping."""

    def __init__(self):
        self._counters: Dict[str, float] = defaultdict(float)
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, List[float]] = defaultdict(list)
        self._lock = threading.Lock()
        self._start_time = time.time()

    def increment(self, name: str, value: float = 1.0, labels: Optional[Dict[str, str]] = None):
        """Increment a counter metric."""
        key = self._metric_key(name, labels)
        with self._lock:
            self._counters[key] += value

    def gauge(self, name: str, value: float, labels: Optional[Dict[str, str]] = None):
        """Set a gauge metric."""
        key = self._metric_key(name, labels)
        with self._lock:
            self._gauges[key] = value

    def observe(self, name: str, value: float, labels: Optional[Dict[str, str]] = None):
        """Add an observation to a histogram."""
        key = self._metric_key(name, labels)
        with self._lock:
            self._histograms[key].append(value)
            # Keep last 1000 observations
            if len(self._histograms[key]) > 1000:
                self._histograms[key] = self._histograms[key][-1000:]

    def _metric_key(self, name: str, labels: Optional[Dict[str, str]] = None) -> str:
        if labels:
            label_str = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
            return f"{name}{{{label_str}}}"
        return name

    def get_metrics_text(self) -> str:
        """Generate Prometheus-compatible metrics text."""
        lines = []
        lines.append("# HELP sentinel_metrics SENTINEL platform metrics")
        lines.append("# TYPE sentinel_metrics untyped")
        lines.append("")

        with self._lock:
            for key, value in self._counters.items():
                lines.append(f'sentinel_counter_{key} {value}')
            for key, value in self._gauges.items():
                lines.append(f'sentinel_gauge_{key} {value}')

        lines.append(f"sentinel_uptime_seconds {time.time() - self._start_time}")
        return "\n".join(lines)

    def get_system_health(self) -> Dict:
        """Get system health status."""
        uptime = time.time() - self._start_time
        status = "healthy" if uptime > 0 else "starting"
        return {
            "status": status,
            "uptime_seconds": round(uptime, 2),
            "counters": dict(self._counters),
            "gauges": dict(self._gauges),
            "timestamp": time.time(),
        }


class HealthChecker:
    """Periodically checks health of all system components."""

    def __init__(self):
        self._checks: Dict[str, Callable] = {}
        self._results: Dict[str, Dict] = {}

    def register(self, name: str, check_fn: Callable[[], Dict]):
        self._checks[name] = check_fn

    def run_all(self) -> Dict[str, Dict]:
        for name, fn in self._checks.items():
            try:
                self._results[name] = fn()
            except Exception as e:
                self._results[name] = {"status": "error", "error": str(e)}
        return self._results

    def all_healthy(self) -> bool:
        return all(r.get("status") == "healthy" for r in self._results.values())


# Singleton
metrics = MetricsCollector()
health = HealthChecker()

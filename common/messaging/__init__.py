"""
SENTINEL — Common Messaging Module
===================================
Message queue abstraction supporting Kafka, NATS, and Redis pub/sub.

Provides:
    - Unified publish/subscribe interface
    - Topic-based message routing
    - Async and sync message producers
    - Pluggable backends (Kafka, NATS, Redis)
"""

import json
import logging
from typing import Callable, Dict, List, Optional, Any
from dataclasses import dataclass
from enum import Enum
from abc import ABC, abstractmethod

logger = logging.getLogger("sentinel.messaging")


class MessageBackend(Enum):
    KAFKA = "kafka"
    NATS = "nats"
    REDIS = "redis"
    MEMORY = "memory"  # For development/testing


@dataclass
class Message:
    topic: str
    key: str
    value: Dict[str, Any]
    headers: Dict[str, str]
    timestamp: float

    def to_json(self) -> str:
        return json.dumps({
            "topic": self.topic,
            "key": self.key,
            "value": self.value,
            "headers": self.headers,
            "timestamp": self.timestamp,
        })


class MessageBroker(ABC):
    @abstractmethod
    async def publish(self, topic: str, key: str, value: Dict, headers: Optional[Dict] = None):
        pass

    @abstractmethod
    async def subscribe(self, topic: str, callback: Callable[[Message], None]):
        pass

    @abstractmethod
    async def close(self):
        pass


class MemoryBroker(MessageBroker):
    """In-memory message broker for development."""

    def __init__(self):
        self._subscriptions: Dict[str, List[Callable]] = {}
        self._message_count = 0

    async def publish(self, topic: str, key: str, value: Dict, headers: Optional[Dict] = None):
        msg = Message(topic=topic, key=key, value=value,
                      headers=headers or {}, timestamp=__import__('time').time())
        self._message_count += 1
        if topic in self._subscriptions:
            for cb in self._subscriptions[topic]:
                try:
                    cb(msg)
                except Exception as e:
                    logger.error(f"Message callback error: {e}")

    async def subscribe(self, topic: str, callback: Callable[[Message], None]):
        if topic not in self._subscriptions:
            self._subscriptions[topic] = []
        self._subscriptions[topic].append(callback)
        logger.info(f"Subscribed to topic '{topic}'")

    async def close(self):
        self._subscriptions.clear()
        logger.info("Message broker closed")

    def get_stats(self) -> Dict:
        return {
            "total_messages": self._message_count,
            "active_topics": len(self._subscriptions),
            "active_subscribers": sum(len(v) for v in self._subscriptions.values()),
        }


class MessageQueue:
    """Unified message queue interface."""

    def __init__(self, backend: MessageBackend = MessageBackend.MEMORY):
        self.backend = backend
        if backend == MessageBackend.MEMORY:
            self._broker = MemoryBroker()
        else:
            raise NotImplementedError(f"Backend {backend} not yet implemented")
        self._topics: Dict[str, str] = {
            "alerts": "Security alerts from all detectors",
            "network.flows": "Network flow data",
            "siem.events": "SIEM log events",
            "scan.results": "Vulnerability scan results",
            "threat.iocs": "Threat intelligence IOCs",
            "incidents": "Security incidents",
            "forensics.evidence": "Forensic evidence updates",
            "system.health": "System health status",
        }

    async def publish(self, topic: str, key: str, value: Dict, headers: Optional[Dict] = None):
        if topic not in self._topics:
            logger.warning(f"Unknown topic '{topic}', publishing anyway")
        await self._broker.publish(topic, key, value, headers)

    async def subscribe(self, topic: str, callback: Callable[[Message], None]):
        await self._broker.subscribe(topic, callback)

    async def close(self):
        await self._broker.close()

    def get_stats(self) -> Dict:
        if hasattr(self._broker, 'get_stats'):
            return self._broker.get_stats()
        return {}


# Singleton
message_queue = MessageQueue()

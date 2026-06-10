"""
SENTINEL — Common Storage Module
===================================
Unified storage abstraction supporting PostgreSQL, Elasticsearch, and S3/MinIO.

Provides:
    - Unified read/write interface
    - Time-series optimized storage
    - Full-text search capabilities
    - Object storage for evidence/files
"""

import os
import json
import time
import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from enum import Enum
from datetime import datetime

logger = logging.getLogger("sentinel.storage")


class StorageBackend(Enum):
    POSTGRES = "postgres"
    ELASTICSEARCH = "elasticsearch"
    S3 = "s3"
    MEMORY = "memory"


@dataclass
class StoredObject:
    key: str
    data: Dict[str, Any]
    bucket: str
    timestamp: float
    ttl_seconds: Optional[float] = None

    @property
    def expired(self) -> bool:
        if self.ttl_seconds:
            return time.time() - self.timestamp > self.ttl_seconds
        return False


class StorageManager:
    """Unified storage interface for the SENTINEL platform."""

    def __init__(self, backend: StorageBackend = StorageBackend.MEMORY):
        self.backend = backend
        self._memory_store: Dict[str, Dict] = {}
        self._buckets: Dict[str, List[StoredObject]] = {}
        self._total_objects = 0

    def _get_bucket_path(self, bucket: str, key: str) -> str:
        return f"{bucket}:{key}"

    def put(self, bucket: str, key: str, data: Dict, ttl_seconds: Optional[float] = None) -> StoredObject:
        """Store an object in the specified bucket."""
        obj = StoredObject(
            key=key,
            data=data,
            bucket=bucket,
            timestamp=time.time(),
            ttl_seconds=ttl_seconds,
        )
        path = self._get_bucket_path(bucket, key)
        self._memory_store[path] = data
        if bucket not in self._buckets:
            self._buckets[bucket] = []
        self._buckets[bucket].append(obj)
        self._total_objects += 1

        # Cleanup expired
        if ttl_seconds:
            self._buckets[bucket] = [o for o in self._buckets[bucket] if not o.expired]

        return obj

    def get(self, bucket: str, key: str) -> Optional[Dict]:
        """Retrieve an object by bucket and key."""
        path = self._get_bucket_path(bucket, key)
        return self._memory_store.get(path)

    def list_bucket(self, bucket: str) -> List[StoredObject]:
        """List all objects in a bucket."""
        return [o for o in self._buckets.get(bucket, []) if not o.expired]

    def search(self, bucket: str, query: str) -> List[StoredObject]:
        """Simple key-based search within a bucket."""
        results = []
        for obj in self._buckets.get(bucket, []):
            if obj.expired:
                continue
            if query.lower() in obj.key.lower() or \
               query.lower() in json.dumps(obj.data).lower():
                results.append(obj)
        return results[:100]

    def delete(self, bucket: str, key: str) -> bool:
        """Delete an object."""
        path = self._get_bucket_path(bucket, key)
        if path in self._memory_store:
            del self._memory_store[path]
            self._buckets[bucket] = [o for o in self._buckets.get(bucket, []) if o.key != key]
            return True
        return False

    def get_stats(self) -> Dict:
        """Get storage statistics."""
        bucket_sizes = {}
        for bucket, objects in self._buckets.items():
            active = [o for o in objects if not o.expired]
            bucket_sizes[bucket] = len(active)
        return {
            "total_objects": self._total_objects,
            "total_buckets": len(self._buckets),
            "bucket_sizes": bucket_sizes,
            "backend": self.backend.value,
        }


# Singleton
storage = StorageManager()

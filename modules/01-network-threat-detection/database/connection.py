"""
SENTINEL — Database Connection Manager
=======================================
Async PostgreSQL connection management using SQLAlchemy async support.

Handles connection pooling, session management, and graceful shutdown.
"""

import logging
from typing import AsyncGenerator, Optional

from sqlalchemy.ext.asyncio import (
    AsyncSession, async_sessionmaker, create_async_engine
)
from sqlalchemy import text

from ..config import config
from .schema import create_tables

logger = logging.getLogger("sentinel.database")


class DatabaseManager:
    """
    Manages async PostgreSQL connections and sessions.
    
    Usage:
        db = DatabaseManager()
        await db.connect()
        async with db.session() as session:
            result = await session.execute(query)
        await db.disconnect()
    """
    
    def __init__(self):
        self._engine = None
        self._session_factory = None
        self._connected = False
    
    @property
    def is_connected(self) -> bool:
        return self._connected
    
    async def connect(self) -> None:
        """Initialize the database connection pool."""
        if self._connected:
            return
        
        try:
            self._engine = create_async_engine(
                config.database.url,
                pool_size=config.database.pool_size,
                max_overflow=config.database.max_overflow,
                pool_pre_ping=True,
                echo=False,
            )
            
            self._session_factory = async_sessionmaker(
                self._engine,
                class_=AsyncSession,
                expire_on_commit=False,
            )
            
            # Test connection
            async with self._engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            
            # Create tables
            await create_tables(self._engine)
            
            self._connected = True
            logger.info(f"Connected to PostgreSQL at {config.database.host}:{config.database.port}/{config.database.database}")
        
        except Exception as e:
            logger.warning(f"Database connection failed (will operate in memory-only mode): {e}")
            self._connected = False
    
    async def disconnect(self) -> None:
        """Close the database connection pool."""
        if self._engine:
            await self._engine.dispose()
            self._connected = False
            logger.info("Database connection closed")
    
    async def session(self) -> AsyncGenerator[AsyncSession, None]:
        """
        Get an async database session.
        
        Yields:
            AsyncSession for database operations
        """
        if not self._session_factory:
            raise RuntimeError("Database not connected. Call connect() first.")
        
        async with self._session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise
    
    async def execute(self, query, params=None):
        """Execute a raw SQL query."""
        async with self.session() as session:
            result = await session.execute(query, params)
            return result
    
    async def insert_packet(self, packet_data: dict) -> Optional[str]:
        """Insert a captured packet and return its ID."""
        if not self._connected:
            return None
        
        from .schema import CapturedPacketDB
        async with self.session() as session:
            record = CapturedPacketDB(**packet_data)
            session.add(record)
            await session.flush()
            return record.id
    
    async def insert_alert(self, alert_data: dict) -> Optional[str]:
        """Insert a threat alert and return its ID."""
        if not self._connected:
            return None
        
        from .schema import ThreatAlertDB
        async with self.session() as session:
            record = ThreatAlertDB(**alert_data)
            session.add(record)
            await session.flush()
            return record.id
    
    async def get_recent_alerts(self, limit: int = 50, severity: Optional[str] = None) -> list:
        """Get recent threat alerts."""
        if not self._connected:
            return []
        
        from sqlalchemy import select, desc
        from .schema import ThreatAlertDB
        
        async with self.session() as session:
            query = select(ThreatAlertDB).order_by(desc(ThreatAlertDB.timestamp)).limit(limit)
            if severity:
                query = query.where(ThreatAlertDB.severity == severity)
            result = await session.execute(query)
            return result.scalars().all()
    
    async def get_alert_stats(self) -> dict:
        """Get alert statistics grouped by severity."""
        if not self._connected:
            return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
        
        from sqlalchemy import select, func
        from .schema import ThreatAlertDB
        
        async with self.session() as session:
            result = await session.execute(
                select(
                    ThreatAlertDB.severity,
                    func.count(ThreatAlertDB.id)
                ).group_by(ThreatAlertDB.severity)
            )
            counts = {row[0]: row[1] for row in result}
            
            total = sum(counts.values())
            return {
                "total": total,
                **{sev: counts.get(sev, 0) for sev in ["critical", "high", "medium", "low"]},
            }

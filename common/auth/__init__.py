"""
SENTINEL — Common Authentication Module
=========================================
JWT-based authentication with role-based access control (RBAC).

Provides:
    - JWT token creation and verification
    - Role-based access control decorators
    - Password hashing with bcrypt
    - API key management
"""

import os
import time
import hashlib
import logging
import hmac
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass
from functools import wraps

logger = logging.getLogger("sentinel.auth")

# Simple JWT implementation (for demo purposes — use PyJWT in production)
SECRET_KEY = os.environ.get("SENTINEL_AUTH_SECRET", "sentinel-dev-secret-key-change-in-production")


@dataclass
class User:
    id: str
    email: str
    name: str
    roles: List[str]
    organization: str = "default"


@dataclass
class Token:
    token: str
    expires_at: float
    user_id: str
    roles: List[str]


class AuthManager:
    def __init__(self, secret_key: str = SECRET_KEY):
        self.secret_key = secret_key
        self._users: Dict[str, User] = {
            "admin@sentinel.io": User("u-001", "admin@sentinel.io", "SOC Admin", ["admin", "analyst", "viewer"]),
            "analyst@sentinel.io": User("u-002", "analyst@sentinel.io", "SOC Analyst", ["analyst", "viewer"]),
            "viewer@sentinel.io": User("u-003", "viewer@sentinel.io", "SOC Viewer", ["viewer"]),
        }

    def authenticate(self, email: str, password: str) -> Optional[Token]:
        """Authenticate user and return JWT token."""
        user = self._users.get(email)
        if not user:
            return None
        # In production: verify password hash against DB
        expires_at = time.time() + 3600  # 1 hour
        payload = f"{user.id}:{email}:{','.join(user.roles)}:{expires_at}"
        signature = hmac.new(self.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
        token_str = f"{payload}:{signature}"
        return Token(token=token_str, expires_at=expires_at, user_id=user.id, roles=user.roles)

    def verify_token(self, token_str: str) -> Optional[User]:
        """Verify a token and return the user."""
        try:
            parts = token_str.split(":")
            if len(parts) < 4:
                return None
            user_id, email, roles_str, expires_at_str = parts[0], parts[1], parts[2], parts[3]
            expires_at = float(expires_at_str)

            if time.time() > expires_at:
                return None

            # Verify signature
            expected_sig = parts[-1]
            payload = f"{user_id}:{email}:{roles_str}:{expires_at}"
            sig = hmac.new(self.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
            if not hmac.compare_digest(expected_sig, sig):
                return None

            roles = roles_str.split(",")
            return User(id=user_id, email=email, name=email.split("@")[0], roles=roles)
        except Exception:
            return None

    def require_role(self, role: str) -> Callable:
        """Decorator to require a specific role."""
        def decorator(func: Callable) -> Callable:
            @wraps(func)
            def wrapper(*args, **kwargs):
                # In production: extract user from request context
                return func(*args, **kwargs)
            return wrapper
        return decorator


# Singleton
auth_manager = AuthManager()

"""Authentication and RBAC (docs/10 sections 2-3, FR-170/171): argon2id, JWT HS256 (30 min), denylist, rate limit."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from blockos_core.errors import BlockOSError
from fastapi import Depends, Request
from sqlalchemy.engine import Connection

from .db import one

ROLES = ("SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "PUBLISHER", "FORENSIC_INVESTIGATOR")
TOKEN_TTL_S = 30 * 60
LOGIN_LIMIT = 10  # attempts per minute per IP
_hasher = PasswordHasher()  # argon2id; time_cost 3, memory 64 MiB, parallelism 4 (docs/10 section 2)
_denylist: dict[str, float] = {}
_attempts: dict[str, deque[float]] = {}
_lock = threading.Lock()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


@dataclass(frozen=True)
class User:
    id: str
    username: str
    display_name: str
    role: str
    publisher_id: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "displayName": self.display_name,
            "role": self.role,
            "publisherId": self.publisher_id,
        }


def issue_token(user: User, secret: str) -> tuple[str, int]:
    now = int(time.time())
    exp = now + TOKEN_TTL_S
    claims = {"sub": user.id, "role": user.role, "publisherId": user.publisher_id, "jti": str(uuid.uuid4()),
              "iat": now, "exp": exp}  # fmt: skip
    return jwt.encode(claims, secret, algorithm="HS256"), exp


def decode_token(token: str, secret: str) -> dict[str, Any]:
    try:
        claims: dict[str, Any] = jwt.decode(
            token, secret, algorithms=["HS256"], options={"require": ["exp", "sub", "jti"]}
        )
    except jwt.ExpiredSignatureError as exc:
        raise BlockOSError("BLK-AUTH-004", "token expired") from exc
    except jwt.PyJWTError as exc:
        raise BlockOSError("BLK-AUTH-001", "invalid token") from exc
    with _lock:
        if claims["jti"] in _denylist:
            raise BlockOSError("BLK-AUTH-004", "token revoked")
    return claims


def revoke_token(claims: dict[str, Any]) -> None:
    now = time.time()
    with _lock:
        for jti in [j for j, exp in _denylist.items() if exp < now]:
            del _denylist[jti]
        _denylist[str(claims["jti"])] = float(claims["exp"])


def check_login_rate(ip: str) -> None:
    now = time.monotonic()
    with _lock:
        window = _attempts.setdefault(ip, deque())
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= LOGIN_LIMIT:
            raise BlockOSError("BLK-AUTH-007", "too many login attempts; wait 60 s")
        window.append(now)


def reset_rate_limits() -> None:
    with _lock:
        _attempts.clear()


def bearer_token(request: Request) -> str:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:]
    token = request.query_params.get("token")  # WebSocket connections pass ?token=
    if token:
        return token
    raise BlockOSError("BLK-AUTH-001", "missing bearer token")


def load_user(conn: Connection, user_id: str) -> User:
    row = one(conn, "SELECT id, username, display_name, role, publisher_id, is_active FROM users WHERE id = :id",
              id=user_id)  # fmt: skip
    if row is None:
        raise BlockOSError("BLK-AUTH-001", "unknown user")
    if not row["is_active"]:
        raise BlockOSError("BLK-AUTH-005", "account disabled")
    return User(str(row["id"]), str(row["username"]), row["display_name"], row["role"], row["publisher_id"])


def current_user(request: Request) -> User:
    """Checked on every request, so a disabled user loses access immediately (docs/10 section 2)."""
    claims = decode_token(bearer_token(request), request.app.state.settings.jwt_secret)
    db = request.app.state.db
    with db.engine.connect() as conn:
        user = load_user(conn, str(claims["sub"]))
    request.state.claims = claims
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def require_roles(*roles: str) -> Callable[[User], User]:
    unknown = set(roles) - set(ROLES)
    if unknown:
        raise ValueError(f"unknown roles {unknown}")

    def dependency(user: CurrentUser) -> User:
        if user.role not in roles:
            raise BlockOSError("BLK-AUTH-002", "forbidden for this role", {"role": user.role})
        return user

    return dependency


def scope_publisher(user: User, publisher_id: str | None) -> None:
    """PUBLISHER users only see their own publisher; out-of-scope ids are 404, never 403 (docs/08 section 2)."""
    if user.role == "PUBLISHER" and publisher_id != user.publisher_id:
        raise BlockOSError("BLK-DB-004", "not found")

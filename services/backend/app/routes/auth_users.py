"""API-AUTH-01..03, API-USER-01..03 (docs/08 section 4.1). Custody records for user changes arrive in M6."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from blockos_core.errors import BlockOSError
from fastapi import APIRouter, Depends, Request
from pydantic import Field

from .. import custody
from ..auth import (
    CurrentUser,
    User,
    check_login_rate,
    hash_password,
    issue_token,
    load_user,
    require_roles,
    revoke_token,
    verify_password,
)
from ..common import ApiModel, correlation_id, ts
from ..db import execute, must, one, rows
from ..schemas import ERROR_RESPONSES, LoginOut, Page, UserOut, UserRecordOut

router = APIRouter(prefix="/api/v1")
Role = Literal["SYSTEM_ADMINISTRATOR", "SECURITY_ADMINISTRATOR", "PUBLISHER", "FORENSIC_INVESTIGATOR"]
SysAdmin = Annotated[User, Depends(require_roles("SYSTEM_ADMINISTRATOR"))]


class LoginRequest(ApiModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(ApiModel):
    username: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    display_name: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=12, max_length=256)
    role: Role
    publisher_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,31}$")


class UserUpdate(ApiModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=128)
    role: Role | None = None
    publisher_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,31}$")
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=256)


def user_json(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "username": str(row["username"]),
        "displayName": row["display_name"],
        "role": row["role"],
        "publisherId": row["publisher_id"],
        "isActive": row["is_active"],
        "createdAt": ts(row["created_at"]),
        "lastLoginAt": ts(row["last_login_at"]),
    }


@router.post(
    "/auth/login",
    operation_id="apiAuth01Login",
    response_model=LoginOut,
    responses=ERROR_RESPONSES,
    tags=["auth"],
)
def login(body: LoginRequest, request: Request) -> dict[str, Any]:
    check_login_rate(request.client.host if request.client else "unknown")
    db = request.app.state.db
    with db.engine.begin() as conn:
        row = one(conn, "SELECT * FROM users WHERE username = :u", u=body.username)
        failure = None
        if row is None or not verify_password(row["password_hash"], body.password):
            failure = ("BLK-AUTH-003", "invalid credentials")
        elif not row["is_active"]:
            failure = ("BLK-AUTH-005", "account disabled")
        if failure is None and row is not None:
            execute(conn, "UPDATE users SET last_login_at = now() WHERE id = :id", id=row["id"])
            user = load_user(conn, str(row["id"]))
            custody.record(conn, "LOGIN_SUCCEEDED", "user", user.id, actor=custody.actor_of(user),
                           correlation_id=correlation_id(request))  # fmt: skip
    if (
        failure is not None
    ):  # the failed attempt is a custody record of its own (the password is never logged)
        custody.record_now(db, "LOGIN_FAILED", "user", body.username[:64],
                           actor={"id": None, "username": body.username[:64], "role": "UNAUTHENTICATED"},
                           details={"code": failure[0]}, correlation_id=correlation_id(request))  # fmt: skip
        raise BlockOSError(*failure)
    token, exp = issue_token(user, request.app.state.settings.jwt_secret)
    from datetime import UTC, datetime

    from blockos_core import canonical

    return {"accessToken": token, "expiresAt": canonical.format_timestamp(datetime.fromtimestamp(exp, UTC)),
            "user": user.to_json()}  # fmt: skip


@router.get(
    "/auth/me", operation_id="apiAuth02Me", response_model=UserOut, responses=ERROR_RESPONSES, tags=["auth"]
)
def me(user: CurrentUser) -> dict[str, Any]:
    return user.to_json()


@router.post("/auth/logout", status_code=204, operation_id="apiAuth03Logout", tags=["auth"])
def logout(user: CurrentUser, request: Request) -> None:
    revoke_token(request.state.claims)


@router.get(
    "/users",
    operation_id="apiUser01ListUsers",
    response_model=Page[UserRecordOut],
    responses=ERROR_RESPONSES,
    tags=["users"],
)
def list_users(
    _: SysAdmin, request: Request, role: Role | None = None, isActive: bool | None = None
) -> dict[str, Any]:
    with request.app.state.db.engine.connect() as conn:
        items = rows(conn, "SELECT * FROM users WHERE (CAST(:r AS text) IS NULL OR role = :r) AND"
                           " (CAST(:a AS boolean) IS NULL OR is_active = :a) ORDER BY username", r=role, a=isActive)  # fmt: skip
    return {"items": [user_json(r) for r in items], "nextCursor": None}


def _check_publisher_link(conn: Any, role: str, publisher_id: str | None) -> None:
    if (role == "PUBLISHER") != (publisher_id is not None):
        raise BlockOSError("BLK-DB-007", "publisherId is required exactly when role is PUBLISHER")
    if (
        publisher_id
        and one(conn, "SELECT 1 AS x FROM publishers WHERE publisher_id = :p", p=publisher_id) is None
    ):
        raise BlockOSError("BLK-DB-004", f"publisher {publisher_id} not found")


@router.post(
    "/users",
    status_code=201,
    operation_id="apiUser02CreateUser",
    response_model=UserRecordOut,
    responses=ERROR_RESPONSES,
    tags=["users"],
)
def create_user(body: UserCreate, admin: SysAdmin, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.begin() as conn:
        if one(conn, "SELECT 1 AS x FROM users WHERE username = :u", u=body.username):
            raise BlockOSError("BLK-DB-002", "username already exists")
        _check_publisher_link(conn, body.role, body.publisher_id)
        uid = str(uuid.uuid4())
        execute(conn, "INSERT INTO users (id, username, display_name, password_hash, role, publisher_id) VALUES"
                      " (:id, :u, :d, :h, :r, :p)", id=uid, u=body.username, d=body.display_name,
                h=hash_password(body.password), r=body.role, p=body.publisher_id)  # fmt: skip
        row = one(conn, "SELECT * FROM users WHERE id = :id", id=uid)
        custody.record(conn, "USER_CREATED", "user", uid, actor=custody.actor_of(admin),
                       details={"username": body.username, "role": body.role}, correlation_id=correlation_id(request))  # fmt: skip
    row = must(row)
    return user_json(row)


@router.patch(
    "/users/{user_id}",
    operation_id="apiUser03UpdateUser",
    response_model=UserRecordOut,
    responses=ERROR_RESPONSES,
    tags=["users"],
)
def update_user(user_id: uuid.UUID, body: UserUpdate, admin: SysAdmin, request: Request) -> dict[str, Any]:
    with request.app.state.db.engine.begin() as conn:
        row = one(conn, "SELECT * FROM users WHERE id = :id", id=str(user_id))
        if row is None:
            raise BlockOSError("BLK-DB-004", "user not found")
        if str(user_id) == admin.id and body.is_active is False:
            raise BlockOSError("BLK-AUTH-008", "you cannot disable your own account")
        role = body.role or row["role"]
        pub = body.publisher_id if "publisher_id" in body.model_fields_set else row["publisher_id"]
        if role != "PUBLISHER" and "publisher_id" not in body.model_fields_set:
            pub = None
        _check_publisher_link(conn, role, pub)
        execute(
            conn,
            "UPDATE users SET display_name = :d, role = :r, publisher_id = :p, is_active = :a,"
            " password_hash = :h, updated_at = now() WHERE id = :id",
            d=body.display_name or row["display_name"], r=role, p=pub,
            a=row["is_active"] if body.is_active is None else body.is_active,
            h=hash_password(body.password) if body.password else row["password_hash"], id=str(user_id),
        )  # fmt: skip
        updated = one(conn, "SELECT * FROM users WHERE id = :id", id=str(user_id))
        changed = sorted(f for f in body.model_fields_set if f != "password") + (
            ["password"] if body.password else []
        )
        custody.record(conn, "USER_UPDATED", "user", str(user_id), actor=custody.actor_of(admin),
                       details={"fields": ",".join(changed)}, correlation_id=correlation_id(request))  # fmt: skip
    updated = must(updated)
    return user_json(updated)

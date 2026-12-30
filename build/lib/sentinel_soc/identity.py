"""Password verification, persistent sessions, and role authorization."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .config import Settings
from .util import new_id, now_utc
from .validation import ValidationError, username as validate_username


PASSWORD_ITERATIONS = 260_000
DUMMY_PASSWORD_HASH = "pbkdf2_sha256$260000$MDAwMDAwMDAwMDAwMDAwMA$" + "A" * 43
ROLES = {"viewer", "analyst", "responder", "tenant_admin"}
ROLE_LEVEL = {"viewer": 0, "analyst": 1, "responder": 2, "tenant_admin": 3}


@dataclass(frozen=True, slots=True)
class Principal:
    id: str
    tenant_id: str
    username: str
    role: str
    csrf_token: str


class AuthenticationError(PermissionError):
    pass


class AuthorizationError(PermissionError):
    pass


def hash_password(password: str, salt: bytes | None = None) -> str:
    if len(password) < 12 or len(password) > 256:
        raise ValueError("password must contain between 12 and 256 characters")
    actual_salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, PASSWORD_ITERATIONS)
    salt_text = base64.urlsafe_b64encode(actual_salt).decode("ascii").rstrip("=")
    digest_text = base64.urlsafe_b64encode(derived).decode("ascii").rstrip("=")
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt_text}${digest_text}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, digest_text = encoded.split("$", 3)
        iterations = int(iterations_text)
        if algorithm != "pbkdf2_sha256" or not 100_000 <= iterations <= 1_000_000:
            return False
        salt = _unb64(salt_text)
        expected = _unb64(digest_text)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeEncodeError):
        return False


def login(connection: sqlite3.Connection, tenant_id: str, raw_username: str, password: str,
          settings: Settings) -> tuple[str, Principal]:
    try:
        name = validate_username(raw_username)
    except ValidationError:
        name = "invalid-user"
    row = connection.execute(
        "SELECT id,tenant_id,username,password_hash,role,active FROM users "
        "WHERE tenant_id=? AND username=?",
        (tenant_id, name),
    ).fetchone()
    stored = row["password_hash"] if row is not None else DUMMY_PASSWORD_HASH
    valid = verify_password(password, stored) if isinstance(password, str) and len(password) <= 256 else False
    if row is None or not valid or not row["active"]:
        raise AuthenticationError("invalid username or password")
    raw_token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    expires = (datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)).isoformat(
        timespec="seconds"
    )
    connection.execute(
        "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
        (hashlib.sha256(raw_token.encode("ascii")).hexdigest(), row["id"], csrf, expires, now_utc()),
    )
    principal = Principal(row["id"], row["tenant_id"], row["username"], row["role"], csrf)
    return raw_token, principal


def authenticate(connection: sqlite3.Connection, raw_token: str | None) -> Principal | None:
    if not raw_token or len(raw_token) > 128:
        return None
    token_hash = hashlib.sha256(raw_token.encode("utf-8", errors="ignore")).hexdigest()
    row = connection.execute(
        "SELECT u.id,u.tenant_id,u.username,u.role,s.csrf_token,s.expires_at,u.active "
        "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
        (token_hash,),
    ).fetchone()
    if row is None or not row["active"]:
        return None
    if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
        connection.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
        return None
    return Principal(row["id"], row["tenant_id"], row["username"], row["role"], row["csrf_token"])


def logout(connection: sqlite3.Connection, raw_token: str | None) -> None:
    if raw_token:
        digest = hashlib.sha256(raw_token.encode("utf-8", errors="ignore")).hexdigest()
        connection.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))


def require_role(principal: Principal, minimum: str) -> None:
    if minimum not in ROLE_LEVEL or principal.role not in ROLE_LEVEL:
        raise AuthorizationError("role is not authorized for this action")
    if ROLE_LEVEL[principal.role] < ROLE_LEVEL[minimum]:
        raise AuthorizationError(f"{minimum} role or higher is required")


def create_user(connection: sqlite3.Connection, tenant_id: str, name: str, password: str,
                role: str) -> str:
    username = validate_username(name)
    if role not in ROLES:
        raise ValidationError("role is invalid")
    user_id = new_id("usr")
    connection.execute(
        "INSERT INTO users(id,tenant_id,username,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
        (user_id, tenant_id, username, hash_password(password), role, now_utc()),
    )
    return user_id


def change_password(connection: sqlite3.Connection, principal: Principal,
                    current_password: str, new_password: str, raw_token: str,
                    request_id: str) -> dict[str, int | str]:
    """Rotate the signed-in user's password and revoke their other sessions."""
    require_role(principal, "viewer")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        raise ValidationError("current_password and new_password must be text")
    if len(current_password) > 256:
        raise ValidationError("current_password is too long")
    if not 12 <= len(new_password) <= 256:
        raise ValidationError("new_password must contain between 12 and 256 characters")
    row = connection.execute(
        "SELECT password_hash FROM users WHERE tenant_id=? AND id=? AND active=1",
        (principal.tenant_id, principal.id),
    ).fetchone()
    if row is None or not verify_password(current_password, row["password_hash"]):
        raise AuthenticationError("current password is incorrect")
    if verify_password(new_password, row["password_hash"]):
        raise ValidationError("new password must differ from the current password")
    encoded = hash_password(new_password)
    token_digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    session = connection.execute(
        "SELECT 1 FROM sessions WHERE token_hash=? AND user_id=?",
        (token_digest, principal.id),
    ).fetchone()
    if session is None:
        raise AuthenticationError("current session is no longer active")
    connection.execute(
        "UPDATE users SET password_hash=? WHERE tenant_id=? AND id=?",
        (encoded, principal.tenant_id, principal.id),
    )
    removed = connection.execute(
        "DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (principal.id, token_digest)
    ).rowcount
    from .audit import record_audit
    record_audit(connection, principal, principal.tenant_id, "account.password_changed", "user",
                 principal.id, request_id, {"other_sessions_revoked": removed})
    return {"user_id": principal.id, "other_sessions_revoked": int(removed)}


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

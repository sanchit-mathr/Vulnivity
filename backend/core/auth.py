"""
Authentication and session management for Vulnivity.

Supports:
  - Salted PBKDF2-HMAC-SHA256 password hashing (with automatic upgrade from legacy plaintext)
  - First-run admin password setup when no password is configured yet
  - HttpOnly + SameSite=Strict session cookies with double-submit CSRF protection
  - Bearer JWT compatibility for API/CLI/test clients
  - Server-side session revocation via token version & revoked session JTI list
  - Sliding-window brute-force throttling and security audit logging
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings

logger = logging.getLogger("Vulnivity.core.auth")

_ALGORITHM = "HS256"
_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours
_PBKDF2_PREFIX = "pbkdf2_sha256"
_PBKDF2_ITERATIONS = 310_000
_MIN_PASSWORD_LENGTH = 8
_MAX_PASSWORD_LENGTH = 128

_ADMIN_PASSWORD_KEY = "admin_password"  # noqa: S105
_TOKEN_VERSION_KEY = "auth_token_version"  # noqa: S105
_REVOKED_JTIS_KEY = "auth_revoked_jtis"  # noqa: S105

SESSION_COOKIE_NAME = "vulnivity_session"
CSRF_COOKIE_NAME = "vulnivity_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"

_LOGIN_MAX_FAILURES = 5
_LOGIN_WINDOW_SECONDS = 60

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = _TOKEN_EXPIRE_MINUTES * 60
    expires_at: str | None = None
    issued_at: str | None = None
    session_id: str | None = None


class SessionInfo(BaseModel):
    session_id: str
    issued_at: str
    expires_at: str


class AuthStatusResponse(BaseModel):
    setup_required: bool
    authenticated: bool
    username: str | None = None
    session: SessionInfo | None = None


# ---------------------------------------------------------------------------
# In-memory revocation cache & brute-force rate limiter
# ---------------------------------------------------------------------------

_cached_token_version: int = 1
_revoked_jtis: dict[str, int] = {}  # jti -> exp unix timestamp


class LoginAttemptLimiter:
    """Sliding-window tracker for failed login attempts keyed by client IP and username."""

    def __init__(self, max_failures: int = _LOGIN_MAX_FAILURES, window_seconds: int = _LOGIN_WINDOW_SECONDS) -> None:
        self._max_failures = max_failures
        self._window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    def _evict(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self._window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    async def check_allowed(self, key: str) -> int | None:
        """Return remaining cooldown seconds if locked out, otherwise None."""
        now = time.monotonic()
        async with self._lock:
            bucket = self._failures[key]
            self._evict(bucket, now)
            if len(bucket) >= self._max_failures:
                retry_after = max(1, int(bucket[0] + self._window - now) + 1)
                return retry_after
            return None

    async def record_failure(self, key: str) -> None:
        now = time.monotonic()
        async with self._lock:
            bucket = self._failures[key]
            self._evict(bucket, now)
            bucket.append(now)

    async def clear(self, key: str) -> None:
        async with self._lock:
            self._failures.pop(key, None)


_login_limiter = LoginAttemptLimiter()


def reset_auth_runtime_state() -> None:
    """Reset in-memory revocation cache and login limiter (primarily for isolated tests)."""
    global _cached_token_version
    _cached_token_version = 1
    _revoked_jtis.clear()
    _login_limiter._failures.clear()


# ---------------------------------------------------------------------------
# Persistent local signing key
# ---------------------------------------------------------------------------

def ensure_persistent_signing_key() -> None:
    """Persist an auto-generated signing key in data_dir across restarts when SECRET_KEY is unset."""
    if not getattr(settings, "_ephemeral_secret", False):
        return
    key_path = Path(settings.data_dir) / ".signing_key"
    try:
        if key_path.is_file():
            existing = key_path.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                settings.secret_key = existing
                return
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(settings.secret_key, encoding="utf-8")
        if os.name != "nt":
            os.chmod(key_path, 0o600)
        logger.info("Persisted local JWT signing key to %s", key_path.name)
    except OSError as exc:
        logger.warning("Could not persist signing key (%s); using process-local key", type(exc).__name__)


# ---------------------------------------------------------------------------
# Password hashing & validation
# ---------------------------------------------------------------------------

def hash_password(password: str, *, iterations: int = _PBKDF2_ITERATIONS) -> str:
    """Create a salted PBKDF2-HMAC-SHA256 password hash."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"{_PBKDF2_PREFIX}${iterations}${salt_b64}${digest_b64}"


def verify_password(password: str, stored: str) -> tuple[bool, bool]:
    """
    Verify password against stored hash (or legacy plaintext).
    Returns (is_valid, needs_rehash).
    """
    if stored.startswith(f"{_PBKDF2_PREFIX}$"):
        parts = stored.split("$", 3)
        if len(parts) != 4:
            return False, False
        try:
            iterations = int(parts[1])
            salt = base64.urlsafe_b64decode(parts[2].encode("ascii"))
            expected_digest = base64.urlsafe_b64decode(parts[3].encode("ascii"))
        except Exception:
            return False, False
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        valid = hmac.compare_digest(computed, expected_digest)
        return valid, (valid and iterations < _PBKDF2_ITERATIONS)

    # Legacy plaintext value stored in DB — constant-time verify & flag for upgrade
    valid = hmac.compare_digest(password.encode("utf-8"), stored.encode("utf-8"))
    return valid, valid


def validate_new_password(password: str) -> str:
    """Validate password complexity/length rules for admin setup and password rotation."""
    if not password or not password.strip():
        raise HTTPException(status_code=422, detail="Password cannot be empty or whitespace only.")
    if len(password) < _MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=f"Password must be at least {_MIN_PASSWORD_LENGTH} characters long.",
        )
    if len(password) > _MAX_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=f"Password must not exceed {_MAX_PASSWORD_LENGTH} characters.",
        )
    return password


# ---------------------------------------------------------------------------
# DB helpers for credentials & revocation state
# ---------------------------------------------------------------------------

async def _get_setting(db: AsyncSession, key: str) -> str | None:
    from backend.database.models import AppSettings

    row = (await db.execute(select(AppSettings).where(AppSettings.key == key))).scalar_one_or_none()
    return row.value if row else None


async def _set_setting(db: AsyncSession, key: str, value: str) -> None:
    from backend.database.models import AppSettings

    row = (await db.execute(select(AppSettings).where(AppSettings.key == key))).scalar_one_or_none()
    if row is None:
        db.add(AppSettings(key=key, value=value))
    else:
        row.value = value
    await db.flush()


async def is_setup_required(db: AsyncSession) -> bool:
    """Return True if no admin password has been initialized yet."""
    stored = await _get_setting(db, _ADMIN_PASSWORD_KEY)
    return not bool(stored)


async def _sync_revocation_state(db: AsyncSession) -> int:
    """Synchronize cached token version & revoked JTIs from DB."""
    global _cached_token_version

    ver_raw = await _get_setting(db, _TOKEN_VERSION_KEY)
    if ver_raw is not None:
        try:
            ver = max(1, int(ver_raw))
            if ver > _cached_token_version:
                _cached_token_version = ver
            elif ver < _cached_token_version:
                _cached_token_version = ver
        except ValueError:
            pass

    revoked_raw = await _get_setting(db, _REVOKED_JTIS_KEY)
    if revoked_raw:
        try:
            loaded = json.loads(revoked_raw)
            if isinstance(loaded, dict):
                now = int(time.time())
                for jti, exp in loaded.items():
                    if isinstance(jti, str) and isinstance(exp, int) and exp > now:
                        _revoked_jtis[jti] = exp
        except Exception as exc:
            logger.debug("Ignoring invalid revoked session payload (%s)", type(exc).__name__)
    return _cached_token_version


def _prune_revoked(now: int) -> None:
    expired = [jti for jti, exp in _revoked_jtis.items() if exp <= now]
    for jti in expired:
        _revoked_jtis.pop(jti, None)


# ---------------------------------------------------------------------------
# JWT minting & cookie helpers
# ---------------------------------------------------------------------------

def _create_token(
    username: str,
    *,
    token_version: int | None = None,
    jti: str | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    now = datetime.now(UTC)
    expire = now + (expires_delta or timedelta(minutes=_TOKEN_EXPIRE_MINUTES))
    payload = {
        "sub": username,
        "jti": jti or secrets.token_urlsafe(16),
        "ver": token_version if token_version is not None else _cached_token_version,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=_ALGORITHM)


def _token_metadata(token: str) -> TokenResponse:
    payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
    iat = payload.get("iat")
    exp = payload.get("exp")
    jti = payload.get("jti")
    issued_at = datetime.fromtimestamp(int(iat), UTC).isoformat() if iat is not None else None
    expires_at = datetime.fromtimestamp(int(exp), UTC).isoformat() if exp is not None else None
    return TokenResponse(
        access_token=token,
        expires_in=_TOKEN_EXPIRE_MINUTES * 60,
        expires_at=expires_at,
        issued_at=issued_at,
        session_id=str(jti) if jti else None,
    )


def set_session_cookies(response: Response, request: Request, token: str) -> str:
    """Attach HttpOnly SameSite=Strict session cookie and double-submit CSRF cookie."""
    secure = request.url.scheme == "https"
    csrf_token = secrets.token_urlsafe(24)
    max_age = _TOKEN_EXPIRE_MINUTES * 60
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=secure,
        path="/api",
        max_age=max_age,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        samesite="strict",
        secure=secure,
        path="/",
        max_age=max_age,
    )
    return csrf_token


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/api", samesite="strict")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", samesite="strict")


def _client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return "unknown"
    return request.client.host or "unknown"


# ---------------------------------------------------------------------------
# Auth workflows: setup, login, password change, logout, revoke-all
# ---------------------------------------------------------------------------

async def setup_admin_password(password: str, db: AsyncSession, request: Request | None = None) -> TokenResponse:
    """Initialize admin password hash on first run and issue an authenticated session."""
    if not await is_setup_required(db):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial setup has already been completed.",
        )
    validate_new_password(password)
    hashed = hash_password(password)
    await _set_setting(db, _ADMIN_PASSWORD_KEY, hashed)
    version = await _sync_revocation_state(db)
    await _set_setting(db, _TOKEN_VERSION_KEY, str(version))
    await db.commit()

    token = _create_token("admin", token_version=version)
    meta = _token_metadata(token)
    logger.info("event=auth_setup_completed user=admin ip=%s session=%s", _client_ip(request), meta.session_id)
    return meta


async def issue_token(
    form: OAuth2PasswordRequestForm,
    db: AsyncSession,
    request: Request | None = None,
) -> TokenResponse:
    """Validate credentials with brute-force throttling, hashed password check, and audit logging."""
    ip = _client_ip(request)
    limit_key = f"{ip}:{form.username}"
    retry_after = await _login_limiter.check_allowed(limit_key)
    if retry_after is not None:
        logger.warning("event=auth_login_throttled user=%s ip=%s retry_after=%ds", form.username, ip, retry_after)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed sign-in attempts. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after), "X-Error-Code": "AUTH-429"},
        )

    if await is_setup_required(db):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Initial admin setup is required before signing in.",
        )

    stored = await _get_setting(db, _ADMIN_PASSWORD_KEY)
    if form.username != "admin" or not stored:
        await _login_limiter.record_failure(limit_key)
        logger.warning("event=auth_login_failed user=%s ip=%s reason=invalid_username", form.username, ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    valid, needs_upgrade = verify_password(form.password, stored)
    if not valid:
        await _login_limiter.record_failure(limit_key)
        logger.warning("event=auth_login_failed user=admin ip=%s reason=invalid_password", ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if needs_upgrade:
        await _set_setting(db, _ADMIN_PASSWORD_KEY, hash_password(form.password))
        await db.commit()
        logger.info("event=auth_password_upgraded user=admin")

    await _login_limiter.clear(limit_key)
    version = await _sync_revocation_state(db)
    token = _create_token("admin", token_version=version)
    meta = _token_metadata(token)
    logger.info("event=auth_login_success user=admin ip=%s session=%s", ip, meta.session_id)
    return meta


async def change_admin_password(
    current_password: str,
    new_password: str,
    db: AsyncSession,
    request: Request | None = None,
) -> TokenResponse:
    """Verify current password, rotate hash, revoke all prior tokens, and issue a fresh token."""
    stored = await _get_setting(db, _ADMIN_PASSWORD_KEY)
    if not stored:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Admin password is not configured.")
    valid, _ = verify_password(current_password, stored)
    if not valid:
        logger.warning("event=auth_password_change_failed ip=%s reason=invalid_current_password", _client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect.")

    validate_new_password(new_password)
    if hmac.compare_digest(current_password.encode("utf-8"), new_password.encode("utf-8")):
        raise HTTPException(status_code=422, detail="New password must differ from current password.")

    await _set_setting(db, _ADMIN_PASSWORD_KEY, hash_password(new_password))
    new_version = await revoke_all_sessions(db, request=request, commit=False)
    await db.commit()

    token = _create_token("admin", token_version=new_version)
    meta = _token_metadata(token)
    logger.info("event=auth_password_changed user=admin ip=%s new_version=%d", _client_ip(request), new_version)
    return meta


async def revoke_session(token: str | None, db: AsyncSession, request: Request | None = None) -> None:
    """Revoke a single JWT session by its JTI."""
    if not token:
        return
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
    except JWTError:
        return
    jti = payload.get("jti")
    exp = payload.get("exp")
    if isinstance(jti, str) and isinstance(exp, int):
        now = int(time.time())
        _prune_revoked(now)
        if exp > now:
            _revoked_jtis[jti] = exp
            await _set_setting(db, _REVOKED_JTIS_KEY, json.dumps(_revoked_jtis))
            await db.commit()
        logger.info("event=auth_logout user=admin ip=%s session=%s", _client_ip(request), jti)


async def revoke_all_sessions(db: AsyncSession, request: Request | None = None, *, commit: bool = True) -> int:
    """Increment auth_token_version so all existing tokens across every browser/device become invalid."""
    global _cached_token_version
    current = await _sync_revocation_state(db)
    new_version = current + 1
    _cached_token_version = new_version
    _revoked_jtis.clear()
    await _set_setting(db, _TOKEN_VERSION_KEY, str(new_version))
    await _set_setting(db, _REVOKED_JTIS_KEY, "{}")
    if commit:
        await db.commit()
    logger.info("event=auth_logout_all user=admin ip=%s token_version=%d", _client_ip(request), new_version)
    return new_version


# ---------------------------------------------------------------------------
# Request & WebSocket validation dependencies
# ---------------------------------------------------------------------------

def _extract_request_token(request: Request | None, bearer_token: str | None) -> tuple[str | None, bool]:
    """Return (jwt_token, used_cookie). Bearer header takes precedence over cookie."""
    if bearer_token:
        return bearer_token, False
    if request is not None:
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_token:
            return cookie_token, True
    return None, False


def _enforce_csrf(request: Request) -> None:
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return
    cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME) or ""
    header_csrf = request.headers.get(CSRF_HEADER_NAME) or ""
    if not cookie_csrf or not header_csrf or not hmac.compare_digest(cookie_csrf, header_csrf):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid CSRF token.",
            headers={"X-Error-Code": "AUTH-403"},
        )


def _decode_and_check(token: str) -> dict[str, Any]:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
    except JWTError as exc:
        raise credentials_exception from exc

    username: str | None = payload.get("sub")
    if username != "admin" or not payload.get("exp"):
        raise credentials_exception

    jti = payload.get("jti")
    if isinstance(jti, str):
        now = int(time.time())
        exp = _revoked_jtis.get(jti)
        if exp is not None:
            if exp > now:
                raise credentials_exception
            _revoked_jtis.pop(jti, None)

    ver = payload.get("ver")
    token_ver = int(ver) if isinstance(ver, int) else 1
    if token_ver < _cached_token_version:
        raise credentials_exception

    return payload


async def verify_token_payload(token: str, db: AsyncSession | None = None) -> dict[str, Any]:
    """Validate token against signature, expiration, token_version, and revoked JTI list."""
    if db is not None:
        await _sync_revocation_state(db)
    return _decode_and_check(token)


async def require_auth(
    request: Request,
    bearer_token: str | None = Depends(oauth2_scheme),
) -> str:
    """
    FastAPI dependency that authenticates either a Bearer JWT or HttpOnly session cookie.
    Enforces double-submit CSRF validation on cookie-authenticated mutations.
    """
    token, used_cookie = _extract_request_token(request, bearer_token)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if used_cookie:
        _enforce_csrf(request)
    payload = _decode_and_check(token)
    return str(payload["sub"])


async def require_auth_token(token: str) -> str:
    """Validate a raw JWT string (used by WebSocket endpoints)."""
    payload = _decode_and_check(token)
    return str(payload["sub"])


async def get_auth_status(
    request: Request,
    bearer_token: str | None,
    db: AsyncSession,
) -> AuthStatusResponse:
    """Return setup state, current auth status, and current session metadata."""
    setup_needed = await is_setup_required(db)
    await _sync_revocation_state(db)
    token, _ = _extract_request_token(request, bearer_token)
    if not token:
        return AuthStatusResponse(setup_required=setup_needed, authenticated=False)
    try:
        payload = _decode_and_check(token)
        iat = payload.get("iat")
        exp = payload.get("exp")
        jti = payload.get("jti")
        if exp is None:
            return AuthStatusResponse(setup_required=setup_needed, authenticated=False)
        session = SessionInfo(
            session_id=str(jti or "session"),
            issued_at=datetime.fromtimestamp(int(iat), UTC).isoformat() if iat is not None else datetime.now(UTC).isoformat(),
            expires_at=datetime.fromtimestamp(int(exp), UTC).isoformat(),
        )
        return AuthStatusResponse(
            setup_required=setup_needed,
            authenticated=True,
            username=str(payload["sub"]),
            session=session,
        )
    except HTTPException:
        return AuthStatusResponse(setup_required=setup_needed, authenticated=False)

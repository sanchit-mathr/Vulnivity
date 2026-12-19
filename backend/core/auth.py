"""
JWT authentication for Vulnivity.

Uses python-jose to issue and validate HS256 tokens.
The secret key comes from settings.secret_key.

Endpoints:
  POST /auth/token  — issue a token from username+password (password stored in app_settings)

Dependency:
  require_auth  — FastAPI dependency that validates the Bearer token
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from pydantic import BaseModel

from backend.config import settings

logger = logging.getLogger("Vulnivity.core.auth")

_ALGORITHM = "HS256"
_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = _TOKEN_EXPIRE_MINUTES * 60


def _create_token(username: str) -> str:
    expire = datetime.now(UTC) + timedelta(minutes=_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": username, "exp": expire}
    return jwt.encode(payload, settings.secret_key, algorithm=_ALGORITHM)


async def _get_admin_password(db) -> str | None:
    """Retrieve the admin password from app_settings table."""
    from sqlalchemy import select

    from backend.database.models import AppSettings
    result = await db.execute(select(AppSettings).where(AppSettings.key == "admin_password"))
    row = result.scalar_one_or_none()
    return row.value if row else None


async def issue_token(
    form: OAuth2PasswordRequestForm,
    db,
) -> TokenResponse:
    """
    Validate username/password and issue a JWT.
    Default credentials when no password is set: admin / vulnivity
    """
    if form.username != "admin":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    stored_password = await _get_admin_password(db)
    expected = stored_password if stored_password else "vulnivity"

    if form.password != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = _create_token(form.username)
    logger.info("Token issued for user: %s", form.username)
    return TokenResponse(access_token=token)


async def require_auth(token: str = Depends(oauth2_scheme)) -> str:
    """
    FastAPI dependency that validates the Bearer token.
    Returns the username (subject) on success.
    Raises HTTP 401 on invalid or expired token.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALGORITHM])
        username: str | None = payload.get("sub")
        if username != "admin" or not payload.get("exp"):
            raise credentials_exception
        return username
    except JWTError as exc:
        raise credentials_exception from exc

"""Authentication and session management routes."""

import hmac
import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.auth import (
    AuthStatusResponse,
    TokenResponse,
    _extract_request_token,
    change_admin_password,
    clear_session_cookies,
    get_auth_status,
    issue_token,
    oauth2_scheme,
    require_auth,
    revoke_all_sessions,
    revoke_session,
    set_session_cookies,
    setup_admin_password,
)
from backend.database.database import get_db

logger = logging.getLogger("Vulnivity.api.auth")
router = APIRouter(prefix="/auth", tags=["Auth"])


class SetupPasswordRequest(BaseModel):
    password: str
    confirm_password: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str | None = None


@router.get("/status", response_model=AuthStatusResponse)
async def auth_status(
    request: Request,
    bearer_token: str | None = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> AuthStatusResponse:
    """Return initial-setup requirement and active session state without sensitive data."""
    return await get_auth_status(request, bearer_token, db)


@router.post("/setup", response_model=TokenResponse)
async def first_run_setup(
    body: SetupPasswordRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Create the initial admin password on first run and start an HttpOnly cookie session."""
    if body.confirm_password is not None and not hmac.compare_digest(body.password, body.confirm_password):
        raise HTTPException(status_code=422, detail="Passwords do not match.")
    token_resp = await setup_admin_password(body.password, db, request=request)
    set_session_cookies(response, request, token_resp.access_token)
    return token_resp


@router.post("/token", response_model=TokenResponse)
async def login(
    request: Request,
    response: Response,
    form: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Issue a JWT and set HttpOnly + SameSite=Strict session cookies for valid credentials."""
    token_resp = await issue_token(form, db, request=request)
    set_session_cookies(response, request, token_resp.access_token)
    return token_resp


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    bearer_token: str | None = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
    _user: str = Depends(require_auth),
) -> dict[str, str]:
    """Revoke the current session server-side and clear session cookies."""
    token, _ = _extract_request_token(request, bearer_token)
    await revoke_session(token, db, request=request)
    clear_session_cookies(response)
    return {"status": "signed_out"}


@router.post("/logout-all")
async def logout_all(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    _user: str = Depends(require_auth),
) -> dict[str, str]:
    """Invalidate all active sessions across all browsers/tabs and clear cookies."""
    await revoke_all_sessions(db, request=request)
    clear_session_cookies(response)
    return {"status": "all_sessions_revoked"}


@router.post("/change-password", response_model=TokenResponse)
async def update_password(
    body: ChangePasswordRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    _user: str = Depends(require_auth),
) -> TokenResponse:
    """Rotate admin password, invalidate all existing sessions, and issue a fresh session."""
    if body.confirm_password is not None and not hmac.compare_digest(body.new_password, body.confirm_password):
        raise HTTPException(status_code=422, detail="New passwords do not match.")
    token_resp = await change_admin_password(body.current_password, body.new_password, db, request=request)
    set_session_cookies(response, request, token_resp.access_token)
    return token_resp

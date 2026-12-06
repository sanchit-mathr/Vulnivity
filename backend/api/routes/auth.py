"""Authentication routes — POST /auth/token."""

import logging

from fastapi import APIRouter, Depends
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.auth import TokenResponse, issue_token
from backend.database.database import get_db

logger = logging.getLogger("Vulnivity.api.auth")
router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/token", response_model=TokenResponse)
async def login(
    form: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Issue a JWT token for valid admin credentials."""
    return await issue_token(form, db)

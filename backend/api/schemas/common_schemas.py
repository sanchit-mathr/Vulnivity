"""Shared/common Pydantic schemas used across multiple routes."""

from pydantic import BaseModel


class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    detail: str
    code: str | None = None


class HealthResponse(BaseModel):
    status: str
    version: str
    database: str
    error_code: str | None = None

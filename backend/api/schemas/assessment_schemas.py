"""Pydantic schemas for assessment API request and response models."""

from datetime import datetime
from ipaddress import ip_address, ip_network
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.database.models import AssessmentStatus, Environment, ScanProfile, ScopeType


def normalize_host(value: str) -> str:
    host = value.removesuffix(".").encode("idna").decode().lower()
    try:
        return str(ip_address(host))
    except ValueError:
        if len(host) > 253 or re.fullmatch(r"[0-9.]+", host) or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("Invalid hostname")
        return host


class ScopeEntryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    scope_type: ScopeType
    scope_value: Annotated[str, Field(min_length=1, max_length=1024)]
    is_allowed: bool = True
    description: str | None = None

    @model_validator(mode="after")
    def normalize(self):
        value = self.scope_value
        if self.scope_type == "exclusion":
            self.is_allowed = False
        if self.scope_type == "url_path" or (self.scope_type == "exclusion" and value.startswith("/")):
            if (not value.startswith("/") or "//" in value or any(c in value for c in "\\%?#*")
                    or any(c.isspace() for c in value) or set(value.split("/")) & {".", ".."}):
                raise ValueError("Use an absolute, literal path prefix")
        elif self.scope_type == "ip_address":
            self.scope_value = str(ip_address(value))
        elif self.scope_type == "cidr" and self.is_allowed:
            self.scope_value = str(ip_network(value))
        elif self.scope_type in {"domain", "hostname", "exclusion"}:
            self.scope_value = normalize_host(value)
        else:
            raise ValueError("Unsupported scope restriction")
        return self


class ScopeEntryResponse(BaseModel):
    scope_type: str
    scope_value: str
    is_allowed: bool
    description: str | None
    id: str
    assessment_id: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: Annotated[str, Field(min_length=1, max_length=255)]
    organization: Annotated[str, Field(min_length=1, max_length=255)]
    target_url: Annotated[str, Field(min_length=1, max_length=2048)]
    environment: Environment = Environment.STAGING
    description: str | None = None
    scan_profile: ScanProfile = ScanProfile.PASSIVE
    authorization_confirmed: bool = False
    owasp_standards: list[str] = Field(default_factory=lambda: ["OWASP Top 10:2025"])
    scope_entries: list[ScopeEntryCreate] = Field(default_factory=list)

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, v: str) -> str:
        if "\\" in v or any(c.isspace() or ord(c) < 32 for c in v):
            raise ValueError("Invalid target URL")
        parsed = urlsplit(v)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.fragment or parsed.netloc.endswith(":")
                or parsed.port == 0):
            raise ValueError("Use an HTTP(S) URL without credentials or fragments")
        host = normalize_host(parsed.hostname)
        authority = f"[{host}]" if ":" in host else host
        if parsed.port is not None:
            authority += f":{parsed.port}"
        return urlunsplit((parsed.scheme, authority, parsed.path, parsed.query, ""))


class AssessmentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    organization: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    description: str | None = None
    environment: Environment | None = None
    scan_profile: ScanProfile | None = None
    authorization_confirmed: bool | None = None
    owasp_standards: list[str] | None = None


class AssessmentResponse(BaseModel):
    id: str
    assessment_code: str
    name: str
    organization: str
    description: str | None
    target_url: str
    environment: str
    status: str
    scan_profile: str
    authorization_confirmed: bool
    owasp_standards: list[str] | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    updated_at: datetime
    scope_entries: list[ScopeEntryResponse] = []

    model_config = {"from_attributes": True}


class AssessmentListResponse(BaseModel):
    items: list[AssessmentResponse]
    total: int
    skip: int
    limit: int


class AssessmentStats(BaseModel):
    total: int
    running: int
    completed: int
    failed: int
    pending: int

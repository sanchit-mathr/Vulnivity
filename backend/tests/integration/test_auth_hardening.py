"""Integration and unit tests for Tier 1 + Tier 2 authentication and session hardening."""

from __future__ import annotations

from typing import Any, cast

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from backend.config import settings
from backend.core.auth import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    _create_token,
    _set_setting,
    ensure_persistent_signing_key,
    hash_password,
    reset_auth_runtime_state,
    verify_password,
)
from backend.core.settings_service import get_effective_settings
from backend.database.database import get_db
from backend.database.models import AppSettings
from backend.main import app


@pytest.fixture(autouse=True)
async def _clean_auth_state(db_session):
    reset_auth_runtime_state()
    await db_session.execute(
        delete(AppSettings).where(
            AppSettings.key.in_(["admin_password", "auth_token_version", "auth_revoked_jtis"])
        )
    )
    await db_session.commit()
    yield
    reset_auth_runtime_state()
    await db_session.execute(
        delete(AppSettings).where(
            AppSettings.key.in_(["admin_password", "auth_token_version", "auth_revoked_jtis"])
        )
    )
    await db_session.commit()


@pytest.fixture
async def unauth_client(db_session):
    """AsyncClient wired to real app auth (require_auth is NOT overridden)."""
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        async with AsyncClient(
            transport=ASGITransport(app=cast(Any, app), client=("127.0.0.10", 51000)),
            base_url="http://test",
        ) as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_first_run_setup_hashing_cookies_and_no_settings_leak(unauth_client, db_session):
    status_before = await unauth_client.get("/api/v1/auth/status")
    assert status_before.status_code == 200
    assert status_before.json()["setup_required"] is True
    assert status_before.json()["authenticated"] is False

    # Sign-in blocked until initial setup completes
    pre_login = await unauth_client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "vulnivity"},
    )
    assert pre_login.status_code == 403

    # Weak/mismatching setup rejected
    bad_pw = await unauth_client.post(
        "/api/v1/auth/setup",
        json={"password": "short", "confirm_password": "short"},
    )
    assert bad_pw.status_code == 422

    # Valid setup initializes salted PBKDF2 hash and HttpOnly + SameSite=Strict cookie
    setup_resp = await unauth_client.post(
        "/api/v1/auth/setup",
        json={"password": "StrongLocalPassword!99", "confirm_password": "StrongLocalPassword!99"},
    )
    assert setup_resp.status_code == 200
    set_cookie_headers = setup_resp.headers.get_list("set-cookie")
    session_cookie_hdr = next(h for h in set_cookie_headers if h.startswith(f"{SESSION_COOKIE_NAME}="))
    assert "HttpOnly" in session_cookie_hdr
    assert "samesite=strict" in session_cookie_hdr.lower()
    assert SESSION_COOKIE_NAME in unauth_client.cookies
    assert CSRF_COOKIE_NAME in unauth_client.cookies

    # Stored hash is salted PBKDF2, not plaintext
    stored = (
        await db_session.execute(select(AppSettings).where(AppSettings.key == "admin_password"))
    ).scalar_one()
    assert stored.value.startswith("pbkdf2_sha256$")
    assert "StrongLocalPassword" not in stored.value

    # Duplicate setup rejected
    dup = await unauth_client.post(
        "/api/v1/auth/setup",
        json={"password": "AnotherPassword!99", "confirm_password": "AnotherPassword!99"},
    )
    assert dup.status_code == 409

    # Auth status now authenticated with session metadata, and sensitive auth keys excluded from settings
    status_after = await unauth_client.get("/api/v1/auth/status")
    assert status_after.json()["setup_required"] is False
    assert status_after.json()["authenticated"] is True
    assert status_after.json()["session"]["session_id"]

    settings_resp = await unauth_client.get("/api/v1/settings")
    assert settings_resp.status_code == 200
    assert "admin_password" not in settings_resp.json()
    assert "auth_token_version" not in settings_resp.json()
    effective = await get_effective_settings(db_session)
    assert "admin_password" not in effective


@pytest.mark.asyncio
async def test_legacy_plaintext_password_upgrades_on_login_and_csrf_enforced(unauth_client, db_session):
    await _set_setting(db_session, "admin_password", "LegacyPlaintext123!")
    await db_session.commit()

    login_resp = await unauth_client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "LegacyPlaintext123!"},
    )
    assert login_resp.status_code == 200

    row = (
        await db_session.execute(select(AppSettings).where(AppSettings.key == "admin_password"))
    ).scalar_one()
    assert row.value.startswith("pbkdf2_sha256$")
    ok, needs_rehash = verify_password("LegacyPlaintext123!", row.value)
    assert ok is True and needs_rehash is False

    # Cookie-authenticated POST without CSRF token is rejected with 403
    no_csrf = await unauth_client.post("/api/v1/auth/logout")
    assert no_csrf.status_code == 403

    csrf_val = unauth_client.cookies.get(CSRF_COOKIE_NAME)
    with_csrf = await unauth_client.post(
        "/api/v1/auth/logout",
        headers={CSRF_HEADER_NAME: csrf_val},
    )
    assert with_csrf.status_code == 200


@pytest.mark.asyncio
async def test_session_revocation_logout_all_and_password_rotation(unauth_client, db_session):
    await _set_setting(db_session, "admin_password", hash_password("InitialSecret#1"))
    await db_session.commit()

    login1 = await unauth_client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "InitialSecret#1"},
    )
    token1 = login1.json()["access_token"]
    csrf1 = unauth_client.cookies.get(CSRF_COOKIE_NAME)

    # Logout single session revokes token1 even if sent via Bearer header
    logout_resp = await unauth_client.post("/api/v1/auth/logout", headers={CSRF_HEADER_NAME: csrf1})
    assert logout_resp.status_code == 200
    assert (await unauth_client.get("/api/v1/settings", headers={"Authorization": f"Bearer {token1}"})).status_code == 401

    # New login works and logout-all invalidates all existing Bearer tokens
    login2 = await unauth_client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "InitialSecret#1"},
    )
    token2 = login2.json()["access_token"]
    csrf2 = unauth_client.cookies.get(CSRF_COOKIE_NAME)

    # Change password invalidates token2 and sets a fresh session
    rot = await unauth_client.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": "InitialSecret#1",
            "new_password": "RotatedSecret#2",
            "confirm_password": "RotatedSecret#2",
        },
        headers={CSRF_HEADER_NAME: csrf2},
    )
    assert rot.status_code == 200
    new_token = rot.json()["access_token"]
    assert new_token != token2
    assert (await unauth_client.get("/api/v1/settings", headers={"Authorization": f"Bearer {token2}"})).status_code == 401
    assert (await unauth_client.get("/api/v1/settings", headers={"Authorization": f"Bearer {new_token}"})).status_code == 200

    # Logout-all clears all sessions everywhere
    csrf3 = unauth_client.cookies.get(CSRF_COOKIE_NAME)
    assert (await unauth_client.post("/api/v1/auth/logout-all", headers={CSRF_HEADER_NAME: csrf3})).status_code == 200
    assert (await unauth_client.get("/api/v1/settings", headers={"Authorization": f"Bearer {new_token}"})).status_code == 401


@pytest.mark.asyncio
async def test_login_brute_force_throttling(unauth_client, db_session):
    await _set_setting(db_session, "admin_password", hash_password("CorrectPassword#9"))
    await db_session.commit()

    for _ in range(5):
        resp = await unauth_client.post(
            "/api/v1/auth/token",
            data={"username": "admin", "password": "wrong-password"},
        )
        assert resp.status_code == 401

    locked = await unauth_client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "CorrectPassword#9"},
    )
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) >= 1


def test_persistent_signing_key_survives_restarts(tmp_path, monkeypatch):
    first_val = "A" * 48
    second_val = "B" * 48
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "_ephemeral_secret", True)
    monkeypatch.setattr(settings, "secret_key", first_val)
    ensure_persistent_signing_key()
    assert (tmp_path / ".signing_key").read_text(encoding="utf-8").strip() == first_val

    monkeypatch.setattr(settings, "secret_key", second_val)
    ensure_persistent_signing_key()
    assert settings.secret_key == first_val


def test_websocket_accepts_httponly_cookie(monkeypatch):
    from unittest.mock import AsyncMock

    from fastapi.testclient import TestClient

    from backend.core.auth import SESSION_COOKIE_NAME

    read = AsyncMock(return_value={"status": "pending"})
    monkeypatch.setattr("backend.api.routes.progress._build_progress", read)
    client = TestClient(app, cookies={SESSION_COOKIE_NAME: _create_token("admin")})
    with client.websocket_connect("/api/v1/assessments/local/ws") as ws:
        ws.send_text("")
        assert ws.receive_json() == {"status": "pending"}
    read.assert_awaited_once()

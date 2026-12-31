"""Redirect-safe HTTP client helper enforcing ScopeManager and TargetValidator on every hop."""

from __future__ import annotations

import logging
from urllib.parse import urljoin

import httpx

from backend.core.attack_surface import RequestBudget
from backend.core.scope_manager import ScopeManager, ScopeValidationError
from backend.core.target_validator import TargetValidator

logger = logging.getLogger("Vulnivity.core.safe_http")

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_MAX_REDIRECTS = 5


def validate_request_target(
    url: str,
    scope_manager: ScopeManager | None,
    validator: TargetValidator | None = None,
) -> tuple[bool, str | None]:
    """Validate URL structure, SSRF/metadata blocks, and scope membership."""
    val_obj = validator or TargetValidator()
    # Lightweight structural + metadata check without requiring live DNS inside unit tests
    # when scope_manager is present; full DNS validation runs via validator.validate().
    try:
        res = val_obj.validate(url)
    except Exception as exc:
        return False, f"Target validation error: {type(exc).__name__}"
    if not res.valid:
        return False, "; ".join(res.errors) or "Target failed validation"
    if scope_manager is not None:
        try:
            scope_manager.validate_url(url)
        except ScopeValidationError as exc:
            return False, str(exc)
    return True, None


async def safe_get(
    url: str,
    *,
    scope_manager: ScopeManager | None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_redirects: int = _DEFAULT_MAX_REDIRECTS,
    max_bytes: int = 262_144,
    follow_redirects: bool = True,
    request_budget: RequestBudget | None = None,
    client: httpx.AsyncClient | None = None,
    validator: TargetValidator | None = None,
) -> tuple[httpx.Response | None, list[str], str | None]:
    """
    Execute an HTTP GET with manual hop-by-hop redirect validation.

    Returns (final_response_or_none, redirect_chain_urls, error_or_none).
    Never follows redirects outside scope or to cloud metadata / invalid schemes.
    """
    current_url = url
    visited_chain: list[str] = []
    owns_client = client is None
    active_client = client or httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        verify=False,  # noqa: S501 - lab/self-signed targets common in authorized VAPT
    )
    val_obj = validator or TargetValidator()

    try:
        for _hop in range(max_redirects + 1):
            ok, err = validate_request_target(current_url, scope_manager, val_obj)
            if not ok:
                return None, visited_chain, err or "Blocked target"

            if request_budget is not None and not request_budget.try_consume(1):
                return None, visited_chain, "Request budget exhausted"

            resp = await active_client.get(current_url, headers=headers, follow_redirects=False)
            if max_bytes > 0 and len(resp.content) > max_bytes:
                # Response body callers should still slice text safely; record truncation note only
                logger.debug("Response for %s exceeded %d bytes", current_url, max_bytes)

            if not follow_redirects or resp.status_code not in _REDIRECT_STATUS_CODES:
                return resp, visited_chain, None

            location = resp.headers.get("location")
            if not location:
                return resp, visited_chain, None

            next_url = urljoin(current_url, location.strip())
            visited_chain.append(next_url)

            # Validate next hop *before* issuing the next request
            ok, err = validate_request_target(next_url, scope_manager, val_obj)
            if not ok:
                logger.info("Blocked redirect hop from %s to %s: %s", current_url, next_url, err)
                return resp, visited_chain, f"Redirect blocked: {err}"

            if next_url == current_url:
                return resp, visited_chain, "Redirect loop detected"
            current_url = next_url

        return None, visited_chain, "Maximum redirect depth exceeded"
    except Exception as exc:
        return None, visited_chain, f"{type(exc).__name__}: {exc}"
    finally:
        if owns_client:
            await active_client.aclose()

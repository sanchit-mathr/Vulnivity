"""
Technology detection module.

Identifies technologies from observable HTTP evidence:
  - Response headers (Server, X-Powered-By, Set-Cookie, etc.)
  - Response body patterns (framework markers, library references)
  - httpx tool output (pre-parsed tech list)
  - Nmap service banners

Only claims a version when evidence directly supports it — never guesses.
All detections include the evidence field so a reviewer can trace the source.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("Vulnivity.modules.recon.technology_detection")

_SIGNATURES_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "resources" / "vulnerability_rules" / "tech_signatures.json"
)


@dataclass
class TechnologyDetection:
    name: str
    category: str
    version: str | None
    confidence: str          # high / medium / low
    evidence: str            # what triggered the detection
    detection_source: str    # e.g. "response_header", "body_pattern", "httpx_tool"


def _load_signatures() -> list[dict]:
    try:
        with open(_SIGNATURES_PATH) as f:
            return json.load(f).get("signatures", [])
    except Exception as exc:
        logger.warning("Could not load tech signatures: %s", exc)
        return []


_SIGNATURES: list[dict] = _load_signatures()


def detect_from_headers(headers: dict[str, str]) -> list[TechnologyDetection]:
    """Detect technologies from HTTP response headers."""
    detections: list[TechnologyDetection] = []
    # Normalise header names to lowercase for matching
    norm = {k.lower(): v for k, v in headers.items()}

    for sig in _SIGNATURES:
        patterns = sig.get("header_patterns") or {}
        for header_name, header_patterns in patterns.items():
            value = norm.get(header_name.lower(), "")
            if not value:
                continue
            for pattern in header_patterns:
                if re.search(pattern, value, re.IGNORECASE):
                    version = _extract_version(value)
                    detections.append(TechnologyDetection(
                        name=sig["name"],
                        category=sig.get("category", "Unknown"),
                        version=version,
                        confidence=sig.get("confidence", "medium"),
                        evidence=f"{header_name}: {value[:200]}",
                        detection_source="response_header",
                    ))
                    break  # one match per signature is enough
    return detections


def detect_from_body(body: str, url: str = "") -> list[TechnologyDetection]:
    """Detect technologies from HTTP response body content."""
    detections: list[TechnologyDetection] = []
    if not body:
        return detections

    # Cap body size to avoid runaway regex on huge responses
    snippet = body[:65536]

    for sig in _SIGNATURES:
        patterns = sig.get("body_patterns") or []
        for pattern in patterns:
            m = re.search(re.escape(pattern), snippet, re.IGNORECASE)
            if m:
                # Try to extract a nearby version number
                context = snippet[max(0, m.start() - 20):m.end() + 50]
                version = _extract_version(context)
                detections.append(TechnologyDetection(
                    name=sig["name"],
                    category=sig.get("category", "Unknown"),
                    version=version,
                    confidence=sig.get("confidence", "medium"),
                    evidence=f"Body pattern '{pattern}' in {url or 'response'}",
                    detection_source="body_pattern",
                ))
                break
    return detections


def detect_from_httpx_output(httpx_asset: dict[str, Any]) -> list[TechnologyDetection]:
    """
    Use the technology list already extracted by the httpx CLI tool.
    httpx -tech-detect returns a list of tech strings like ["PHP:7.4", "nginx:1.18"].
    """
    detections: list[TechnologyDetection] = []
    techs = httpx_asset.get("technologies") or []
    for tech in techs:
        # Format may be "Name:version" or just "Name"
        if ":" in tech:
            name, _, version = tech.partition(":")
        else:
            name, version = tech, None
        name = name.strip()
        version = version.strip() if version else None
        if name:
            detections.append(TechnologyDetection(
                name=name,
                category="Unknown",
                version=version or None,
                confidence="high",
                evidence=f"httpx tech-detect: {tech}",
                detection_source="httpx_tool",
            ))

    # Also extract from webserver field
    webserver = httpx_asset.get("webserver") or httpx_asset.get("server") or ""
    if webserver:
        version = _extract_version(webserver)
        detections.append(TechnologyDetection(
            name=webserver.split("/")[0].strip(),
            category="Web Server",
            version=version,
            confidence="high",
            evidence=f"httpx webserver: {webserver}",
            detection_source="httpx_tool",
        ))
    return detections


def detect_from_nmap_service(nmap_asset: dict[str, Any]) -> list[TechnologyDetection]:
    """Extract technology information from an nmap service record."""
    detections: list[TechnologyDetection] = []
    product = nmap_asset.get("product", "").strip()
    version = nmap_asset.get("version", "").strip() or None
    service = nmap_asset.get("service", "").strip()
    if product:
        detections.append(TechnologyDetection(
            name=product,
            category=_service_to_category(service),
            version=version,
            confidence="high",
            evidence=f"nmap: {product} {version or ''} on port {nmap_asset.get('port')}".strip(),
            detection_source="nmap_banner",
        ))
    return detections


def deduplicate(detections: list[TechnologyDetection]) -> list[TechnologyDetection]:
    """
    Merge detections of the same technology.
    Keep the highest-confidence entry; preserve known category and collect all evidence strings.
    """
    from backend.core.attack_surface import normalize_technology_name

    merged: dict[str, TechnologyDetection] = {}
    conf_rank = {"high": 3, "medium": 2, "low": 1}

    for det in detections:
        key = normalize_technology_name(det.name)
        if key not in merged:
            merged[key] = det
        else:
            existing = merged[key]
            # Upgrade confidence without dropping previously captured metadata
            if conf_rank.get(det.confidence, 1) > conf_rank.get(existing.confidence, 1):
                if not det.version and existing.version:
                    det.version = existing.version
                if (not det.category or det.category == "Unknown") and existing.category != "Unknown":
                    det.category = existing.category
                det.evidence = f"{existing.evidence} | {det.evidence}"
                merged[key] = det
            else:
                if det.version and not existing.version:
                    existing.version = det.version
                if (not existing.category or existing.category == "Unknown") and det.category != "Unknown":
                    existing.category = det.category
                existing.evidence += f" | {det.evidence}"

    return list(merged.values())


def _extract_version(text: str) -> str | None:
    """Extract the first version-looking string from text. Returns None if none found."""
    m = re.search(r"[\s/v:](\d+\.\d+(?:\.\d+)?(?:[._-]\w+)?)", text)
    if m:
        return m.group(1)
    return None


def _service_to_category(service: str) -> str:
    mapping = {
        "http": "Web Server", "https": "Web Server",
        "ssh": "Remote Access", "ftp": "File Transfer",
        "smtp": "Mail", "pop3": "Mail", "imap": "Mail",
        "mysql": "Database", "postgresql": "Database", "mssql": "Database",
        "redis": "Cache", "memcache": "Cache",
        "rdp": "Remote Access", "vnc": "Remote Access",
        "dns": "DNS",
    }
    return mapping.get(service.lower(), "Network Service")

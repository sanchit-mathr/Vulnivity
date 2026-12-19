"""
Evidence manager — stores, retrieves, and validates assessment evidence files.

Evidence is stored under: data/evidence/{assessment_code}/
Each file is hashed (SHA-256) on save and the hash is stored in the database.
Sensitive content (passwords, tokens) must be sanitized before export.

No arbitrary file paths are exposed through the API.
"""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path

from backend.config import settings

logger = logging.getLogger("Vulnivity.core.evidence_manager")

_MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB
_ALLOWED_MIME_PREFIXES = {
    "image/",
    "text/",
    "application/json",
    "application/xml",
    "application/octet-stream",
}
_ALLOWED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",   # screenshots
    ".txt", ".log", ".xml", ".json", ".html",   # text evidence
    ".pcap",                                     # packet captures
}


def _evidence_dir(assessment_code: str) -> Path:
    """Return the evidence directory for an assessment, creating it if needed."""
    directory = settings.evidence_dir / assessment_code
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def save_evidence_file(
    assessment_code: str,
    finding_id: str,
    filename: str,
    data: bytes,
    evidence_type: str = "screenshot",
) -> dict:
    """
    Save an evidence file to disk and return metadata for database persistence.

    Returns dict with: file_path (relative), file_hash, file_size, evidence_type.
    Raises ValueError for invalid file types or oversized files.
    """
    # Size check
    if len(data) > _MAX_FILE_SIZE:
        raise ValueError(
            f"Evidence file too large: {len(data)} bytes (max {_MAX_FILE_SIZE})"
        )

    # Extension check
    suffix = Path(filename).suffix.lower()
    if suffix not in _ALLOWED_EXTENSIONS:
        raise ValueError(
            f"File type '{suffix}' is not allowed for evidence. "
            f"Allowed: {', '.join(sorted(_ALLOWED_EXTENSIONS))}"
        )

    # Safe filename: strip path separators, normalise
    safe_name = Path(filename).name
    safe_name = "".join(c for c in safe_name if c.isalnum() or c in "._-")[:100]
    if not safe_name:
        safe_name = "evidence"

    # Organise by finding_id subfolder
    finding_dir = _evidence_dir(assessment_code) / finding_id
    finding_dir.mkdir(parents=True, exist_ok=True)

    # Avoid overwriting — add a numeric suffix if needed
    target = finding_dir / safe_name
    counter = 1
    while target.exists():
        stem = Path(safe_name).stem
        target = finding_dir / f"{stem}_{counter}{suffix}"
        counter += 1

    target.write_bytes(data)
    file_hash = _sha256(data)

    # Path stored relative to evidence_dir for portability
    relative = str(target.relative_to(settings.evidence_dir))

    logger.info(
        "Evidence saved: %s (%d bytes, sha256=%s...)",
        relative, len(data), file_hash[:12],
    )
    return {
        "file_path": relative,
        "file_hash": file_hash,
        "file_size": len(data),
        "evidence_type": evidence_type,
        "original_name": filename,
    }


def save_text_evidence(
    assessment_code: str,
    finding_id: str,
    content: str,
    label: str = "note",
) -> dict:
    """Save a text note or HTTP capture as a .txt evidence file."""
    data = content.encode("utf-8")
    filename = f"{label}.txt"
    return save_evidence_file(assessment_code, finding_id, filename, data, "manual_note")


def get_evidence_path(relative_path: str) -> Path:
    """
    Resolve a relative evidence path to an absolute path, with path traversal protection.
    Raises ValueError if the resolved path is outside the evidence directory.
    """
    resolved = (settings.evidence_dir / relative_path).resolve()
    if not resolved.is_relative_to(settings.evidence_dir.resolve()):
        raise ValueError("Attempted path traversal in evidence path")
    return resolved


def delete_evidence_file(relative_path: str) -> bool:
    """Delete an evidence file. Returns True if deleted, False if not found."""
    try:
        path = get_evidence_path(relative_path)
        if path.exists():
            path.unlink()
            logger.info("Evidence deleted: %s", relative_path)
            return True
        return False
    except ValueError:
        logger.warning("Path traversal attempt in delete_evidence: %s", relative_path)
        return False


def get_evidence_content(relative_path: str) -> bytes | None:
    """Read evidence file content. Returns None if not found."""
    try:
        path = get_evidence_path(relative_path)
        if path.exists():
            return path.read_bytes()
        return None
    except (ValueError, OSError):
        return None


def cleanup_old_evidence(evidence_dir: Path, retention_days: int) -> list[str]:
    """
    Delete evidence files strictly inside evidence_dir older than retention_days.
    Returns relative paths (POSIX-normalized) of deleted files.
    """
    if retention_days < 1 or not evidence_dir.is_dir():
        return []
    cutoff = time.time() - (retention_days * 86400)
    base = evidence_dir.resolve()
    removed: list[str] = []
    for entry in base.rglob("*"):
        if not entry.is_file() or entry.is_symlink():
            continue
        try:
            resolved = entry.resolve()
            if not resolved.is_relative_to(base):
                continue
            if entry.stat().st_mtime < cutoff:
                rel = resolved.relative_to(base).as_posix()
                entry.unlink()
                removed.append(rel)
        except OSError:
            continue
    # Remove empty subdirectories bottom-up
    for subdir in sorted((p for p in base.rglob("*") if p.is_dir() and not p.is_symlink()), reverse=True):
        try:
            if subdir.resolve().is_relative_to(base) and not any(subdir.iterdir()):
                subdir.rmdir()
        except OSError:
            continue
    if removed:
        logger.info(
            "Evidence retention cleanup removed %d file(s) older than %d day(s)",
            len(removed), retention_days,
        )
    return removed

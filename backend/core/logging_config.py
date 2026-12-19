"""
Structured logging configuration for Vulnivity.
Never logs passwords, tokens, or sensitive assessment data.
"""

import logging
import logging.handlers
import re
import time
from contextvars import ContextVar
from pathlib import Path

request_id: ContextVar[str] = ContextVar("request_id", default="-")


def redact_api_credentials(text: str) -> str:
    from backend.config import settings
    if settings.ZAP_API_KEY:
        text = text.replace(settings.ZAP_API_KEY, "[REDACTED]")
    return re.sub(r"""(?i)(?:zap[_-]?)?api[._-]?key["']?\s*[:=]\s*["']?[^&\s"',}]+""",
                  "[REDACTED]", text)


class _SafeFormatter(logging.Formatter):
    def format(self, record):
        record.request_id = request_id.get()
        line = redact_api_credentials(super().format(record))
        # Third-party libraries may format complete URLs, headers or form fields.
        line = re.sub(r"(?i)(https?://)(?:[^\s/@]+@)?([^/?#\s]+)[^\s]*", r"\1\2", line)
        line = re.sub(r"(?i)[?&][^\s]*=[^\s]*", "?[REDACTED]", line)
        line = re.sub(r"(?i)\b(?:authorization|cookie|set-cookie)\s*[:=][^\r\n]*", "[REDACTED]", line)
        line = re.sub(r"(?i)\bbearer\s+\S+", "[REDACTED]", line)
        return re.sub(r"""(?i)\b(?:password|passwd|secret|(?:access[_-]?|refresh[_-]?)?token)["']?\s*[:=]\s*["']?[^"'\s,}]+""",
                      "[REDACTED]", line)


def configure_logging(log_level: str, logs_dir: Path, max_bytes: int, backup_count: int) -> None:
    """Configure application-wide logging with file rotation."""
    logs_dir.mkdir(parents=True, exist_ok=True)

    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    # Root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    formatter = _SafeFormatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | request=%(request_id)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(formatter)

    # Rotating file handler
    log_file = logs_dir / "vulnivity.log"
    file_handler = logging.handlers.RotatingFileHandler(
        filename=log_file,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(formatter)

    root_logger.handlers.clear()
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    # Suppress noisy third-party loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

    logging.getLogger("Vulnivity").info("Logging initialized at level %s", log_level)


def cleanup_old_logs(logs_dir: Path, retention_days: int) -> int:
    """Delete rotated log files in logs_dir older than retention_days. Returns count removed."""
    if retention_days < 1 or not logs_dir.is_dir():
        return 0
    cutoff = time.time() - (retention_days * 86400)
    base = logs_dir.resolve()
    active_log = (base / "vulnivity.log").resolve()
    removed = 0
    for entry in base.iterdir():
        if not entry.is_file() or entry.is_symlink():
            continue
        resolved = entry.resolve()
        if not resolved.is_relative_to(base) or resolved == active_log:
            continue
        if not (entry.name.endswith(".log") or ".log." in entry.name):
            continue
        try:
            if entry.stat().st_mtime < cutoff:
                entry.unlink()
                removed += 1
        except OSError:
            continue
    if removed:
        logging.getLogger("Vulnivity").info(
            "Log retention cleanup removed %d file(s) older than %d day(s)",
            removed, retention_days,
        )
    return removed

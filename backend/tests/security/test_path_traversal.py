"""
Security tests — path traversal protection in the evidence manager.

Verifies that get_evidence_path() rejects any attempt to escape the
configured evidence directory, including classic ``../`` sequences,
Windows backslash variants, URL-encoded sequences, and absolute paths.
"""

from __future__ import annotations

import pytest
from pathlib import Path

import backend.core.evidence_manager as em_module


@pytest.fixture(autouse=True)
def temp_evidence_dir(tmp_path, monkeypatch):
    """Point the evidence manager at a temporary directory for every test."""
    monkeypatch.setattr(em_module.settings, "evidence_dir", tmp_path)
    return tmp_path


class TestGetEvidencePathTraversalRejected:
    """get_evidence_path must reject traversal attempts."""

    @pytest.mark.parametrize("bad_path", [
        "../../etc/passwd",
        "../../../windows/system32/cmd.exe",
        "..\\..\\windows\\system32",
        "valid/../../etc/passwd",
        "VAPT-001/../../../etc/shadow",
        # Double-slash tricks
        "//etc/passwd",
    ])
    def test_traversal_raises_value_error(self, bad_path: str):
        with pytest.raises(ValueError, match="traversal|outside"):
            em_module.get_evidence_path(bad_path)

    def test_url_encoded_dotdot(self, tmp_path):
        """URL-encoded %2e%2e sequences must not sneak past the check."""
        # Path is NOT url-decoded by get_evidence_path, so the literal string
        # "%2e%2e%2f" does not escape — but we verify it doesn't resolve outside.
        # The resolved path of "%2e%2e%2f" won't escape tmp_path on most OSes
        # because Path() doesn't decode percent-encoding.
        # What matters is that the check catches actual traversal.
        # If percent-decoded externally it would be "../../", tested above.
        path_str = "%2e%2e%2fetc%2fpasswd"
        # This should either not raise (stays inside) or raise ValueError.
        # It must NEVER return a path outside tmp_path.
        try:
            result = em_module.get_evidence_path(path_str)
            # If it didn't raise, make sure it's inside evidence_dir
            assert str(result).startswith(str(tmp_path.resolve())), (
                f"Resolved path {result} escapes evidence_dir {tmp_path}"
            )
        except ValueError:
            pass  # expected — path traversal caught

    def test_absolute_path_rejected(self, tmp_path):
        """An absolute path that is outside evidence_dir must be rejected."""
        import os
        if os.name == "nt":
            abs_path = "C:\\Windows\\System32\\cmd.exe"
        else:
            abs_path = "/etc/passwd"

        with pytest.raises(ValueError):
            em_module.get_evidence_path(abs_path)


class TestGetEvidencePathLegitimateAccepted:
    """get_evidence_path must accept paths that stay inside evidence_dir."""

    def test_simple_relative_path(self, tmp_path):
        (tmp_path / "VAPT-001").mkdir()
        (tmp_path / "VAPT-001" / "screen.png").write_bytes(b"\x89PNG")
        result = em_module.get_evidence_path("VAPT-001/screen.png")
        assert result.exists()

    def test_nested_relative_path(self, tmp_path):
        (tmp_path / "VAPT-001" / "finding-1").mkdir(parents=True)
        (tmp_path / "VAPT-001" / "finding-1" / "note.txt").write_bytes(b"ok")
        result = em_module.get_evidence_path("VAPT-001/finding-1/note.txt")
        assert result.exists()


class TestSaveEvidenceFileTraversalInFilename:
    """
    save_evidence_file must sanitize the filename so that path separators in
    the filename cannot create files outside the intended finding directory.
    """

    @pytest.mark.parametrize("bad_filename", [
        "../../etc/passwd.txt",
        "../secret.txt",
        "..\\..\\secret.txt",
        "/absolute/path.txt",
    ])
    def test_filename_traversal_sanitized(self, bad_filename: str, tmp_path):
        data = b"payload"
        result = em_module.save_evidence_file(
            "VAPT-001", "finding-1", bad_filename, data
        )
        saved_path = tmp_path / result["file_path"]
        # The file must be inside the evidence directory
        assert str(saved_path.resolve()).startswith(str(tmp_path.resolve())), (
            f"File saved at {saved_path} escapes evidence_dir {tmp_path}"
        )
        # Traversal sequences must not appear in the stored relative path
        assert ".." not in result["file_path"]


class TestDeleteEvidencePathTraversalRejected:
    """delete_evidence_file must silently reject traversal attempts (returns False)."""

    @pytest.mark.parametrize("bad_path", [
        "../../etc/passwd",
        "../secret.txt",
        "..\\..\\windows\\system32",
    ])
    def test_traversal_returns_false(self, bad_path: str):
        result = em_module.delete_evidence_file(bad_path)
        assert result is False

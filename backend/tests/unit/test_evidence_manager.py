"""Unit tests for the evidence manager."""

import pytest
from pathlib import Path
import tempfile
import os

# Patch the evidence dir to a temp directory for tests
import backend.core.evidence_manager as em_module


@pytest.fixture(autouse=True)
def temp_evidence_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(em_module.settings, "evidence_dir", tmp_path)
    return tmp_path


class TestSaveEvidenceFile:
    def test_saves_png_file(self):
        data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100  # fake PNG header
        result = em_module.save_evidence_file("VAPT-001", "finding-1", "screenshot.png", data)
        assert result["file_path"]
        assert result["file_hash"]
        assert len(result["file_hash"]) == 64  # SHA-256 hex

    def test_saves_txt_file(self):
        data = b"HTTP/1.1 200 OK\r\nContent-Type: text/html"
        result = em_module.save_evidence_file("VAPT-001", "finding-1", "request.txt", data)
        assert result["file_path"].endswith(".txt")

    def test_rejects_disallowed_extension(self):
        with pytest.raises(ValueError, match="not allowed"):
            em_module.save_evidence_file("VAPT-001", "finding-1", "malware.exe", b"data")

    def test_rejects_oversized_file(self):
        big = b"x" * (em_module._MAX_FILE_SIZE + 1)
        with pytest.raises(ValueError, match="too large"):
            em_module.save_evidence_file("VAPT-001", "finding-1", "big.txt", big)

    def test_no_path_traversal_in_filename(self):
        data = b"safe content"
        result = em_module.save_evidence_file(
            "VAPT-001", "finding-1", "../../../etc/passwd.txt", data
        )
        # Path should not escape evidence directory
        assert ".." not in result["file_path"]

    def test_duplicate_filenames_renamed(self):
        data = b"content"
        r1 = em_module.save_evidence_file("VAPT-001", "finding-1", "note.txt", data)
        r2 = em_module.save_evidence_file("VAPT-001", "finding-1", "note.txt", data)
        assert r1["file_path"] != r2["file_path"]


class TestGetEvidenceContent:
    def test_reads_saved_file(self):
        data = b"test content"
        result = em_module.save_evidence_file("VAPT-001", "finding-1", "test.txt", data)
        content = em_module.get_evidence_content(result["file_path"])
        assert content == data

    def test_returns_none_for_missing(self):
        assert em_module.get_evidence_content("nonexistent/path.txt") is None


class TestPathTraversalProtection:
    def test_rejects_traversal_path(self, tmp_path):
        with pytest.raises(ValueError, match="traversal"):
            em_module.get_evidence_path("../../etc/passwd")

    def test_accepts_valid_relative_path(self, tmp_path):
        # Create a valid file first
        (tmp_path / "VAPT-001").mkdir()
        (tmp_path / "VAPT-001" / "file.txt").write_bytes(b"ok")
        # Should not raise
        result = em_module.get_evidence_path("VAPT-001/file.txt")
        assert result.exists()

    def test_rejects_sibling_with_shared_prefix(self, tmp_path):
        with pytest.raises(ValueError):
            em_module.get_evidence_path(str(tmp_path.with_name(tmp_path.name + "-other") / "note.txt"))

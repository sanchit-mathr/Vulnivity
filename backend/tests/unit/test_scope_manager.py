"""Unit tests for the scope manager."""

import pytest

from backend.core.scope_manager import ScopeManager, ScopeValidationError


def make_manager(*entries):
    """Helper to create a scope manager from a list of dicts."""
    return ScopeManager(list(entries))


class TestSchemeValidation:
    def test_rejects_ftp_scheme(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        with pytest.raises(ScopeValidationError, match="scheme"):
            manager.validate_url("ftp://example.com/file.txt")

    def test_rejects_file_scheme(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        with pytest.raises(ScopeValidationError):
            manager.validate_url("file:///etc/passwd")

    def test_accepts_http(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        manager.validate_url("http://example.com/path")  # should not raise

    def test_accepts_https(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        manager.validate_url("https://example.com/path")  # should not raise


class TestDomainScope:
    def test_exact_domain_allowed(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        manager.validate_url("https://example.com/")

    def test_subdomain_of_allowed_domain(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        manager.validate_url("https://app.example.com/login")

    def test_different_domain_rejected(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        with pytest.raises(ScopeValidationError):
            manager.validate_url("https://evil.com/exploit")

    def test_similar_domain_rejected(self):
        """example.com.evil.com should not match example.com"""
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        with pytest.raises(ScopeValidationError):
            manager.validate_url("https://example.com.evil.com/")


class TestExclusions:
    def test_excluded_host_rejected(self):
        manager = make_manager(
            {"scope_type": "domain", "scope_value": "example.com", "is_allowed": True},
            {"scope_type": "exclusion", "scope_value": "staging.example.com", "is_allowed": True},
        )
        with pytest.raises(ScopeValidationError, match="excluded"):
            manager.validate_url("https://staging.example.com/")

    def test_non_excluded_host_allowed(self):
        manager = make_manager(
            {"scope_type": "domain", "scope_value": "example.com", "is_allowed": True},
            {"scope_type": "exclusion", "scope_value": "staging.example.com", "is_allowed": True},
        )
        manager.validate_url("https://app.example.com/")

    def test_disallowed_entry_treated_as_exclusion(self):
        manager = make_manager(
            {"scope_type": "domain", "scope_value": "example.com", "is_allowed": False},
        )
        with pytest.raises(ScopeValidationError):
            manager.validate_url("https://example.com/")


class TestIsInScope:
    def test_returns_true_for_in_scope(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        assert manager.is_in_scope("https://example.com/") is True

    def test_returns_false_for_out_of_scope(self):
        manager = make_manager({"scope_type": "domain", "scope_value": "example.com", "is_allowed": True})
        assert manager.is_in_scope("https://evil.com/") is False

    def test_empty_scope_rejects_everything(self):
        manager = ScopeManager([])
        assert manager.is_in_scope("https://example.com/") is False

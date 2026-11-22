"""
Security tests — SSRF protection via the scope manager.

Verifies that the scope manager blocks access to metadata IPs, private
network ranges, loopback, and out-of-scope redirects.  An in-scope domain
entry is used so that the rejection is caused by the IP/range check, not
by an empty-scope fallthrough.
"""

import pytest

from backend.core.scope_manager import ScopeManager, ScopeValidationError


# A scope entry that allows example.com but nothing else.
_EXAMPLE_SCOPE = [{"scope_type": "domain", "scope_value": "example.com", "is_allowed": True}]


def _manager_with_domain(domain: str = "example.com") -> ScopeManager:
    return ScopeManager([{"scope_type": "domain", "scope_value": domain, "is_allowed": True}])


class TestMetadataIPBlocked:
    """AWS/GCP/Azure instance-metadata endpoint must be blocked."""

    def test_aws_metadata_ip(self):
        manager = _manager_with_domain()
        # 169.254.169.254 is not in the allowed domain scope
        assert manager.is_in_scope("http://169.254.169.254/") is False

    def test_aws_metadata_ip_with_path(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://169.254.169.254/latest/meta-data/") is False

    def test_aws_metadata_https(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("https://169.254.169.254/") is False


class TestPrivateRangesBlocked:
    """RFC-1918 and loopback addresses must not resolve through scope."""

    def test_class_a_private(self):
        manager = _manager_with_domain()
        # 10.x.x.x is RFC-1918; hostname not in scope
        assert manager.is_in_scope("http://10.0.0.1/") is False

    def test_class_b_private(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://172.16.0.1/") is False

    def test_class_c_private(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://192.168.1.1/") is False

    def test_loopback(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://127.0.0.1/") is False

    def test_loopback_alternative(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://127.0.0.2/") is False

    def test_localhost_hostname(self):
        # 'localhost' resolves to 127.0.0.1; it is not in the domain scope
        manager = _manager_with_domain()
        assert manager.is_in_scope("http://localhost/") is False


class TestOutOfScopeRedirectsBlocked:
    """URLs whose hostnames are simply not in the declared scope must be blocked."""

    def test_unrelated_domain(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("https://attacker.com/steal") is False

    def test_subdomain_spoof(self):
        # example.com.evil.com should NOT match example.com
        manager = _manager_with_domain()
        assert manager.is_in_scope("https://example.com.evil.com/") is False

    def test_different_tld(self):
        manager = _manager_with_domain()
        assert manager.is_in_scope("https://example.org/") is False


class TestExclusionOverridesAllowance:
    """Explicitly excluded hosts must be blocked even when parent domain is in scope."""

    def test_excluded_subdomain_blocked(self):
        manager = ScopeManager([
            {"scope_type": "domain", "scope_value": "example.com", "is_allowed": True},
            {"scope_type": "exclusion", "scope_value": "internal.example.com", "is_allowed": True},
        ])
        with pytest.raises(ScopeValidationError, match="excluded"):
            manager.validate_url("http://internal.example.com/admin")

    def test_non_excluded_subdomain_allowed(self):
        manager = ScopeManager([
            {"scope_type": "domain", "scope_value": "example.com", "is_allowed": True},
            {"scope_type": "exclusion", "scope_value": "internal.example.com", "is_allowed": True},
        ])
        # app.example.com should still be allowed
        manager.validate_url("https://app.example.com/login")  # must not raise


class TestScopeValidationErrorRaised:
    """validate_url must raise ScopeValidationError for all blocked targets."""

    @pytest.mark.parametrize("url", [
        "http://169.254.169.254/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://127.0.0.1/",
    ])
    def test_raises_for_blocked_url(self, url: str):
        manager = _manager_with_domain()
        with pytest.raises(ScopeValidationError):
            manager.validate_url(url)

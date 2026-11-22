"""Unit tests for security header checks."""

import pytest
from backend.modules.vulnerability_assessment.security_headers import check_security_headers


FULL_SECURE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}


class TestHSTS:
    def test_missing_hsts_on_https(self):
        findings = check_security_headers({}, "https://example.com", is_https=True)
        ids = [f.rule_id for f in findings]
        assert "SH-001" in ids

    def test_no_hsts_finding_on_http(self):
        findings = check_security_headers({}, "http://example.com", is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-001" not in ids

    def test_weak_hsts_max_age(self):
        h = {"Strict-Transport-Security": "max-age=3600"}
        findings = check_security_headers(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "SH-002" in ids

    def test_strong_hsts_no_finding(self):
        h = {**FULL_SECURE_HEADERS}
        findings = check_security_headers(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "SH-001" not in ids
        assert "SH-002" not in ids


class TestCSP:
    def test_missing_csp(self):
        findings = check_security_headers({}, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-003" in ids

    def test_unsafe_inline_flagged(self):
        h = {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-004" in ids

    def test_unsafe_eval_flagged(self):
        h = {"Content-Security-Policy": "default-src 'self' 'unsafe-eval'"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-005" in ids

    def test_safe_csp_no_finding(self):
        h = {**FULL_SECURE_HEADERS}
        findings = check_security_headers(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "SH-003" not in ids
        assert "SH-004" not in ids


class TestClickjacking:
    def test_missing_xfo_flagged(self):
        findings = check_security_headers({}, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-006" in ids

    def test_csp_frame_ancestors_satisfies(self):
        h = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-006" not in ids

    def test_invalid_xfo_value(self):
        h = {"X-Frame-Options": "ALLOWALL"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-007" in ids


class TestDisclosureHeaders:
    def test_server_version_flagged(self):
        h = {"Server": "Apache/2.4.57 (Ubuntu)"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-012" in ids

    def test_server_no_version_not_flagged(self):
        h = {"Server": "cloudflare"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-012" not in ids

    def test_x_powered_by_flagged(self):
        h = {"X-Powered-By": "PHP/8.1.0"}
        findings = check_security_headers(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "SH-013" in ids

    def test_full_secure_headers_minimal_findings(self):
        # With all required headers present and secure, only low/info issues should remain
        findings = check_security_headers(FULL_SECURE_HEADERS, is_https=True)
        high_or_above = [f for f in findings if f.severity in ("critical", "high", "medium")]
        assert len(high_or_above) == 0

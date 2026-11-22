"""Unit tests for cookie security checks."""

import pytest
from backend.modules.vulnerability_assessment.cookie_assessment import check_cookies


class TestCookieHttpOnly:
    def test_missing_httponly_session_cookie(self):
        h = {"set-cookie": "sessionid=abc123; Path=/; Secure"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-001" in ids

    def test_httponly_present_no_finding(self):
        h = {"set-cookie": "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-001" not in ids


class TestCookieSecure:
    def test_missing_secure_on_https(self):
        h = {"set-cookie": "token=xyz; Path=/; HttpOnly; SameSite=Lax"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-002" in ids

    def test_no_secure_finding_on_http(self):
        h = {"set-cookie": "pref=1; Path=/; HttpOnly; SameSite=Lax"}
        findings = check_cookies(h, is_https=False)
        ids = [f.rule_id for f in findings]
        assert "CK-002" not in ids


class TestCookieSameSite:
    def test_missing_samesite(self):
        h = {"set-cookie": "csrftoken=abc; Path=/; Secure; HttpOnly"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-003" in ids

    def test_samesite_none_without_secure(self):
        h = {"set-cookie": "tracking=1; Path=/; SameSite=None"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-004" in ids

    def test_samesite_lax_no_finding(self):
        h = {"set-cookie": "pref=1; Path=/; Secure; HttpOnly; SameSite=Lax"}
        findings = check_cookies(h, is_https=True)
        ids = [f.rule_id for f in findings]
        assert "CK-003" not in ids
        assert "CK-004" not in ids


class TestNoCookies:
    def test_no_cookies_no_findings(self):
        assert check_cookies({}, is_https=True) == []
        assert check_cookies({"content-type": "text/html"}, is_https=True) == []

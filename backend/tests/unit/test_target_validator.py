"""Unit tests for TargetValidator."""

import socket

import pytest

from backend.core.target_validator import TargetValidator


@pytest.fixture
def validator():
    return TargetValidator()


class TestScheme:
    def test_accepts_https(self, validator, public_dns):
        result = validator.validate("https://example.com/")
        assert result.valid, result.errors

    def test_accepts_http(self, validator, public_dns):
        result = validator.validate("http://example.com/")
        assert result.valid, result.errors

    def test_rejects_ftp(self, validator):
        result = validator.validate("ftp://example.com/file")
        assert not result.valid
        assert any("scheme" in e.lower() for e in result.errors)

    def test_rejects_javascript(self, validator):
        result = validator.validate("javascript:alert(1)")
        assert not result.valid

    def test_rejects_file(self, validator):
        result = validator.validate("file:///etc/passwd")
        assert not result.valid


class TestHostname:
    def test_dns_failure_blocks_validation(self, validator, monkeypatch):
        def unavailable(host, port):
            raise socket.gaierror("offline")

        monkeypatch.setattr(socket, "getaddrinfo", unavailable)
        result = validator.validate("https://example.com/")
        assert not result.valid
        assert any("DNS" in error for error in result.errors)


    def test_missing_hostname(self, validator):
        # urlparse("https://") gives empty hostname
        result = validator.validate("https://")
        assert not result.valid
        assert any("hostname" in e.lower() for e in result.errors)

    def test_extracts_hostname(self, validator):
        result = validator.validate("https://example.com/path?q=1")
        assert result.hostname == "example.com"


class TestMetadataBlocking:
    def test_blocks_aws_metadata_ip(self, validator):
        result = validator.validate("http://169.254.169.254/latest/meta-data/")
        assert not result.valid
        assert any("metadata" in e.lower() for e in result.errors)

    def test_blocks_google_metadata(self, validator):
        result = validator.validate("http://metadata.google.internal/")
        assert not result.valid


class TestPort:
    def test_valid_port(self, validator):
        result = validator.validate("https://example.com:8443/")
        # DNS may or may not resolve — we check no port error
        port_errors = [e for e in result.errors if "port" in e.lower()]
        assert not port_errors

    def test_invalid_port_zero(self, validator):
        result = validator.validate("https://example.com:0/")
        assert not result.valid

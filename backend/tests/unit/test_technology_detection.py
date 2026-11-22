"""Unit tests for the technology detection module."""

import pytest
from backend.modules.reconnaissance.technology_detection import (
    detect_from_headers,
    detect_from_body,
    detect_from_httpx_output,
    deduplicate,
)


class TestHeaderDetection:
    def test_detects_nginx(self):
        detections = detect_from_headers({"Server": "nginx/1.24.0"})
        names = [d.name for d in detections]
        assert "nginx" in names

    def test_detects_php_x_powered_by(self):
        detections = detect_from_headers({"X-Powered-By": "PHP/8.1.0"})
        names = [d.name for d in detections]
        assert "PHP" in names

    def test_extracts_version_from_server(self):
        detections = detect_from_headers({"Server": "Apache/2.4.57"})
        apache = next((d for d in detections if d.name == "Apache HTTP Server"), None)
        assert apache is not None
        assert apache.version == "2.4.57"

    def test_detects_cloudflare(self):
        detections = detect_from_headers({"CF-Ray": "abc123", "Server": "cloudflare"})
        names = [d.name for d in detections]
        assert "Cloudflare" in names

    def test_empty_headers_returns_empty(self):
        assert detect_from_headers({}) == []

    def test_case_insensitive_header_names(self):
        detections = detect_from_headers({"server": "nginx"})
        names = [d.name for d in detections]
        assert "nginx" in names


class TestBodyDetection:
    def test_detects_wordpress(self):
        body = '<link rel="stylesheet" href="/wp-content/themes/main.css">'
        detections = detect_from_body(body)
        names = [d.name for d in detections]
        assert "WordPress" in names

    def test_detects_jquery(self):
        body = '<script src="/assets/jquery.min.js"></script>'
        detections = detect_from_body(body)
        names = [d.name for d in detections]
        assert "jQuery" in names

    def test_detects_react(self):
        body = '<div id="react-root"></div>'
        detections = detect_from_body(body)
        names = [d.name for d in detections]
        assert "React" in names

    def test_empty_body_returns_empty(self):
        assert detect_from_body("") == []


class TestHttpxOutputDetection:
    def test_parses_tech_list(self):
        asset = {"technologies": ["PHP:8.1", "nginx:1.24"], "webserver": None}
        detections = detect_from_httpx_output(asset)
        names = [d.name for d in detections]
        assert "PHP" in names
        assert "nginx" in names

    def test_extracts_version_from_tech_colon(self):
        asset = {"technologies": ["WordPress:6.4"], "webserver": None}
        detections = detect_from_httpx_output(asset)
        wp = next(d for d in detections if d.name == "WordPress")
        assert wp.version == "6.4"

    def test_webserver_field_captured(self):
        asset = {"technologies": [], "webserver": "Apache/2.4.57"}
        detections = detect_from_httpx_output(asset)
        assert any(d.name == "Apache" for d in detections)

    def test_empty_asset_returns_empty(self):
        assert detect_from_httpx_output({"technologies": [], "webserver": None}) == []


class TestDeduplication:
    def test_merges_duplicate_names(self):
        from backend.modules.reconnaissance.technology_detection import TechnologyDetection
        detections = [
            TechnologyDetection("nginx", "Web Server", "1.24", "high", "header", "header"),
            TechnologyDetection("nginx", "Web Server", None, "medium", "body", "body"),
        ]
        result = deduplicate(detections)
        assert len(result) == 1
        assert result[0].name == "nginx"
        assert result[0].version == "1.24"
        assert "header" in result[0].evidence
        assert "body" in result[0].evidence

    def test_keeps_distinct_techs(self):
        from backend.modules.reconnaissance.technology_detection import TechnologyDetection
        detections = [
            TechnologyDetection("nginx", "Web Server", None, "high", "e1", "header"),
            TechnologyDetection("PHP", "Language", "8.1", "high", "e2", "header"),
        ]
        result = deduplicate(detections)
        assert len(result) == 2

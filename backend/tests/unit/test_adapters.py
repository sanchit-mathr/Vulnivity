"""Unit tests for scanner adapter output parsers using fixture data."""

import pytest
from backend.integrations.base_adapter import ExecutionResult
from backend.integrations.httpx_adapter import HttpxAdapter
from backend.integrations.subfinder_adapter import SubfinderAdapter
from backend.integrations.nmap_adapter import NmapAdapter
from backend.integrations.katana_adapter import KatanaAdapter


# ---------------------------------------------------------------------------
# httpx adapter
# ---------------------------------------------------------------------------

HTTPX_JSONL = '''\
{"url":"https://example.com","status_code":200,"title":"Example Domain","webserver":"nginx","tech":["jQuery:3.6","Bootstrap"],"content_type":"text/html","host":"93.184.216.34","port":443,"scheme":"https","cdn":false,"failed":false}
{"url":"https://example.com/admin","status_code":403,"title":"Forbidden","webserver":"nginx","tech":[],"content_type":"text/html","host":"93.184.216.34","port":443,"scheme":"https","cdn":false,"failed":false}
{"url":"https://other.com","status_code":200,"failed":true}
'''

class TestHttpxAdapter:
    def _adapter(self):
        return HttpxAdapter()

    def test_parse_valid_jsonl(self):
        raw = ExecutionResult(True, 0, HTTPX_JSONL, "", 1.0, tool_name="httpx")
        parsed = self._adapter().parse_output(raw)
        assert len(parsed) == 3

    def test_normalize_filters_failed(self):
        raw = ExecutionResult(True, 0, HTTPX_JSONL, "", 1.0, tool_name="httpx")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        # failed:true record should be filtered
        assert len(normalized) == 2
        urls = [r["url"] for r in normalized]
        assert "https://example.com" in urls
        assert "https://example.com/admin" in urls

    def test_normalize_captures_technologies(self):
        raw = ExecutionResult(True, 0, HTTPX_JSONL, "", 1.0, tool_name="httpx")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        main = next(r for r in normalized if r["url"] == "https://example.com")
        assert "jQuery:3.6" in main["technologies"]

    def test_parse_empty_output(self):
        raw = ExecutionResult(True, 0, "", "", 0.5, tool_name="httpx")
        assert self._adapter().parse_output(raw) == []


# ---------------------------------------------------------------------------
# Subfinder adapter
# ---------------------------------------------------------------------------

SUBFINDER_JSONL = '''\
{"host":"app.example.com","source":["crtsh","hackertarget"],"ip":"1.2.3.4"}
{"host":"api.example.com","source":["dnsdumpster"]}
{"host":""}
'''
SUBFINDER_PLAIN = "staging.example.com\ndev.example.com\n"

class TestSubfinderAdapter:
    def _adapter(self):
        return SubfinderAdapter()

    def test_parse_jsonl(self):
        raw = ExecutionResult(True, 0, SUBFINDER_JSONL, "", 2.0, tool_name="subfinder")
        parsed = self._adapter().parse_output(raw)
        assert len(parsed) == 3  # includes empty-host line

    def test_normalize_filters_empty_hostname(self):
        raw = ExecutionResult(True, 0, SUBFINDER_JSONL, "", 2.0, tool_name="subfinder")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        hostnames = [n["hostname"] for n in normalized]
        assert "" not in hostnames
        assert "app.example.com" in hostnames

    def test_normalize_marks_scope_unverified(self):
        raw = ExecutionResult(True, 0, SUBFINDER_JSONL, "", 2.0, tool_name="subfinder")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        for item in normalized:
            assert item["scope_verified"] is False

    def test_parse_plain_text_fallback(self):
        raw = ExecutionResult(True, 0, SUBFINDER_PLAIN, "", 1.0, tool_name="subfinder")
        parsed = self._adapter().parse_output(raw)
        assert any(p.get("host") == "staging.example.com" for p in parsed)


# ---------------------------------------------------------------------------
# Nmap adapter
# ---------------------------------------------------------------------------

NMAP_XML = '''<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames><hostname name="router.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>'''

class TestNmapAdapter:
    def _adapter(self):
        return NmapAdapter()

    def test_parse_xml(self):
        raw = ExecutionResult(True, 0, NMAP_XML, "", 5.0, tool_name="nmap")
        parsed = self._adapter().parse_output(raw)
        assert len(parsed) == 1
        host = parsed[0]
        assert host["ip"] == "192.168.1.1"
        # Only open ports
        assert len(host["ports"]) == 2

    def test_normalize_creates_service_records(self):
        raw = ExecutionResult(True, 0, NMAP_XML, "", 5.0, tool_name="nmap")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        assert len(normalized) == 2
        ports = {r["port"] for r in normalized}
        assert 80 in ports and 443 in ports

    def test_service_version_captured(self):
        raw = ExecutionResult(True, 0, NMAP_XML, "", 5.0, tool_name="nmap")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        http = next(r for r in normalized if r["port"] == 80)
        assert http["version"] == "1.24.0"
        assert http["product"] == "nginx"

    def test_parse_empty_xml(self):
        raw = ExecutionResult(True, 0, "", "", 1.0, tool_name="nmap")
        assert self._adapter().parse_output(raw) == []

    def test_parse_malformed_xml(self):
        raw = ExecutionResult(True, 0, "not xml", "", 1.0, tool_name="nmap")
        assert self._adapter().parse_output(raw) == []


# ---------------------------------------------------------------------------
# Katana adapter
# ---------------------------------------------------------------------------

KATANA_JSONL = '''\
{"request":{"method":"GET","endpoint":"https://example.com/"},"response":{"status_code":200,"content_type":"text/html"},"source":"form"}
{"request":{"method":"POST","endpoint":"https://example.com/login"},"response":{"status_code":200},"source":"form"}
{"request":{"method":"GET","endpoint":"https://example.com/"},"response":{"status_code":200},"source":"crawl"}
'''

class TestKatanaAdapter:
    def _adapter(self):
        return KatanaAdapter()

    def test_parse_jsonl(self):
        raw = ExecutionResult(True, 0, KATANA_JSONL, "", 3.0, tool_name="katana")
        parsed = self._adapter().parse_output(raw)
        assert len(parsed) == 3

    def test_normalize_deduplicates(self):
        raw = ExecutionResult(True, 0, KATANA_JSONL, "", 3.0, tool_name="katana")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        # GET https://example.com/ appears twice — should be deduped
        urls = [(r["method"], r["url"]) for r in normalized]
        assert len(urls) == len(set(urls))

    def test_normalize_captures_method(self):
        raw = ExecutionResult(True, 0, KATANA_JSONL, "", 3.0, tool_name="katana")
        parsed = self._adapter().parse_output(raw)
        normalized = self._adapter().normalize_findings(parsed)
        methods = {r["method"] for r in normalized}
        assert "GET" in methods
        assert "POST" in methods

    def test_parse_plain_url_fallback(self):
        raw = ExecutionResult(True, 0, "https://example.com/page\nhttps://example.com/api", "", 1.0, tool_name="katana")
        parsed = self._adapter().parse_output(raw)
        assert len(parsed) == 2

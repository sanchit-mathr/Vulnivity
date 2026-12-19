"""Read-only review suggestions. Never treat suggestions as analyst validation."""
import re
from typing import Any, NamedTuple
from urllib.parse import urlsplit


class Guidance(NamedTuple):
    observation: str
    impact: str
    review: str
    remedy: str
    category: str
    cwe: str = ""


COOKIE = "Cookie Security"
HEADER = "Security Header"
RULES = {
    "CK-001": Guidance(
        "The recorded cookie omits HttpOnly.",
        "Page scripts may read this cookie. The impact depends on the data the cookie holds.",
        "Compare the named cookie's HttpOnly flag with the application cookie policy.",
        "Enable HttpOnly for cookies that scripts do not need to read.", COOKIE, "1004"),
    "CK-002": Guidance(
        "The recorded cookie omits Secure.",
        "The cookie lacks an explicit restriction to encrypted transport.",
        "Check the named cookie for the Secure flag in the saved headers.",
        "Serve the application over HTTPS and set Secure on sensitive cookies.", COOKIE, "614"),
    "CK-003": Guidance(
        "The recorded cookie omits SameSite.",
        "Cross-site handling depends on browser defaults. The observation alone does not establish a change to account state.",
        "Check the named cookie for an explicit SameSite policy in the saved headers.",
        "Choose a SameSite policy compatible with the intended sign-in flow.", COOKIE),
    "REDIR-001": Guidance(
        "The recorded HTTP response did not redirect to HTTPS.",
        "Clients using HTTP may continue over an unencrypted connection.",
        "Compare the recorded scheme, response status and Location header with the HTTPS policy.",
        "Enforce HTTPS at the public entry point and verify the redirect policy.", "Transport Security", "319"),
    "REDIR-002": Guidance(
        "The record flags a possible redirect to an unintended destination.",
        "An unapproved destination could take users outside the trusted application.",
        "Compare the recorded redirect destination with the approved destination list.",
        "Restrict destinations to approved origins or local paths.", "Open Redirect", "601"),
    "SH-001": Guidance(
        "The saved response lacks Strict-Transport-Security.",
        "This response does not instruct browsers to require HTTPS on future visits.",
        "Check the saved HTTPS response for Strict-Transport-Security.",
        "Define an HSTS policy after verifying HTTPS coverage.", HEADER),
    "SH-003": Guidance(
        "The saved response lacks a Content-Security-Policy header.",
        "The response header does not constrain which resources the browser may load.",
        "Compare recorded content policies with the approved script and resource policy.",
        "Define and test a content security policy for the application.", HEADER),
    "SH-006": Guidance(
        "The observation flags missing framing restrictions.",
        "Other pages may be able to embed the interface without the intended restrictions.",
        "Review saved frame-ancestors and X-Frame-Options values against permitted embedding origins.",
        "Specify approved embedding origins in the frame-ancestors policy.", HEADER, "1021"),
    "SH-008": Guidance(
        "The recorded response lacks X-Content-Type-Options.",
        "The browser may infer a different content type for some resources.",
        "Compare Content-Type and X-Content-Type-Options in the saved response.",
        "Return correct media types and set X-Content-Type-Options to nosniff.", HEADER),
    "SH-010": Guidance(
        "The recorded response lacks an explicit Referrer-Policy header.",
        "Browser defaults govern which referring URL details other origins receive.",
        "Compare the saved referrer policy with the application's privacy requirements.",
        "Set a referrer policy that limits cross-origin disclosure.", HEADER),
    "SH-011": Guidance(
        "The recorded response lacks a Permissions-Policy header.",
        "Browser defaults determine which features are available to documents and embedded frames.",
        "Compare the recorded permissions policy with the features required by the page.",
        "Limit browser features to the origins that require them.", HEADER),
    "SH-012": Guidance(
        "The recorded Server header includes version information.",
        "The response discloses implementation details. This does not establish a software defect.",
        "Review the saved Server header against the public disclosure policy.",
        "Omit unnecessary version information from public responses.", HEADER, "200"),
    "SH-013": Guidance(
        "The recorded X-Powered-By header identifies the application stack.",
        "The response discloses framework information without establishing a software defect.",
        "Review the saved X-Powered-By header against the public disclosure policy.",
        "Remove unnecessary framework identification from public responses.", HEADER, "200"),
}


def review_context(finding) -> dict:
    raw = finding.scanner_raw or {}
    rule = raw.get("rule_id")
    guide = RULES.get(rule) if isinstance(rule, str) else None
    if not guide and not rule and finding.discovered_by == "cookie_check":
        for suffix, key in (("missing samesite attribute", "CK-003"),
                            ("missing httponly flag", "CK-001"), ("missing secure flag", "CK-002")):
            if finding.title.lower().endswith(suffix):
                guide = RULES[key]
                break

    defaults: dict[str, Any] = {}
    try:
        host = urlsplit(finding.affected_endpoint or "").hostname
    except ValueError:
        host = None
    if host:
        defaults["affected_asset"] = host
    if not guide:
        category = finding.vulnerability_type or "Unclassified observation"
        guide = Guidance(
            f"{category}. The recorded observation is {finding.title[:300]}.",
            f"The record does not establish the technical consequences of {finding.finding_code}. "
            "Document the affected data or service before estimating impact.",
            "Compare the recorded behavior with the approved requirement and note any difference.",
            f"Review {finding.finding_code} with the component owner. Document the expected behavior "
            "and verify any correction against the same requirement.", category)
    defaults["vulnerability_type"] = guide.category
    defaults["description"] = guide.observation
    defaults["technical_impact"] = guide.impact
    defaults["root_cause"] = (
        guide.observation + " The underlying implementation cause has not been verified."
    )
    defaults["remediation_guidance"] = guide.remedy
    defaults["reproduction_steps"] = (
        f"1. Open the saved evidence for {finding.finding_code} and verify the affected asset.\n"
        f"2. {guide.review}\n"
        "3. Record the supporting evidence ID and any differences. If evidence is missing, "
        "record that the observation could not be reproduced from the available material."
    )
    confidence = raw.get("detection_confidence")
    if isinstance(confidence, str) and confidence.lower() in {"high", "medium", "low"}:
        defaults["confidence"] = confidence.lower()
    source = raw.get("detection_source")
    if isinstance(source, str) and re.fullmatch(r"[a-zA-Z0-9_. -]{1,80}", source):
        defaults["discovered_by"] = source
    score = finding.cvss_score
    rating = f"Recorded severity is {finding.severity}."
    if score is not None:
        rating += f" Recorded CVSS score is {score:g}."
    defaults["severity_rationale"] = (
        rating + " " + (finding.technical_impact or guide.impact)[:800]
        + " Review likelihood and asset sensitivity before accepting this rating."
    )
    version = re.match(r"^CVSS:(2\.0|3\.0|3\.1|4\.0)/", finding.cvss_vector or "")
    if version:
        defaults["cvss_version"] = version[1]
    if guide.cwe:
        defaults["cwe_ids"] = ["CWE-" + guide.cwe]
    references = []
    if rule == "SH-011":
        references.append("https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy")
    for cwe in finding.cwe_ids or defaults.get("cwe_ids", []):
        match = re.fullmatch(r"CWE-(\d{1,6})", cwe, re.I)
        if match:
            references.append(f"https://cwe.mitre.org/data/definitions/{match[1]}.html")
    if references:
        defaults["references"] = list(dict.fromkeys(references))
    # An empty text field is an explicit reviewer edit. Empty mapping lists
    # are also the default representation for unassigned scanner metadata.
    return {
        key: value for key, value in defaults.items()
        if getattr(finding, key) is None or getattr(finding, key) == []
    }

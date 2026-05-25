"""
Web Vulnerability Scanner
Checks for common web security issues and returns structured findings.
"""
import re
import time
import logging
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

SECURITY_HEADERS = {
    "X-Frame-Options": ("MISSING", "HIGH", "Clickjacking protection missing."),
    "X-Content-Type-Options": ("MISSING", "MEDIUM", "MIME sniffing not prevented."),
    "X-XSS-Protection": ("MISSING", "MEDIUM", "Reflected XSS protection not set."),
    "Strict-Transport-Security": ("MISSING", "HIGH", "HSTS not enforced — MITM risk."),
    "Content-Security-Policy": ("MISSING", "HIGH", "CSP not set — XSS risk elevated."),
    "Referrer-Policy": ("MISSING", "LOW", "Referrer-Policy header missing."),
    "Permissions-Policy": ("MISSING", "LOW", "Permissions-Policy not configured."),
}

SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning.*mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"syntax error.*near",
    r"ORA-[0-9]{5}",
    r"Microsoft OLE DB Provider for SQL Server",
    r"PostgreSQL.*ERROR",
]

XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "';alert(1)//",
]

SQLI_PAYLOADS = ["'", '"', "1' OR '1'='1", "'; DROP TABLE users--"]

SENSITIVE_PATHS = [
    "/.git/HEAD", "/.env", "/wp-config.php", "/config.php",
    "/.htaccess", "/robots.txt", "/sitemap.xml", "/phpinfo.php",
    "/admin", "/administrator", "/backup", "/api/v1/users",
    "/.git/config", "/server-status", "/web.config",
]


def _make_request(url, method="GET", params=None, timeout=8):
    try:
        resp = requests.request(
            method, url, params=params, timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "SOC-VulnScanner/1.0 (Security Assessment)"},
            verify=False,
        )
        return resp
    except Exception as e:
        logger.debug(f"Request failed {url}: {e}")
        return None


def _check_security_headers(url, resp) -> list:
    findings = []
    for header, (_, severity, desc) in SECURITY_HEADERS.items():
        if header not in resp.headers:
            findings.append({
                "type": "missing_header",
                "title": f"Missing Security Header: {header}",
                "severity": severity,
                "description": desc,
                "evidence": f"Header '{header}' not present in response.",
                "remediation": f"Add '{header}' to all HTTP responses.",
            })
        else:
            val = resp.headers[header]
            if header == "Strict-Transport-Security" and "max-age=0" in val:
                findings.append({
                    "type": "misconfigured_header",
                    "title": "HSTS max-age set to 0 — effectively disabled",
                    "severity": "HIGH",
                    "description": "HSTS is disabled via max-age=0.",
                    "evidence": f"Strict-Transport-Security: {val}",
                    "remediation": "Set max-age to at least 31536000.",
                })
    return findings


def _check_cookies(resp) -> list:
    findings = []
    for cookie in resp.cookies:
        issues = []
        if not cookie.secure:
            issues.append("Secure flag missing")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            issues.append("HttpOnly flag missing")
        if not cookie.has_nonstandard_attr("SameSite"):
            issues.append("SameSite attribute missing")
        if issues:
            findings.append({
                "type": "insecure_cookie",
                "title": f"Insecure Cookie: {cookie.name}",
                "severity": "MEDIUM",
                "description": f"Cookie '{cookie.name}' has security issues: {', '.join(issues)}",
                "evidence": f"Set-Cookie: {cookie.name}=...",
                "remediation": "Set Secure, HttpOnly, and SameSite=Strict on all session cookies.",
            })
    return findings


def _check_sql_errors(url, resp) -> list:
    findings = []
    text = resp.text.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append({
                "type": "sql_error_disclosure",
                "title": "SQL Error Disclosure",
                "severity": "HIGH",
                "description": "Database error message exposed in response — SQL injection possible.",
                "evidence": f"Pattern '{pattern}' found in response body.",
                "remediation": "Suppress database error messages in production. Use generic error pages.",
            })
            break
    return findings


def _check_sensitive_paths(base_url) -> list:
    findings = []
    for path in SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        resp = _make_request(url)
        if resp and resp.status_code == 200:
            findings.append({
                "type": "sensitive_path_exposed",
                "title": f"Sensitive Path Exposed: {path}",
                "severity": "CRITICAL" if path in ["/.git/HEAD", "/.env", "/wp-config.php"] else "HIGH",
                "description": f"Sensitive file/path '{path}' is publicly accessible.",
                "evidence": f"HTTP 200 at {url}",
                "remediation": f"Restrict access to '{path}' via web server config or remove from public root.",
            })
    return findings


def _check_xss_reflection(base_url, resp) -> list:
    findings = []
    soup = BeautifulSoup(resp.text, "html.parser")
    forms = soup.find_all("form")
    for form in forms[:3]:
        action = form.get("action", base_url)
        target = urljoin(base_url, action)
        method = form.get("method", "get").upper()
        inputs = {inp.get("name"): "test" for inp in form.find_all("input") if inp.get("name")}
        for payload in XSS_PAYLOADS[:1]:
            test_inputs = {k: payload for k in inputs}
            if method == "POST":
                r = _make_request(target, "POST", params=test_inputs)
            else:
                r = _make_request(target, "GET", params=test_inputs)
            if r and payload in r.text:
                findings.append({
                    "type": "reflected_xss",
                    "title": "Reflected XSS Vulnerability",
                    "severity": "HIGH",
                    "description": "User input reflected unescaped in response — XSS possible.",
                    "evidence": f"Payload '{payload[:50]}' reflected in response from {target}",
                    "remediation": "Encode all user input before rendering in HTML. Implement CSP.",
                })
                break
    return findings


def _check_open_redirect(base_url) -> list:
    findings = []
    for param in ["redirect", "url", "next", "return", "goto", "r"]:
        test_url = f"{base_url}?{param}=https://evil.example.com"
        resp = _make_request(test_url, timeout=5)
        if resp and resp.url and "evil.example.com" in resp.url:
            findings.append({
                "type": "open_redirect",
                "title": "Open Redirect Vulnerability",
                "severity": "MEDIUM",
                "description": f"Parameter '{param}' allows open redirection to external domains.",
                "evidence": f"Redirected to evil.example.com via {test_url}",
                "remediation": "Validate and whitelist all redirect URLs. Reject external domains.",
            })
    return findings


def scan_target(target_url: str) -> dict:
    """Run full vulnerability scan against target URL. Returns structured findings."""
    start = time.time()

    # Normalise URL
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    findings = []
    errors = []

    # Initial request
    resp = _make_request(target_url)
    if not resp:
        return {
            "target_url": target_url,
            "status": "failed",
            "findings": [],
            "error": "Unable to reach target URL.",
            "scan_duration_seconds": round(time.time() - start, 2),
        }

    # Run all checks
    try:
        findings += _check_security_headers(target_url, resp)
    except Exception as e:
        errors.append(f"header_check: {e}")

    try:
        findings += _check_cookies(resp)
    except Exception as e:
        errors.append(f"cookie_check: {e}")

    try:
        findings += _check_sql_errors(target_url, resp)
    except Exception as e:
        errors.append(f"sqlerror_check: {e}")

    try:
        findings += _check_sensitive_paths(target_url)
    except Exception as e:
        errors.append(f"path_check: {e}")

    try:
        findings += _check_xss_reflection(target_url, resp)
    except Exception as e:
        errors.append(f"xss_check: {e}")

    try:
        findings += _check_open_redirect(target_url)
    except Exception as e:
        errors.append(f"redirect_check: {e}")

    # Count by severity
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts = {s: 0 for s in sev_order}
    for f in findings:
        counts[f.get("severity", "INFO")] += 1

    overall_risk = "INFO"
    for sev in sev_order:
        if counts[sev] > 0:
            overall_risk = sev
            break

    return {
        "target_url": target_url,
        "status": "completed",
        "findings": findings,
        "finding_count": len(findings),
        "critical_count": counts["CRITICAL"],
        "high_count": counts["HIGH"],
        "medium_count": counts["MEDIUM"],
        "low_count": counts["LOW"],
        "info_count": counts["INFO"],
        "overall_risk": overall_risk,
        "scan_duration_seconds": round(time.time() - start, 2),
        "errors": errors,
    }

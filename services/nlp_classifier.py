"""
NLP Alert Classifier
Uses spaCy to extract entities, classify alert categories, and score confidence.
"""
import re
import json
import logging
from typing import Tuple

logger = logging.getLogger(__name__)

# Lazy-loaded spaCy model
_nlp = None


def _get_nlp():
    global _nlp
    if _nlp is None:
        try:
            import spacy
            _nlp = spacy.load("en_core_web_sm")
            logger.info("spaCy model loaded: en_core_web_sm")
        except Exception as e:
            logger.error(f"spaCy load failed: {e}. Using regex fallback.")
            _nlp = False
    return _nlp


# ─── Regex Patterns ──────────────────────────────────────────────────────────

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
HASH_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+")
PORT_PATTERN = re.compile(r"\bport\s+(\d+)\b|\:(\d{2,5})\b", re.IGNORECASE)

# ─── Category Keywords ────────────────────────────────────────────────────────

CATEGORY_KEYWORDS = {
    "brute_force": [
        "brute force", "bruteforce", "password spray", "login attempt", "failed login",
        "authentication failure", "multiple failed", "invalid password", "credential stuffing",
        "ssh failed", "rdp failed", "403 forbidden repeated",
    ],
    "phishing": [
        "phishing", "spear phish", "credential harvest", "fake login", "deceptive url",
        "suspicious email", "malicious attachment", "spoofed", "social engineering",
        "click bait", "malicious link", "urgent action required",
    ],
    "malware": [
        "malware", "trojan", "backdoor", "rootkit", "rat", "remote access tool",
        "keylogger", "dropper", "downloader", "loader", "infostealer", "spyware",
        "adware", "virus", "worm", "botnet",
    ],
    "ransomware": [
        "ransomware", "ransom", "encrypt", "locked files", "wannacry", "lockbit",
        "ryuk", "revil", "darkside", "blackmatter", ".encrypted", "ransom note",
        "pay bitcoin", "decrypt files",
    ],
    "data_exfil": [
        "exfiltration", "data exfil", "data leak", "large upload", "outbound transfer",
        "sensitive data", "pii exposed", "database dump", "s3 bucket exposed",
        "ftp upload", "dns tunneling", "abnormal outbound",
    ],
    "recon": [
        "port scan", "nmap", "masscan", "reconnaissance", "enumeration", "banner grab",
        "service scan", "vulnerability scan", "network scan", "ping sweep",
        "os fingerprint", "directory traversal attempt",
    ],
    "lateral_movement": [
        "lateral movement", "pass the hash", "pass the ticket", "mimikatz",
        "credential dumping", "wmi execution", "psexec", "remote execution",
        "smb lateral", "rdp lateral", "kerberoasting", "golden ticket",
    ],
    "dos": [
        "denial of service", "dos attack", "ddos", "syn flood", "udp flood",
        "icmp flood", "http flood", "amplification attack", "reflection attack",
        "bandwidth exhaustion", "resource exhaustion",
    ],
    "web_attack": [
        "sql injection", "sqli", "xss", "cross-site scripting", "rce", "remote code execution",
        "command injection", "lfi", "rfi", "ssrf", "path traversal", "xxe",
        "csrf", "idor", "broken auth", "web shell", "log4shell", "cve-2021-44228",
        "insecure deserialization", "open redirect",
    ],
}


def _classify_by_keywords(text: str) -> Tuple[str, float]:
    """Return (category, confidence) based on keyword matching."""
    text_lower = text.lower()
    scores = {}
    for category, keywords in CATEGORY_KEYWORDS.items():
        hits = sum(1 for kw in keywords if kw in text_lower)
        if hits:
            scores[category] = hits / len(keywords)
    if not scores:
        return "unknown", 0.2
    best = max(scores, key=scores.get)
    confidence = min(scores[best] * 10, 0.99)
    return best, round(confidence, 3)


def _extract_entities_regex(text: str) -> dict:
    """Fallback regex-based entity extraction."""
    ips = list(set(IP_PATTERN.findall(text)))
    domains = list(set(DOMAIN_PATTERN.findall(text)))
    cves = list(set(CVE_PATTERN.findall(text)))
    hashes = list(set(HASH_MD5.findall(text) + HASH_SHA256.findall(text)))
    urls = list(set(URL_PATTERN.findall(text)))

    # Filter private IPs out of domains
    domains = [d for d in domains if not IP_PATTERN.match(d)]

    return {
        "ips": ips[:10],
        "domains": domains[:10],
        "cves": cves[:5],
        "hashes": hashes[:5],
        "urls": urls[:5],
    }


def _extract_entities_spacy(text: str, nlp) -> dict:
    """spaCy-based entity extraction augmented with regex."""
    doc = nlp(text)
    spacy_orgs = [ent.text for ent in doc.ents if ent.label_ in ("ORG", "PRODUCT")]
    regex_entities = _extract_entities_regex(text)
    regex_entities["organizations"] = spacy_orgs[:5]
    return regex_entities


# ─── Public API ──────────────────────────────────────────────────────────────

def classify_alert(text: str) -> dict:
    """
    Classify an alert text.
    Returns: { category, confidence, entities, ioc_list }
    """
    if not text or not text.strip():
        return {"category": "unknown", "confidence": 0.0, "entities": {}, "ioc_list": []}

    nlp = _get_nlp()

    # Entity extraction
    if nlp:
        entities = _extract_entities_spacy(text, nlp)
    else:
        entities = _extract_entities_regex(text)

    # Classification
    category, confidence = _classify_by_keywords(text)

    # Boost confidence if specific IOCs found
    if entities.get("cves"):
        if category == "unknown":
            category = "web_attack"
        confidence = min(confidence + 0.15, 0.99)

    # Build flat IOC list
    ioc_list = entities.get("ips", []) + entities.get("domains", []) + \
               entities.get("hashes", []) + entities.get("cves", [])

    return {
        "category": category,
        "confidence": round(confidence, 3),
        "entities": entities,
        "ioc_list": ioc_list[:15],
    }


def batch_classify(alerts: list) -> list:
    """Classify a list of alert texts."""
    return [classify_alert(a) for a in alerts]

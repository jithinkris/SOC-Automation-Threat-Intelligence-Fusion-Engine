"""
Threat Intelligence Service
Integrates AbuseIPDB, VirusTotal, and AlienVault OTX.
Falls back to rich demo data when API keys are absent.
"""
import json
import random
import time
import logging
import requests
from datetime import datetime
from flask import current_app

logger = logging.getLogger(__name__)

# ─── Demo / Mock Data ────────────────────────────────────────────────────────

DEMO_MALICIOUS_IPS = {
    "45.33.32.156": {"abuse": 95, "country": "US", "isp": "Linode LLC", "vt": (42, 72), "otx": 14},
    "185.220.101.47": {"abuse": 100, "country": "DE", "isp": "Tor Exit Node", "vt": (68, 72), "otx": 31},
    "194.165.16.11": {"abuse": 89, "country": "NL", "isp": "Serverius", "vt": (35, 72), "otx": 9},
    "91.92.109.173": {"abuse": 76, "country": "RU", "isp": "Selectel", "vt": (28, 72), "otx": 7},
    "103.35.74.45": {"abuse": 82, "country": "CN", "isp": "Alibaba Cloud", "vt": (31, 72), "otx": 12},
    "23.129.64.131": {"abuse": 91, "country": "US", "isp": "Quintex Alliance", "vt": (55, 72), "otx": 18},
    "79.137.207.172": {"abuse": 67, "country": "FR", "isp": "OVH SAS", "vt": (22, 72), "otx": 5},
}

DEMO_MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": {"name": "Mirai Botnet", "family": "mirai", "vt": (62, 72)},
    "e44c21802b5ec8a7b867a65e930cf7e1": {"name": "WannaCry Ransomware", "family": "wannacry", "vt": (70, 72)},
    "3395856ce81f2b7382dee72602f798b6": {"name": "EICAR Test", "family": "test", "vt": (59, 72)},
}

DEMO_OTX_PULSES = [
    {"name": "APT29 Campaign Q2 2024", "tags": ["apt29", "cozy bear", "espionage"], "ioc_count": 47, "modified": "2024-05-01"},
    {"name": "Lazarus Group Infrastructure", "tags": ["lazarus", "dprk", "financial"], "ioc_count": 83, "modified": "2024-04-28"},
    {"name": "RansomHub Ransomware C2 Servers", "tags": ["ransomhub", "ransomware", "c2"], "ioc_count": 32, "modified": "2024-05-10"},
    {"name": "Phishing Kit — Credential Harvester", "tags": ["phishing", "credential", "kit"], "ioc_count": 156, "modified": "2024-05-15"},
    {"name": "Mirai Variant Botnet Nodes", "tags": ["mirai", "botnet", "iot"], "ioc_count": 291, "modified": "2024-05-18"},
    {"name": "Cobalt Strike Beacons 2024", "tags": ["cobalt-strike", "c2", "apt"], "ioc_count": 64, "modified": "2024-05-20"},
    {"name": "Log4Shell Exploitation Activity", "tags": ["log4shell", "cve-2021-44228", "rce"], "ioc_count": 112, "modified": "2024-05-22"},
]


# ─── AbuseIPDB ───────────────────────────────────────────────────────────────

def check_abuseipdb(ip: str) -> dict:
    api_key = current_app.config.get("ABUSEIPDB_API_KEY", "")
    if not api_key:
        return _demo_abuseipdb(ip)
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "usage_type": data.get("usageType", "Unknown"),
            "total_reports": data.get("totalReports", 0),
            "is_tor": data.get("isTor", False),
            "source": "abuseipdb",
        }
    except Exception as e:
        logger.warning(f"AbuseIPDB error for {ip}: {e}")
        return _demo_abuseipdb(ip)


def _demo_abuseipdb(ip: str) -> dict:
    if ip in DEMO_MALICIOUS_IPS:
        d = DEMO_MALICIOUS_IPS[ip]
        return {"abuse_score": d["abuse"], "country": d["country"],
                "isp": d["isp"], "usage_type": "Hosting", "total_reports": random.randint(50, 300),
                "is_tor": "tor" in d["isp"].lower(), "source": "abuseipdb-demo"}
    return {"abuse_score": random.randint(0, 15), "country": "US",
            "isp": "Unknown ISP", "usage_type": "ISP", "total_reports": 0,
            "is_tor": False, "source": "abuseipdb-demo"}


# ─── VirusTotal ──────────────────────────────────────────────────────────────

def check_virustotal(ioc: str, ioc_type: str = "ip") -> dict:
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return _demo_virustotal(ioc, ioc_type)
    try:
        endpoint_map = {
            "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
            "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
            "hash": f"https://www.virustotal.com/api/v3/files/{ioc}",
            "url": f"https://www.virustotal.com/api/v3/urls/{ioc}",
        }
        url = endpoint_map.get(ioc_type, endpoint_map["ip"])
        resp = requests.get(url, headers={"x-apikey": api_key}, timeout=15)
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())
        families = list(attrs.get("popular_threat_classification", {}).get("popular_threat_name", {}).keys())
        return {
            "malicious": malicious,
            "total": total,
            "suspicious": stats.get("suspicious", 0),
            "malware_families": families[:5],
            "reputation": attrs.get("reputation", 0),
            "source": "virustotal",
        }
    except Exception as e:
        logger.warning(f"VirusTotal error for {ioc}: {e}")
        return _demo_virustotal(ioc, ioc_type)


def _demo_virustotal(ioc: str, ioc_type: str) -> dict:
    if ioc in DEMO_MALICIOUS_IPS:
        d = DEMO_MALICIOUS_IPS[ioc]
        return {"malicious": d["vt"][0], "total": d["vt"][1], "suspicious": random.randint(1, 5),
                "malware_families": ["botnet", "scanner"], "reputation": -50, "source": "virustotal-demo"}
    if ioc in DEMO_MALWARE_HASHES:
        d = DEMO_MALWARE_HASHES[ioc]
        return {"malicious": d["vt"][0], "total": d["vt"][1], "suspicious": 3,
                "malware_families": [d["family"]], "reputation": -100, "source": "virustotal-demo"}
    return {"malicious": random.randint(0, 3), "total": 72, "suspicious": 0,
            "malware_families": [], "reputation": 0, "source": "virustotal-demo"}


# ─── AlienVault OTX ──────────────────────────────────────────────────────────

def check_otx(ioc: str, ioc_type: str = "ip") -> dict:
    api_key = current_app.config.get("OTX_API_KEY", "")
    if not api_key:
        return _demo_otx(ioc, ioc_type)
    try:
        section_map = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "url"}
        section = section_map.get(ioc_type, "IPv4")
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{ioc}/general"
        resp = requests.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        pulses = data.get("pulse_info", {}).get("count", 0)
        tags = []
        for p in data.get("pulse_info", {}).get("pulses", [])[:5]:
            tags.extend(p.get("tags", []))
        return {
            "pulse_count": pulses,
            "tags": list(set(tags))[:10],
            "threat_types": data.get("pulse_info", {}).get("related", {}).get("alienvault", {}).get("adversary", []),
            "source": "otx",
        }
    except Exception as e:
        logger.warning(f"OTX error for {ioc}: {e}")
        return _demo_otx(ioc, ioc_type)


def _demo_otx(ioc: str, ioc_type: str) -> dict:
    if ioc in DEMO_MALICIOUS_IPS:
        d = DEMO_MALICIOUS_IPS[ioc]
        return {"pulse_count": d["otx"], "tags": ["scanner", "malicious", "botnet"],
                "threat_types": ["Scanning Host", "C&C"], "source": "otx-demo"}
    return {"pulse_count": random.randint(0, 2), "tags": [],
            "threat_types": [], "source": "otx-demo"}


# ─── Unified Enrichment ──────────────────────────────────────────────────────

def enrich_ioc(ioc_value: str, ioc_type: str = "ip") -> dict:
    """Aggregate all three sources and compute composite score."""
    abuse = check_abuseipdb(ioc_value) if ioc_type == "ip" else {"abuse_score": 0, "country": None, "isp": None}
    vt = check_virustotal(ioc_value, ioc_type)
    otx = check_otx(ioc_value, ioc_type)

    # Composite score (0-100)
    abuse_norm = abuse.get("abuse_score", 0) * 0.4
    vt_norm = (vt.get("malicious", 0) / max(vt.get("total", 72), 1)) * 100 * 0.4
    otx_norm = min(otx.get("pulse_count", 0) * 3, 30) * (20 / 30)
    composite = round(min(abuse_norm + vt_norm + otx_norm, 100), 2)

    return {
        "ioc_value": ioc_value,
        "ioc_type": ioc_type,
        "composite_score": composite,
        "is_malicious": composite > 40,
        "abuseipdb": abuse,
        "virustotal": vt,
        "otx": otx,
        "country": abuse.get("country"),
        "isp": abuse.get("isp"),
        "tags": list(set(otx.get("tags", []))),
        "malware_families": vt.get("malware_families", []),
        "threat_types": otx.get("threat_types", []),
        "enriched_at": datetime.utcnow().isoformat() + "Z",
    }


def get_otx_pulses() -> list:
    """Return latest OTX pulses (demo or live)."""
    api_key = current_app.config.get("OTX_API_KEY", "")
    if not api_key:
        return DEMO_OTX_PULSES
    try:
        resp = requests.get(
            "https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers={"X-OTX-API-KEY": api_key},
            params={"limit": 10, "modified_since": "2024-01-01"},
            timeout=15,
        )
        resp.raise_for_status()
        results = resp.json().get("results", [])
        return [{"name": p["name"], "tags": p.get("tags", []),
                 "ioc_count": p.get("indicator_count", 0), "modified": p.get("modified", "")} for p in results]
    except Exception as e:
        logger.warning(f"OTX pulse fetch error: {e}")
        return DEMO_OTX_PULSES

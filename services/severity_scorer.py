"""
Severity Scoring Engine
Multi-factor scoring: threat intel + category + asset criticality + velocity.
"""
import logging
from config import Config

logger = logging.getLogger(__name__)

# Category base weights (0-100)
CATEGORY_WEIGHTS = {
    "ransomware":       90,
    "lateral_movement": 85,
    "data_exfil":       85,
    "malware":          80,
    "web_attack":       75,
    "phishing":         70,
    "dos":              65,
    "brute_force":      55,
    "recon":            35,
    "unknown":          25,
}

# Asset criticality multiplier (key: hostname/subnet pattern, value: multiplier)
ASSET_CRITICALITY = {
    "dc":           1.5,   # Domain controllers
    "db":           1.4,   # Database servers
    "web":          1.3,   # Web servers
    "mail":         1.3,   # Mail servers
    "vpn":          1.2,   # VPN gateways
    "admin":        1.4,   # Admin hosts
    "backup":       1.3,   # Backup servers
    "default":      1.0,
}


def _get_asset_multiplier(target: str) -> float:
    if not target:
        return 1.0
    t = target.lower()
    for key, mult in ASSET_CRITICALITY.items():
        if key != "default" and key in t:
            return mult
    return ASSET_CRITICALITY["default"]


def compute_severity_score(
    category: str,
    intel_composite: float = 0.0,
    target_host: str = None,
    alert_frequency: int = 1,
    nlp_confidence: float = 0.5,
) -> dict:
    """
    Compute a 0-100 severity score.

    Weights:
      - Threat intel composite score: 40%
      - Category base weight:         30%
      - Asset criticality:            20%
      - Alert frequency/velocity:     10%
    """
    # Threat intel component (0-40)
    intel_component = (intel_composite / 100) * 40

    # Category component (0-30)
    cat_base = CATEGORY_WEIGHTS.get(category, 25)
    cat_component = (cat_base / 100) * 30

    # Asset criticality component (0-20)
    multiplier = _get_asset_multiplier(target_host)
    asset_component = ((multiplier - 1.0) / 0.5) * 20   # normalise 1.0–1.5 → 0–20
    asset_component = min(asset_component, 20)

    # Velocity component (0-10)
    velocity_component = min(alert_frequency * 1.5, 10)

    raw_score = intel_component + cat_component + asset_component + velocity_component

    # NLP confidence booster (±5)
    raw_score += (nlp_confidence - 0.5) * 10
    raw_score = max(0, min(raw_score, 100))

    score = round(raw_score, 2)

    if score >= Config.SEVERITY_CRITICAL_THRESHOLD:
        severity = "CRITICAL"
    elif score >= Config.SEVERITY_HIGH_THRESHOLD:
        severity = "HIGH"
    elif score >= Config.SEVERITY_MEDIUM_THRESHOLD:
        severity = "MEDIUM"
    elif score >= Config.SEVERITY_LOW_THRESHOLD:
        severity = "LOW"
    else:
        severity = "INFO"

    return {
        "score": score,
        "severity": severity,
        "components": {
            "intel": round(intel_component, 2),
            "category": round(cat_component, 2),
            "asset": round(asset_component, 2),
            "velocity": round(velocity_component, 2),
        },
    }

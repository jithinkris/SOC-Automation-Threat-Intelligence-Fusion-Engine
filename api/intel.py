"""Threat Intel API."""
import json
import logging
from flask import Blueprint, request, jsonify
from flask_login import login_required
from app import db
from models.threat_intel import ThreatIntel
from services.threat_intel_service import enrich_ioc, get_otx_pulses

logger = logging.getLogger(__name__)
intel_bp = Blueprint("intel", __name__)


@intel_bp.route("/lookup", methods=["POST"])
@login_required
def lookup_ioc():
    data = request.get_json(force=True) or {}
    ioc_value = data.get("ioc_value", "").strip()
    ioc_type = data.get("ioc_type", "ip")

    if not ioc_value:
        return jsonify({"error": "ioc_value is required"}), 400

    # Check cache first
    cached = ThreatIntel.query.filter_by(ioc_value=ioc_value).first()
    if cached and (not data.get("force_refresh")):
        return jsonify({"cached": True, "intel": cached.to_dict()})

    # Fresh enrichment
    enrichment = enrich_ioc(ioc_value, ioc_type)

    record = cached or ThreatIntel(ioc_value=ioc_value, ioc_type=ioc_type)
    record.source = "multi"
    record.abuse_score = enrichment.get("abuseipdb", {}).get("abuse_score", 0)
    record.vt_detections = enrichment.get("virustotal", {}).get("malicious", 0)
    record.vt_total = enrichment.get("virustotal", {}).get("total", 0)
    record.otx_pulses = enrichment.get("otx", {}).get("pulse_count", 0)
    record.country = enrichment.get("country")
    record.isp = enrichment.get("isp")
    record.tags = json.dumps(enrichment.get("tags", []))
    record.malware_families = json.dumps(enrichment.get("malware_families", []))
    record.threat_types = json.dumps(enrichment.get("threat_types", []))
    record.composite_score = enrichment.get("composite_score", 0)
    record.is_malicious = enrichment.get("is_malicious", False)
    record.raw_data = json.dumps(enrichment)

    if not cached:
        db.session.add(record)
    db.session.commit()

    return jsonify({"cached": False, "intel": record.to_dict(), "raw": enrichment})


@intel_bp.route("/feed", methods=["GET"])
@login_required
def otx_feed():
    pulses = get_otx_pulses()
    return jsonify({"pulses": pulses, "count": len(pulses)})


@intel_bp.route("/iocs", methods=["GET"])
@login_required
def list_iocs():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    malicious_only = request.args.get("malicious_only", "false").lower() == "true"

    q = ThreatIntel.query
    if malicious_only:
        q = q.filter_by(is_malicious=True)
    q = q.order_by(ThreatIntel.last_seen.desc())
    pagination = q.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "iocs": [i.to_dict() for i in pagination.items],
        "total": pagination.total,
        "page": page,
    })

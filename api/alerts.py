"""Alerts API — ingest, list, update."""
import json
import logging
from datetime import datetime
from flask import Blueprint, request, jsonify
from flask_login import login_required
from app import db, socketio
from models.alert import Alert
from services.nlp_classifier import classify_alert
from services.severity_scorer import compute_severity_score
from services.threat_intel_service import enrich_ioc

logger = logging.getLogger(__name__)
alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/ingest", methods=["POST"])
def ingest_alert():
    """Receive a raw alert, classify it, score it, and store it."""
    data = request.get_json(force=True) or {}
    raw_text = data.get("raw_text", "").strip()
    if not raw_text:
        return jsonify({"error": "raw_text is required"}), 400

    # NLP classification
    nlp_result = classify_alert(raw_text)
    category = nlp_result["category"]
    confidence = nlp_result["confidence"]
    entities = nlp_result["entities"]
    ioc_list = nlp_result["ioc_list"]

    # Threat intel on first IP (async-style, quick)
    intel_score = 0.0
    source_ip = data.get("source_ip") or (entities.get("ips") or [None])[0]
    if source_ip:
        try:
            intel = enrich_ioc(source_ip, "ip")
            intel_score = intel.get("composite_score", 0.0)
        except Exception:
            pass

    # Severity scoring
    dest_ip = data.get("destination_ip")
    freq = int(data.get("frequency", 1))
    sev_result = compute_severity_score(
        category=category,
        intel_composite=intel_score,
        target_host=dest_ip,
        alert_frequency=freq,
        nlp_confidence=confidence,
    )

    alert = Alert(
        raw_text=raw_text,
        source=data.get("source", "api"),
        source_ip=source_ip,
        destination_ip=dest_ip,
        destination_port=data.get("destination_port"),
        category=category,
        severity=sev_result["severity"],
        severity_score=sev_result["score"],
        status="open",
        tags=data.get("tags", ""),
        ioc_values=json.dumps(ioc_list),
        nlp_entities=json.dumps(entities),
        nlp_confidence=confidence,
        enriched=bool(source_ip),
        timestamp=datetime.utcnow(),
    )
    db.session.add(alert)
    db.session.commit()

    # Emit real-time event
    socketio.emit("new_alert", alert.to_dict())

    return jsonify({"status": "created", "alert": alert.to_dict()}), 201


@alerts_bp.route("", methods=["GET"])
@login_required
def list_alerts():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 50))
    severity = request.args.get("severity")
    category = request.args.get("category")
    status = request.args.get("status")

    q = Alert.query
    if severity:
        q = q.filter(Alert.severity == severity)
    if category:
        q = q.filter(Alert.category == category)
    if status:
        q = q.filter(Alert.status == status)

    q = q.order_by(Alert.timestamp.desc())
    pagination = q.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "alerts": [a.to_dict() for a in pagination.items],
        "total": pagination.total,
        "page": page,
        "pages": pagination.pages,
    })


@alerts_bp.route("/<int:alert_id>/status", methods=["PATCH"])
@login_required
def update_status(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    data = request.get_json(force=True) or {}
    new_status = data.get("status")
    valid = ["open", "acknowledged", "escalated", "dismissed", "closed"]
    if new_status not in valid:
        return jsonify({"error": f"status must be one of {valid}"}), 400
    alert.status = new_status
    db.session.commit()
    socketio.emit("alert_updated", alert.to_dict())
    return jsonify({"status": "updated", "alert": alert.to_dict()})


@alerts_bp.route("/stats", methods=["GET"])
@login_required
def alert_stats():
    from sqlalchemy import func
    from datetime import timedelta

    total = Alert.query.count()
    open_count = Alert.query.filter_by(status="open").count()
    suppressed = Alert.query.filter_by(suppressed=True).count()
    critical = Alert.query.filter_by(severity="CRITICAL").count()

    by_severity = db.session.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    by_category = db.session.query(Alert.category, func.count(Alert.id)).group_by(Alert.category).all()

    # Last 24h hourly
    cutoff = datetime.utcnow() - timedelta(hours=24)
    recent = Alert.query.filter(Alert.timestamp >= cutoff).all()
    hourly = {}
    for a in recent:
        h = a.timestamp.strftime("%H:00")
        hourly[h] = hourly.get(h, 0) + 1

    top_ips = db.session.query(Alert.source_ip, func.count(Alert.id)).filter(
        Alert.source_ip != None
    ).group_by(Alert.source_ip).order_by(func.count(Alert.id).desc()).limit(10).all()

    return jsonify({
        "total": total,
        "open": open_count,
        "suppressed": suppressed,
        "critical": critical,
        "by_severity": dict(by_severity),
        "by_category": dict(by_category),
        "hourly_24h": hourly,
        "top_source_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ips if ip],
    })


@alerts_bp.route("/bulk-status", methods=["POST"])
@login_required
def bulk_update_status():
    data = request.get_json(force=True) or {}
    ids = data.get("ids", [])
    new_status = data.get("status", "acknowledged")
    updated = Alert.query.filter(Alert.id.in_(ids)).all()
    for a in updated:
        a.status = new_status
    db.session.commit()
    return jsonify({"updated": len(updated)})

"""Vulnerability Scanner API."""
import json
import logging
import threading
from datetime import datetime
from flask import Blueprint, request, jsonify
from flask_login import login_required
from app import db, socketio
from models.scan_result import ScanResult
from services.vuln_scanner import scan_target

logger = logging.getLogger(__name__)
scanner_bp = Blueprint("scanner", __name__)


def _run_scan_async(app, scan_id: int, target_url: str):
    """Run scan in background thread."""
    with app.app_context():
        scan = ScanResult.query.get(scan_id)
        if not scan:
            return
        scan.status = "running"
        db.session.commit()
        socketio.emit("scan_update", {"scan_id": scan_id, "status": "running"})

        result = scan_target(target_url)

        scan.status = result.get("status", "completed")
        scan.findings = json.dumps(result.get("findings", []))
        scan.finding_count = result.get("finding_count", 0)
        scan.critical_count = result.get("critical_count", 0)
        scan.high_count = result.get("high_count", 0)
        scan.medium_count = result.get("medium_count", 0)
        scan.low_count = result.get("low_count", 0)
        scan.info_count = result.get("info_count", 0)
        scan.overall_risk = result.get("overall_risk", "INFO")
        scan.headers_checked = True
        scan.scan_duration_seconds = result.get("scan_duration_seconds", 0)
        scan.completed_at = datetime.utcnow()
        db.session.commit()

        socketio.emit("scan_update", {
            "scan_id": scan_id,
            "status": "completed",
            "result": scan.to_dict(),
        })


@scanner_bp.route("/scan", methods=["POST"])
@login_required
def trigger_scan():
    from flask import current_app
    data = request.get_json(force=True) or {}
    target_url = data.get("target_url", "").strip()
    if not target_url:
        return jsonify({"error": "target_url is required"}), 400

    scan = ScanResult(target_url=target_url, status="pending")
    db.session.add(scan)
    db.session.commit()

    thread = threading.Thread(
        target=_run_scan_async,
        args=(current_app._get_current_object(), scan.id, target_url),
        daemon=True,
    )
    thread.start()

    return jsonify({"status": "queued", "scan_id": scan.id, "scan": scan.to_dict()}), 202


@scanner_bp.route("/results", methods=["GET"])
@login_required
def list_scans():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    pagination = ScanResult.query.order_by(ScanResult.scanned_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "scans": [s.to_dict() for s in pagination.items],
        "total": pagination.total,
        "page": page,
    })


@scanner_bp.route("/results/<int:scan_id>", methods=["GET"])
@login_required
def get_scan(scan_id):
    scan = ScanResult.query.get_or_404(scan_id)
    return jsonify(scan.to_dict())


@scanner_bp.route("/results/<int:scan_id>/push-to-soc", methods=["POST"])
@login_required
def push_to_soc(scan_id):
    """Inject scan findings as alerts into the SOC pipeline."""
    from models.alert import Alert
    from services.severity_scorer import compute_severity_score
    import requests as req

    scan = ScanResult.query.get_or_404(scan_id)
    if scan.pushed_to_soc:
        return jsonify({"error": "Already pushed"}), 400

    findings = json.loads(scan.findings) if scan.findings else []
    created = 0
    for finding in findings:
        sev_result = compute_severity_score(
            category="web_attack",
            intel_composite=0,
            target_host=scan.target_url,
            alert_frequency=1,
        )
        alert = Alert(
            raw_text=f"[SCANNER] {finding.get('title')} — {finding.get('description')} Evidence: {finding.get('evidence','N/A')}",
            source="vuln_scanner",
            source_ip=None,
            destination_ip=scan.target_url[:64],
            category="web_attack",
            severity=finding.get("severity", sev_result["severity"]),
            severity_score=sev_result["score"],
            status="open",
            tags="scanner,automated",
        )
        db.session.add(alert)
        created += 1

    scan.pushed_to_soc = True
    db.session.commit()

    socketio.emit("new_alert", {"source": "scanner", "count": created})
    return jsonify({"status": "pushed", "alerts_created": created})

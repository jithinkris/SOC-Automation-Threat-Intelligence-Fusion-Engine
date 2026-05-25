"""Incidents API."""
import json
import logging
from datetime import datetime
from flask import Blueprint, request, jsonify
from flask_login import login_required
from app import db
from models.incident import Incident
from models.alert import Alert
from services.report_generator import generate_report

logger = logging.getLogger(__name__)
incidents_bp = Blueprint("incidents", __name__)


@incidents_bp.route("", methods=["GET"])
@login_required
def list_incidents():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    status = request.args.get("status")

    q = Incident.query
    if status:
        q = q.filter(Incident.status == status)
    q = q.order_by(Incident.created_at.desc())
    pagination = q.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "incidents": [i.to_dict() for i in pagination.items],
        "total": pagination.total,
        "page": page,
        "pages": pagination.pages,
    })


@incidents_bp.route("/<int:inc_id>", methods=["GET"])
@login_required
def get_incident(inc_id):
    incident = Incident.query.get_or_404(inc_id)
    alerts = Alert.query.filter_by(incident_id=inc_id).order_by(Alert.timestamp).all()
    return jsonify({
        "incident": incident.to_dict(),
        "alerts": [a.to_dict() for a in alerts],
    })


@incidents_bp.route("/<int:inc_id>/report", methods=["GET"])
@login_required
def get_report(inc_id):
    incident = Incident.query.get_or_404(inc_id)
    alerts = Alert.query.filter_by(incident_id=inc_id).order_by(Alert.timestamp).all()

    if not incident.report_html:
        incident.report_html = generate_report(incident, alerts)
        db.session.commit()

    from flask import Response
    return Response(incident.report_html, mimetype="text/html")


@incidents_bp.route("/<int:inc_id>/regenerate-report", methods=["POST"])
@login_required
def regenerate_report(inc_id):
    incident = Incident.query.get_or_404(inc_id)
    alerts = Alert.query.filter_by(incident_id=inc_id).order_by(Alert.timestamp).all()
    incident.report_html = generate_report(incident, alerts)
    db.session.commit()
    return jsonify({"status": "regenerated"})


@incidents_bp.route("/<int:inc_id>/close", methods=["POST"])
@login_required
def close_incident(inc_id):
    incident = Incident.query.get_or_404(inc_id)
    incident.status = "closed"
    incident.closed_at = datetime.utcnow()
    db.session.commit()
    return jsonify({"status": "closed", "incident": incident.to_dict()})


@incidents_bp.route("/<int:inc_id>/assign", methods=["POST"])
@login_required
def assign_incident(inc_id):
    incident = Incident.query.get_or_404(inc_id)
    data = request.get_json(force=True) or {}
    incident.assigned_to = data.get("assigned_to", "")
    incident.status = "investigating"
    db.session.commit()
    return jsonify({"status": "assigned", "incident": incident.to_dict()})


@incidents_bp.route("/stats", methods=["GET"])
@login_required
def incident_stats():
    from sqlalchemy import func
    total = Incident.query.count()
    open_count = Incident.query.filter_by(status="open").count()
    critical = Incident.query.filter_by(severity="CRITICAL").count()
    by_status = dict(db.session.query(Incident.status, func.count(Incident.id)).group_by(Incident.status).all())
    by_severity = dict(db.session.query(Incident.severity, func.count(Incident.id)).group_by(Incident.severity).all())
    return jsonify({"total": total, "open": open_count, "critical": critical,
                    "by_status": by_status, "by_severity": by_severity})

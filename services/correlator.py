"""
Alert Correlation Engine
Groups related alerts by time window, source IP, category, and IOCs.
Auto-escalates correlated groups into Incidents.
"""
import json
import logging
import hashlib
from datetime import datetime, timedelta
from collections import defaultdict

logger = logging.getLogger(__name__)


def _group_key(alert) -> str:
    """Generate correlation group key from alert attributes."""
    parts = [
        alert.category or "unknown",
        alert.source_ip or "0.0.0.0",
    ]
    return ":".join(parts)


def correlate_alerts(app, window_minutes: int = 15, threshold: int = 3):
    """
    Main correlation pass:
    1. Load open alerts within the time window.
    2. Group them by (category, source_ip).
    3. Suppress duplicates within the group.
    4. Auto-create Incidents for groups meeting threshold.
    Returns dict with stats.
    """
    from app import db
    from models.alert import Alert
    from models.incident import Incident

    with app.app_context():
        cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
        recent_alerts = Alert.query.filter(
            Alert.timestamp >= cutoff,
            Alert.status == "open",
            Alert.suppressed == False
        ).order_by(Alert.timestamp.asc()).all()

        groups = defaultdict(list)
        for alert in recent_alerts:
            key = _group_key(alert)
            groups[key].append(alert)

        suppressed_count = 0
        incidents_created = 0
        correlated_count = 0

        for group_key, alerts in groups.items():
            if len(alerts) < 2:
                continue

            # Generate stable group ID
            group_id = hashlib.md5(group_key.encode()).hexdigest()[:12]
            correlated_count += len(alerts)

            # Suppress duplicates (same raw_text within window)
            seen_texts = set()
            for alert in alerts:
                text_sig = hashlib.md5(alert.raw_text.encode()).hexdigest()
                if text_sig in seen_texts:
                    alert.suppressed = True
                    suppressed_count += 1
                else:
                    seen_texts.add(text_sig)
                    alert.correlation_group = group_id

            # Check threshold for incident creation
            active_in_group = [a for a in alerts if not a.suppressed]
            if len(active_in_group) >= threshold:
                existing_incident = Incident.query.filter_by(
                    correlation_group=group_id, status="open"
                ).first()

                if not existing_incident:
                    category = active_in_group[0].category
                    src_ip = active_in_group[0].source_ip or "Unknown"
                    max_severity = _max_severity(active_in_group)

                    incident = Incident(
                        title=f"[AUTO] {category.replace('_', ' ').title()} — {len(active_in_group)} alerts from {src_ip}",
                        description=f"Automatically correlated {len(active_in_group)} alerts matching pattern: {group_key}",
                        severity=max_severity,
                        severity_score=max(a.severity_score for a in active_in_group),
                        category=category,
                        correlation_group=group_id,
                        alert_count=len(active_in_group),
                        auto_generated=True,
                        affected_assets=json.dumps(list(set(
                            [a.destination_ip for a in active_in_group if a.destination_ip]
                        ))),
                        ioc_summary=json.dumps(list(set(
                            [a.source_ip for a in active_in_group if a.source_ip]
                        ))),
                    )
                    db.session.add(incident)
                    db.session.flush()

                    for alert in active_in_group:
                        alert.incident_id = incident.id
                        alert.status = "escalated"

                    incidents_created += 1
                    logger.info(f"Auto-incident created: {incident.title}")

                    # Emit socket event
                    try:
                        from app import socketio
                        socketio.emit("new_incident", incident.to_dict())
                    except Exception:
                        pass
                else:
                    # Update existing incident
                    existing_incident.alert_count = len(active_in_group)
                    for alert in active_in_group:
                        alert.incident_id = existing_incident.id

        db.session.commit()

        return {
            "groups_found": len(groups),
            "correlated_alerts": correlated_count,
            "suppressed": suppressed_count,
            "incidents_created": incidents_created,
        }


def _max_severity(alerts) -> str:
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    max_idx = 0
    for a in alerts:
        try:
            idx = order.index(a.severity)
            max_idx = max(max_idx, idx)
        except ValueError:
            pass
    return order[max_idx]

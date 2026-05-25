from datetime import datetime
from app import db


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(256), nullable=False)
    description = db.Column(db.Text, nullable=True)
    severity = db.Column(db.String(16), nullable=False, default="MEDIUM")
    severity_score = db.Column(db.Float, default=0.0)
    status = db.Column(db.String(32), nullable=False, default="open")
    # open | investigating | contained | closed
    category = db.Column(db.String(64), nullable=True)
    affected_assets = db.Column(db.Text, nullable=True)   # JSON list
    ioc_summary = db.Column(db.Text, nullable=True)       # JSON list
    report_html = db.Column(db.Text, nullable=True)
    auto_generated = db.Column(db.Boolean, default=True)
    correlation_group = db.Column(db.String(128), nullable=True)
    alert_count = db.Column(db.Integer, default=0)
    assigned_to = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    closed_at = db.Column(db.DateTime, nullable=True)

    # Relationship
    alerts = db.relationship("Alert", backref="incident", lazy="dynamic",
                             foreign_keys="Alert.incident_id")

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "severity_score": round(self.severity_score, 2),
            "status": self.status,
            "category": self.category,
            "affected_assets": json.loads(self.affected_assets) if self.affected_assets else [],
            "ioc_summary": json.loads(self.ioc_summary) if self.ioc_summary else [],
            "auto_generated": self.auto_generated,
            "correlation_group": self.correlation_group,
            "alert_count": self.alert_count,
            "assigned_to": self.assigned_to,
            "created_at": self.created_at.isoformat() + "Z",
            "updated_at": self.updated_at.isoformat() + "Z" if self.updated_at else None,
            "closed_at": self.closed_at.isoformat() + "Z" if self.closed_at else None,
        }

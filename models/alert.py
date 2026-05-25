from datetime import datetime
from app import db


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    raw_text = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(128), nullable=False, default="manual")
    source_ip = db.Column(db.String(64), nullable=True)
    destination_ip = db.Column(db.String(64), nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    category = db.Column(db.String(64), nullable=False, default="unknown")
    severity = db.Column(db.String(16), nullable=False, default="INFO")
    severity_score = db.Column(db.Float, default=0.0)
    status = db.Column(db.String(32), nullable=False, default="open")
    # open | acknowledged | escalated | dismissed | closed
    tags = db.Column(db.Text, nullable=True)           # comma-separated
    ioc_values = db.Column(db.Text, nullable=True)     # JSON list
    nlp_entities = db.Column(db.Text, nullable=True)   # JSON dict
    nlp_confidence = db.Column(db.Float, default=0.0)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=True)
    correlation_group = db.Column(db.String(128), nullable=True)
    suppressed = db.Column(db.Boolean, default=False)
    enriched = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "raw_text": self.raw_text,
            "source": self.source,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "category": self.category,
            "severity": self.severity,
            "severity_score": round(self.severity_score, 2),
            "status": self.status,
            "tags": self.tags.split(",") if self.tags else [],
            "ioc_values": json.loads(self.ioc_values) if self.ioc_values else [],
            "nlp_entities": json.loads(self.nlp_entities) if self.nlp_entities else {},
            "nlp_confidence": round(self.nlp_confidence, 3),
            "incident_id": self.incident_id,
            "correlation_group": self.correlation_group,
            "suppressed": self.suppressed,
            "enriched": self.enriched,
            "timestamp": self.timestamp.isoformat() + "Z",
            "updated_at": self.updated_at.isoformat() + "Z" if self.updated_at else None,
        }

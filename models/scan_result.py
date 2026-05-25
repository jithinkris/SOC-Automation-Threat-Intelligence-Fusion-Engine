from datetime import datetime
from app import db


class ScanResult(db.Model):
    __tablename__ = "scan_results"

    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(512), nullable=False)
    status = db.Column(db.String(32), default="pending")
    # pending | running | completed | failed
    findings = db.Column(db.Text, nullable=True)          # JSON list of findings
    finding_count = db.Column(db.Integer, default=0)
    critical_count = db.Column(db.Integer, default=0)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)
    info_count = db.Column(db.Integer, default=0)
    overall_risk = db.Column(db.String(16), default="INFO")
    headers_checked = db.Column(db.Boolean, default=False)
    pushed_to_soc = db.Column(db.Boolean, default=False)
    scan_duration_seconds = db.Column(db.Float, default=0.0)
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "target_url": self.target_url,
            "status": self.status,
            "findings": json.loads(self.findings) if self.findings else [],
            "finding_count": self.finding_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "overall_risk": self.overall_risk,
            "pushed_to_soc": self.pushed_to_soc,
            "scan_duration_seconds": round(self.scan_duration_seconds, 2),
            "scanned_at": self.scanned_at.isoformat() + "Z",
            "completed_at": self.completed_at.isoformat() + "Z" if self.completed_at else None,
        }

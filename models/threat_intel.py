from datetime import datetime
from app import db


class ThreatIntel(db.Model):
    __tablename__ = "threat_intel"

    id = db.Column(db.Integer, primary_key=True)
    ioc_type = db.Column(db.String(32), nullable=False)   # ip | domain | hash | url
    ioc_value = db.Column(db.String(512), nullable=False, index=True)
    source = db.Column(db.String(64), nullable=False)     # abuseipdb | virustotal | otx | manual
    abuse_score = db.Column(db.Float, default=0.0)
    vt_detections = db.Column(db.Integer, default=0)
    vt_total = db.Column(db.Integer, default=0)
    otx_pulses = db.Column(db.Integer, default=0)
    country = db.Column(db.String(64), nullable=True)
    isp = db.Column(db.String(128), nullable=True)
    tags = db.Column(db.Text, nullable=True)              # JSON list
    malware_families = db.Column(db.Text, nullable=True)  # JSON list
    threat_types = db.Column(db.Text, nullable=True)      # JSON list
    raw_data = db.Column(db.Text, nullable=True)          # JSON full response
    composite_score = db.Column(db.Float, default=0.0)   # 0-100
    is_malicious = db.Column(db.Boolean, default=False)
    first_seen = db.Column(db.DateTime, nullable=True)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "ioc_type": self.ioc_type,
            "ioc_value": self.ioc_value,
            "source": self.source,
            "abuse_score": self.abuse_score,
            "vt_detections": self.vt_detections,
            "vt_total": self.vt_total,
            "vt_ratio": f"{self.vt_detections}/{self.vt_total}" if self.vt_total else "N/A",
            "otx_pulses": self.otx_pulses,
            "country": self.country,
            "isp": self.isp,
            "tags": json.loads(self.tags) if self.tags else [],
            "malware_families": json.loads(self.malware_families) if self.malware_families else [],
            "threat_types": json.loads(self.threat_types) if self.threat_types else [],
            "composite_score": round(self.composite_score, 2),
            "is_malicious": self.is_malicious,
            "first_seen": self.first_seen.isoformat() + "Z" if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() + "Z" if self.last_seen else None,
            "created_at": self.created_at.isoformat() + "Z",
        }

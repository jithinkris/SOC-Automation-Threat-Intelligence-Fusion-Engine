import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Flask
    SECRET_KEY = os.getenv("SECRET_KEY", "soc-engine-super-secret-key-2024")
    DEBUG = os.getenv("DEBUG", "true").lower() == "true"

    # Database
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'soc_engine.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Threat Intelligence API Keys (set in .env or leave blank for demo mode)
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    OTX_API_KEY = os.getenv("OTX_API_KEY", "")

    # Demo Mode — uses simulated responses when API keys are absent
    DEMO_MODE = not any([
        os.getenv("ABUSEIPDB_API_KEY"),
        os.getenv("VIRUSTOTAL_API_KEY"),
        os.getenv("OTX_API_KEY"),
    ])

    # Scheduler
    INTEL_POLL_INTERVAL_MINUTES = int(os.getenv("INTEL_POLL_INTERVAL_MINUTES", "15"))

    # Correlation Engine
    CORRELATION_WINDOW_MINUTES = int(os.getenv("CORRELATION_WINDOW_MINUTES", "15"))
    CORRELATION_THRESHOLD = int(os.getenv("CORRELATION_THRESHOLD", "3"))

    # Severity Thresholds
    SEVERITY_CRITICAL_THRESHOLD = 80
    SEVERITY_HIGH_THRESHOLD = 60
    SEVERITY_MEDIUM_THRESHOLD = 40
    SEVERITY_LOW_THRESHOLD = 20

    # NLP
    SPACY_MODEL = "en_core_web_sm"

    # Alert categories
    ALERT_CATEGORIES = [
        "brute_force",
        "phishing",
        "malware",
        "data_exfil",
        "recon",
        "lateral_movement",
        "dos",
        "web_attack",
        "ransomware",
        "unknown",
    ]

    # Severity levels
    SEVERITY_LEVELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

    # SocketIO
    SOCKETIO_ASYNC_MODE = "eventlet"

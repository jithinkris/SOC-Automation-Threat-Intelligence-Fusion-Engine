from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO
from flask_login import LoginManager
from config import Config

db = SQLAlchemy()
socketio = SocketIO()
login_manager = LoginManager()


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Extensions
    db.init_app(app)
    socketio.init_app(app, async_mode=config_class.SOCKETIO_ASYNC_MODE, cors_allowed_origins="*")
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    # Register blueprints
    from api.alerts import alerts_bp
    from api.incidents import incidents_bp
    from api.intel import intel_bp
    from api.scanner import scanner_bp
    from routes.views import views_bp
    from routes.auth import auth_bp

    app.register_blueprint(alerts_bp, url_prefix="/api/alerts")
    app.register_blueprint(incidents_bp, url_prefix="/api/incidents")
    app.register_blueprint(intel_bp, url_prefix="/api/intel")
    app.register_blueprint(scanner_bp, url_prefix="/api/scanner")
    app.register_blueprint(views_bp)
    app.register_blueprint(auth_bp)

    # Create DB tables
    with app.app_context():
        db.create_all()
        _init_admin_user()

    # Start background scheduler
    from services.scheduler import start_scheduler
    start_scheduler(app)

    return app


def _init_admin_user():
    """Create default admin user if none exists."""
    from models.user import User
    from werkzeug.security import generate_password_hash
    if not User.query.filter_by(username="admin").first():
        admin = User(
            username="admin",
            password_hash=generate_password_hash("admin123"),
            role="manager",
            email="admin@soc.local"
        )
        db.session.add(admin)
        analyst = User(
            username="analyst",
            password_hash=generate_password_hash("analyst123"),
            role="analyst",
            email="analyst@soc.local"
        )
        db.session.add(analyst)
        db.session.commit()

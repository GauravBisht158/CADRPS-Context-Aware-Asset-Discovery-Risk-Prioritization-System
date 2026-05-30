"""
Context-Aware Asset Discovery & Risk Prioritization System (CADRPS)
Flask application factory.
"""
from flask import Flask
from flask_cors import CORS

from config import config_map
from app.extensions import db, ma
from app.routes.assets import assets_bp
from app.routes.scan import scan_bp
from app.routes.findings import findings_bp
from app.routes.recommendations import recommendations_bp
from app.routes.dashboard import dashboard_bp


def create_app(config_name: str = "development") -> Flask:
    """Application factory."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_map.get(config_name, config_map["development"]))

    # Extensions
    CORS(app)
    db.init_app(app)
    ma.init_app(app)

    # Blueprints
    app.register_blueprint(assets_bp, url_prefix="/api/assets")
    app.register_blueprint(scan_bp, url_prefix="/api/scan")
    app.register_blueprint(findings_bp, url_prefix="/api/findings")
    app.register_blueprint(recommendations_bp, url_prefix="/api/recommendations")
    app.register_blueprint(dashboard_bp, url_prefix="/api/dashboard")

    # Create tables
    with app.app_context():
        from app import models  # noqa: F401
        db.create_all()

    @app.route("/api/health")
    def health():
        return {"status": "healthy", "service": "CADRPS"}

    return app

"""Database models for CADRPS."""
import datetime
from app.extensions import db


class Asset(db.Model):
    """Represents a network asset (server, endpoint, etc.)."""
    __tablename__ = "assets"

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), nullable=False, unique=True)
    hostname = db.Column(db.String(255), default="")
    asset_type = db.Column(
        db.String(50), default="unknown",
        comment="web_server | db_server | endpoint | firewall | router | unknown"
    )
    owner = db.Column(db.String(120), default="unassigned")
    criticality = db.Column(
        db.String(20), default="medium",
        comment="low | medium | high | critical"
    )
    environment = db.Column(
        db.String(30), default="production",
        comment="production | staging | development | lab"
    )
    os_info = db.Column(db.String(255), default="")
    risk_score = db.Column(db.Float, default=0.0)
    risk_level = db.Column(db.String(20), default="LOW")
    last_scanned = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, default=datetime.datetime.utcnow,
        onupdate=datetime.datetime.utcnow,
    )

    # Relationships
    findings = db.relationship("Finding", backref="asset", lazy=True, cascade="all, delete-orphan")
    open_ports = db.relationship("Port", backref="asset", lazy=True, cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Asset {self.ip} ({self.asset_type})>"


class Port(db.Model):
    """Open port discovered on an asset."""
    __tablename__ = "ports"

    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"), nullable=False)
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), default="tcp")
    service = db.Column(db.String(100), default="unknown")
    version = db.Column(db.String(200), default="")
    state = db.Column(db.String(20), default="open")

    def __repr__(self):
        return f"<Port {self.port_number}/{self.protocol} on asset {self.asset_id}>"


class Finding(db.Model):
    """Vulnerability or misconfiguration finding."""
    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, default="")
    category = db.Column(
        db.String(50), default="misconfiguration",
        comment="vulnerability | misconfiguration | exposure"
    )
    severity = db.Column(
        db.String(20), default="medium",
        comment="info | low | medium | high | critical"
    )
    cvss_score = db.Column(db.Float, default=0.0)
    evidence = db.Column(db.Text, default="")
    status = db.Column(
        db.String(20), default="open",
        comment="open | resolved | accepted"
    )
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    def __repr__(self):
        return f"<Finding {self.title} [{self.severity}]>"


class Recommendation(db.Model):
    """Configuration recommendation rules."""
    __tablename__ = "recommendations"

    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.String(30), unique=True, nullable=False)
    asset_type = db.Column(db.String(50), nullable=False)
    finding_pattern = db.Column(
        db.String(255), nullable=False,
        comment="Pattern to match against finding titles"
    )
    action = db.Column(db.Text, nullable=False)
    priority = db.Column(
        db.String(20), default="medium",
        comment="low | medium | high | critical"
    )
    category = db.Column(db.String(50), default="general")
    details = db.Column(db.Text, default="")

    def __repr__(self):
        return f"<Recommendation {self.rule_id}>"


class ScanJob(db.Model):
    """Tracks network scan jobs."""
    __tablename__ = "scan_jobs"

    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(255), nullable=False)
    scan_type = db.Column(db.String(30), default="basic")
    status = db.Column(
        db.String(20), default="pending",
        comment="pending | running | completed | failed"
    )
    assets_found = db.Column(db.Integer, default=0)
    findings_count = db.Column(db.Integer, default=0)
    error_message = db.Column(db.Text, default="")
    started_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self):
        return f"<ScanJob {self.target} [{self.status}]>"

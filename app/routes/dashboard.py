"""
Dashboard routes — aggregated stats and prioritized views.
"""
from flask import Blueprint, jsonify
from sqlalchemy import func
from app.extensions import db
from app.models import Asset, Finding, ScanJob
from app.schemas import assets_summary_schema

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/summary", methods=["GET"])
def dashboard_summary():
    """Aggregated dashboard data for the UI."""
    total_assets = Asset.query.count()
    total_findings = Finding.query.filter_by(status="open").count()

    # Risk distribution
    risk_dist = (
        db.session.query(Asset.risk_level, func.count(Asset.id))
        .group_by(Asset.risk_level)
        .all()
    )
    risk_distribution = {level: count for level, count in risk_dist}

    # Severity distribution of open findings
    sev_dist = (
        db.session.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.status == "open")
        .group_by(Finding.severity)
        .all()
    )
    severity_distribution = {sev: count for sev, count in sev_dist}

    # Top 10 riskiest assets
    top_risky = Asset.query.order_by(Asset.risk_score.desc()).limit(10).all()

    # Recent scans
    recent_scans = ScanJob.query.order_by(ScanJob.started_at.desc()).limit(5).all()
    scans_data = [
        {
            "id": s.id,
            "target": s.target,
            "status": s.status,
            "assets_found": s.assets_found,
            "findings_count": s.findings_count,
            "started_at": s.started_at.isoformat() if s.started_at else None,
        }
        for s in recent_scans
    ]

    # Asset type breakdown
    type_dist = (
        db.session.query(Asset.asset_type, func.count(Asset.id))
        .group_by(Asset.asset_type)
        .all()
    )
    asset_type_distribution = {t: c for t, c in type_dist}

    # Average risk score
    avg_risk = db.session.query(func.avg(Asset.risk_score)).scalar() or 0.0

    return jsonify({
        "total_assets": total_assets,
        "total_open_findings": total_findings,
        "average_risk_score": round(float(avg_risk), 1),
        "risk_distribution": risk_distribution,
        "severity_distribution": severity_distribution,
        "asset_type_distribution": asset_type_distribution,
        "top_risky_assets": assets_summary_schema.dump(top_risky),
        "recent_scans": scans_data,
    })


@dashboard_bp.route("/critical-alerts", methods=["GET"])
def critical_alerts():
    """
    Prioritized alert view — shows only HIGH and CRITICAL findings
    with their associated asset context.
    """
    critical_findings = (
        Finding.query
        .filter(Finding.status == "open")
        .filter(Finding.severity.in_(["high", "critical"]))
        .order_by(Finding.cvss_score.desc())
        .limit(50)
        .all()
    )

    alerts = []
    for f in critical_findings:
        asset = Asset.query.get(f.asset_id)
        alerts.append({
            "finding_id": f.id,
            "title": f.title,
            "severity": f.severity,
            "cvss_score": f.cvss_score,
            "description": f.description,
            "asset_ip": asset.ip if asset else "unknown",
            "asset_type": asset.asset_type if asset else "unknown",
            "asset_criticality": asset.criticality if asset else "unknown",
            "asset_risk_score": asset.risk_score if asset else 0,
            "asset_risk_level": asset.risk_level if asset else "LOW",
        })

    return jsonify({
        "total_critical_alerts": len(alerts),
        "alerts": alerts,
    })

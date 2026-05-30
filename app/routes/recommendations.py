"""
Recommendations routes — get config recommendations for assets.
"""
from flask import Blueprint, request, jsonify
from app.models import Asset
from app.services.recommendation_engine import generate_recommendations, RECOMMENDATION_RULES

recommendations_bp = Blueprint("recommendations", __name__)


@recommendations_bp.route("/asset/<int:asset_id>", methods=["GET"])
def get_asset_recommendations(asset_id: int):
    """Get prioritized recommendations for a specific asset."""
    asset = Asset.query.get_or_404(asset_id)

    open_ports = [p.port_number for p in asset.open_ports]
    finding_titles = [f.title for f in asset.findings if f.status == "open"]
    recs = generate_recommendations(open_ports, asset.asset_type, finding_titles)

    return jsonify({
        "asset_id": asset.id,
        "asset_ip": asset.ip,
        "asset_type": asset.asset_type,
        "total_recommendations": len(recs),
        "recommendations": recs,
    })


@recommendations_bp.route("/bulk", methods=["GET"])
def bulk_recommendations():
    """Get recommendations for all assets, sorted by priority."""
    assets = Asset.query.all()
    all_recs = []

    for asset in assets:
        open_ports = [p.port_number for p in asset.open_ports]
        finding_titles = [f.title for f in asset.findings if f.status == "open"]
        recs = generate_recommendations(open_ports, asset.asset_type, finding_titles)
        for rec in recs:
            rec["asset_id"] = asset.id
            rec["asset_ip"] = asset.ip
            rec["risk_score"] = asset.risk_score
            rec["risk_level"] = asset.risk_level
        all_recs.extend(recs)

    # Sort by risk score descending, then priority
    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_recs.sort(key=lambda r: (-r.get("risk_score", 0), priority_order.get(r["priority"], 99)))

    return jsonify({
        "total": len(all_recs),
        "recommendations": all_recs,
    })


@recommendations_bp.route("/rules", methods=["GET"])
def list_rules():
    """List all available recommendation rules."""
    rules = []
    for r in RECOMMENDATION_RULES:
        rules.append({
            "rule_id": r["rule_id"],
            "match_port": r["match_port"],
            "match_keyword": r["match_keyword"],
            "asset_types": r["asset_types"],
            "action": r["action"],
            "priority": r["priority"],
            "category": r["category"],
        })
    return jsonify({"total": len(rules), "rules": rules})

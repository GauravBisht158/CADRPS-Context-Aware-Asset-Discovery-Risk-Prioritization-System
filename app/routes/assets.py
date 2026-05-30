"""
Asset CRUD routes.
"""
from flask import Blueprint, request, jsonify
from app.extensions import db
from app.models import Asset
from app.schemas import asset_schema, assets_summary_schema, asset_summary_schema
from app.services.risk_engine import calculate_asset_risk
from app.services.recommendation_engine import generate_recommendations

assets_bp = Blueprint("assets", __name__)


@assets_bp.route("", methods=["GET"])
def list_assets():
    """List all assets (summary view — no nested relations)."""
    assets = Asset.query.order_by(Asset.risk_score.desc()).all()
    return jsonify(assets_summary_schema.dump(assets))


@assets_bp.route("/<int:asset_id>", methods=["GET"])
def get_asset(asset_id: int):
    """Get full asset details including ports and findings."""
    asset = Asset.query.get_or_404(asset_id)

    # Also compute live recommendations
    open_port_numbers = [p.port_number for p in asset.open_ports]
    finding_titles = [f.title for f in asset.findings]
    recs = generate_recommendations(open_port_numbers, asset.asset_type, finding_titles)

    data = asset_schema.dump(asset)
    data["recommendations"] = recs
    return jsonify(data)


@assets_bp.route("", methods=["POST"])
def create_asset():
    """Manually add an asset."""
    body = request.get_json() or {}

    if not body.get("ip"):
        return jsonify({"error": "ip is required"}), 400

    # Check for duplicate IP
    existing = Asset.query.filter_by(ip=body["ip"]).first()
    if existing:
        return jsonify({"error": f"Asset with IP {body['ip']} already exists", "asset_id": existing.id}), 409

    asset = Asset(
        ip=body["ip"],
        hostname=body.get("hostname", ""),
        asset_type=body.get("asset_type", "unknown"),
        owner=body.get("owner", "unassigned"),
        criticality=body.get("criticality", "medium"),
        environment=body.get("environment", "production"),
        os_info=body.get("os_info", ""),
    )
    db.session.add(asset)
    db.session.commit()

    return jsonify(asset_summary_schema.dump(asset)), 201


@assets_bp.route("/<int:asset_id>", methods=["PUT"])
def update_asset(asset_id: int):
    """Update asset context (type, owner, criticality, environment)."""
    asset = Asset.query.get_or_404(asset_id)
    body = request.get_json() or {}

    updatable_fields = ["hostname", "asset_type", "owner", "criticality", "environment", "os_info"]
    for field in updatable_fields:
        if field in body:
            setattr(asset, field, body[field])

    # Recalculate risk score with new context
    finding_severities = [f.severity for f in asset.findings]
    if finding_severities:
        score, level = calculate_asset_risk(
            finding_severities, asset.criticality, asset.environment, asset.asset_type
        )
        asset.risk_score = score
        asset.risk_level = level

    db.session.commit()
    return jsonify(asset_summary_schema.dump(asset))


@assets_bp.route("/<int:asset_id>", methods=["DELETE"])
def delete_asset(asset_id: int):
    """Delete an asset and its related ports/findings."""
    asset = Asset.query.get_or_404(asset_id)
    db.session.delete(asset)
    db.session.commit()
    return jsonify({"message": f"Asset {asset_id} deleted"}), 200


@assets_bp.route("/<int:asset_id>/recalculate", methods=["POST"])
def recalculate_risk(asset_id: int):
    """Force recalculate risk score for an asset."""
    asset = Asset.query.get_or_404(asset_id)
    finding_severities = [f.severity for f in asset.findings]
    score, level = calculate_asset_risk(
        finding_severities, asset.criticality, asset.environment, asset.asset_type
    )
    asset.risk_score = score
    asset.risk_level = level
    db.session.commit()

    return jsonify({
        "asset_id": asset.id,
        "risk_score": asset.risk_score,
        "risk_level": asset.risk_level,
    })

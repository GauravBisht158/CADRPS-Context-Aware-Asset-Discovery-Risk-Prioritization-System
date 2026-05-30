"""
Findings routes — view, filter, and manage security findings.
"""
from flask import Blueprint, request, jsonify
from app.extensions import db
from app.models import Finding, Asset
from app.schemas import findings_schema, finding_schema
from app.services.risk_engine import calculate_asset_risk

findings_bp = Blueprint("findings", __name__)


@findings_bp.route("", methods=["GET"])
def list_findings():
    """
    List findings with optional filters.

    Query params:
        severity  — filter by severity (info|low|medium|high|critical)
        status    — filter by status (open|resolved|accepted)
        asset_id  — filter by asset
        limit     — max results (default 100)
    """
    query = Finding.query

    severity = request.args.get("severity")
    if severity:
        query = query.filter(Finding.severity == severity.lower())

    status = request.args.get("status")
    if status:
        query = query.filter(Finding.status == status.lower())

    asset_id = request.args.get("asset_id")
    if asset_id:
        query = query.filter(Finding.asset_id == int(asset_id))

    limit = request.args.get("limit", 100, type=int)
    findings = query.order_by(Finding.cvss_score.desc()).limit(limit).all()
    return jsonify(findings_schema.dump(findings))


@findings_bp.route("/<int:finding_id>", methods=["GET"])
def get_finding(finding_id: int):
    """Get a single finding."""
    finding = Finding.query.get_or_404(finding_id)
    return jsonify(finding_schema.dump(finding))


@findings_bp.route("/<int:finding_id>/status", methods=["PATCH"])
def update_finding_status(finding_id: int):
    """
    Update finding status.

    Body JSON:
        {"status": "resolved"}   // open | resolved | accepted
    """
    finding = Finding.query.get_or_404(finding_id)
    body = request.get_json() or {}
    new_status = body.get("status", "").lower()

    if new_status not in ("open", "resolved", "accepted"):
        return jsonify({"error": "status must be one of: open, resolved, accepted"}), 400

    finding.status = new_status
    db.session.commit()

    # Recalculate parent asset risk (only open findings count)
    asset = Asset.query.get(finding.asset_id)
    if asset:
        open_findings = Finding.query.filter_by(asset_id=asset.id, status="open").all()
        severities = [f.severity for f in open_findings]
        score, level = calculate_asset_risk(severities, asset.criticality, asset.environment, asset.asset_type)
        asset.risk_score = score
        asset.risk_level = level
        db.session.commit()

    return jsonify(finding_schema.dump(finding))


@findings_bp.route("/<int:finding_id>", methods=["DELETE"])
def delete_finding(finding_id: int):
    """Delete a finding."""
    finding = Finding.query.get_or_404(finding_id)
    asset_id = finding.asset_id
    db.session.delete(finding)
    db.session.commit()

    # Recalculate risk
    asset = Asset.query.get(asset_id)
    if asset:
        open_findings = Finding.query.filter_by(asset_id=asset.id, status="open").all()
        severities = [f.severity for f in open_findings]
        score, level = calculate_asset_risk(severities, asset.criticality, asset.environment, asset.asset_type)
        asset.risk_score = score
        asset.risk_level = level
        db.session.commit()

    return jsonify({"message": f"Finding {finding_id} deleted"})

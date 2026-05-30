"""
Network scan routes — trigger scans and process results.
"""
import datetime
from flask import Blueprint, request, jsonify
from app.extensions import db
from app.models import Asset, Port, Finding, ScanJob
from app.services.scanner import run_nmap_scan, identify_risky_ports, RISKY_PORTS
from app.services.risk_engine import calculate_asset_risk, severity_for_port, cvss_for_severity
from app.services.recommendation_engine import generate_recommendations
from app.schemas import scan_job_schema, scan_jobs_schema

scan_bp = Blueprint("scan", __name__)


@scan_bp.route("", methods=["POST"])
def start_scan():
    """
    Start a network scan.

    Body JSON:
        {
            "target": "192.168.1.0/24",   // required
            "scan_type": "basic"            // basic | full | quick (default: basic)
        }
    """
    body = request.get_json() or {}
    target = body.get("target")
    if not target:
        return jsonify({"error": "target is required (IP, hostname, or CIDR)"}), 400

    scan_type = body.get("scan_type", "basic")

    # Create scan job record
    job = ScanJob(target=target, scan_type=scan_type, status="running")
    db.session.add(job)
    db.session.commit()

    try:
        result = run_nmap_scan(target, scan_type)
        assets_created = 0
        total_findings = 0

        for host_data in result.get("hosts", []):
            asset = _upsert_asset(host_data)
            assets_created += 1

            # Process ports & generate findings
            findings_count = _process_host_findings(asset, host_data)
            total_findings += findings_count

        job.status = "completed"
        job.assets_found = assets_created
        job.findings_count = total_findings
        job.completed_at = datetime.datetime.utcnow()
        db.session.commit()

        return jsonify({
            "job": scan_job_schema.dump(job),
            "summary": {
                "hosts_discovered": len(result.get("hosts", [])),
                "assets_created_or_updated": assets_created,
                "findings_generated": total_findings,
                "scan_info": result.get("scan_info", {}),
                "elapsed_seconds": result.get("elapsed", "0"),
            },
        }), 200

    except Exception as exc:
        job.status = "failed"
        job.error_message = str(exc)
        job.completed_at = datetime.datetime.utcnow()
        db.session.commit()
        return jsonify({"error": str(exc), "job": scan_job_schema.dump(job)}), 500


@scan_bp.route("/jobs", methods=["GET"])
def list_scan_jobs():
    """List all scan jobs."""
    jobs = ScanJob.query.order_by(ScanJob.started_at.desc()).all()
    return jsonify(scan_jobs_schema.dump(jobs))


@scan_bp.route("/jobs/<int:job_id>", methods=["GET"])
def get_scan_job(job_id: int):
    """Get a specific scan job."""
    job = ScanJob.query.get_or_404(job_id)
    return jsonify(scan_job_schema.dump(job))


# ── Helpers ────────────────────────────────────────────────────────────────────

def _upsert_asset(host_data: dict) -> Asset:
    """Create or update an asset from scan data."""
    ip = host_data["ip"]
    asset = Asset.query.filter_by(ip=ip).first()

    if asset is None:
        asset = Asset(ip=ip)
        db.session.add(asset)

    asset.hostname = host_data.get("hostname", "") or asset.hostname
    asset.os_info = host_data.get("os", "") or asset.os_info
    asset.last_scanned = datetime.datetime.utcnow()

    # Auto-detect asset type from services
    if asset.asset_type in ("unknown", ""):
        asset.asset_type = _infer_asset_type(host_data.get("ports", []))

    # Upsert ports
    Port.query.filter_by(asset_id=asset.id).delete() if asset.id else None
    db.session.flush()  # ensure asset.id is available

    for p in host_data.get("ports", []):
        port = Port(
            asset_id=asset.id,
            port_number=p["port"],
            protocol=p.get("protocol", "tcp"),
            service=p.get("service", "unknown"),
            version=p.get("version", ""),
            state=p.get("state", "open"),
        )
        db.session.add(port)

    db.session.flush()
    return asset


def _process_host_findings(asset: Asset, host_data: dict) -> int:
    """Generate findings from scan data and compute risk score."""
    risky = identify_risky_ports(host_data.get("ports", []))
    count = 0

    for rp in risky:
        port_num = rp["port"]
        sev = severity_for_port(port_num)
        title = f"Risky port open: {port_num}/{rp['protocol']} ({rp['service']})"

        # Avoid duplicate findings
        existing = Finding.query.filter_by(asset_id=asset.id, title=title).first()
        if not existing:
            finding = Finding(
                asset_id=asset.id,
                title=title,
                description=rp.get("risk_reason", ""),
                category="exposure",
                severity=sev,
                cvss_score=cvss_for_severity(sev),
                evidence=f"Port {port_num} ({rp['service']}) is open — {rp.get('risk_reason', '')}",
            )
            db.session.add(finding)
            count += 1

    db.session.flush()

    # Recalculate risk score
    finding_severities = [f.severity for f in asset.findings]
    score, level = calculate_asset_risk(
        finding_severities, asset.criticality, asset.environment, asset.asset_type
    )
    asset.risk_score = score
    asset.risk_level = level

    return count


def _infer_asset_type(ports: list) -> str:
    """Heuristic: infer asset type from open ports."""
    port_numbers = {p["port"] for p in ports}
    services = {p.get("service", "").lower() for p in ports}

    db_ports = {3306, 5432, 1433, 1521, 27017, 6379}
    web_ports = {80, 443, 8080, 8443}

    if port_numbers & db_ports:
        return "db_server"
    if port_numbers & web_ports:
        return "web_server"
    if 3389 in port_numbers or "ms-wbt-server" in services:
        return "endpoint"
    if 23 in port_numbers and len(port_numbers) <= 3:
        return "router"
    return "unknown"

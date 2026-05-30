"""
Seed the database with demo assets and run a simulated scan.
Usage:  python seed_data.py
"""
import sys
import os

# Fix Windows console encoding for Unicode output
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import requests

BASE = "http://127.0.0.1:5000/api"


def seed():
    print("\n[*] Seeding CADRPS database...\n")

    # 1) Check health
    try:
        r = requests.get(f"{BASE}/health", timeout=3)
        print(f"[OK] Server healthy: {r.json()}")
    except requests.ConnectionError:
        print("[ERROR] Server not running! Start it first:  python run.py")
        return

    # 2) Add manual assets with context
    assets = [
        {
            "ip": "192.168.1.10",
            "hostname": "web-prod-01",
            "asset_type": "web_server",
            "owner": "DevOps Team",
            "criticality": "high",
            "environment": "production",
        },
        {
            "ip": "192.168.1.20",
            "hostname": "db-prod-01",
            "asset_type": "db_server",
            "owner": "DBA Team",
            "criticality": "critical",
            "environment": "production",
        },
        {
            "ip": "192.168.1.30",
            "hostname": "dev-workstation",
            "asset_type": "endpoint",
            "owner": "John Doe",
            "criticality": "low",
            "environment": "development",
        },
        {
            "ip": "192.168.1.40",
            "hostname": "firewall-edge",
            "asset_type": "firewall",
            "owner": "Network Team",
            "criticality": "critical",
            "environment": "production",
        },
        {
            "ip": "192.168.1.50",
            "hostname": "staging-api",
            "asset_type": "web_server",
            "owner": "QA Team",
            "criticality": "medium",
            "environment": "staging",
        },
    ]

    for asset in assets:
        r = requests.post(f"{BASE}/assets", json=asset)
        status = "[CREATED]" if r.status_code == 201 else f"[{r.status_code}]"
        print(f"  {status}  {asset['ip']}  ({asset['hostname']})")

    # 3) Run a simulated scan (will use simulation since Nmap likely not available)
    print("\n[SCAN] Running simulated network scan on 192.168.1.0/28...")
    r = requests.post(f"{BASE}/scan", json={
        "target": "192.168.1.0/28",
        "scan_type": "basic",
    })
    if r.status_code == 200:
        data = r.json()
        summary = data.get("summary", {})
        print(f"  [OK] Scan complete!")
        print(f"     Hosts discovered    : {summary.get('hosts_discovered', 0)}")
        print(f"     Assets created      : {summary.get('assets_created_or_updated', 0)}")
        print(f"     Findings generated  : {summary.get('findings_generated', 0)}")
    else:
        print(f"  [WARN] Scan response: {r.status_code} - {r.text[:200]}")

    # 4) Show dashboard
    print("\n[DASHBOARD] Summary:")
    r = requests.get(f"{BASE}/dashboard/summary")
    if r.status_code == 200:
        d = r.json()
        print(f"     Total assets         : {d['total_assets']}")
        print(f"     Open findings        : {d['total_open_findings']}")
        print(f"     Average risk score   : {d['average_risk_score']}")
        print(f"     Risk distribution    : {d['risk_distribution']}")
        print(f"     Severity distribution: {d['severity_distribution']}")

    # 5) Show critical alerts
    print("\n[ALERTS] Critical Alerts:")
    r = requests.get(f"{BASE}/dashboard/critical-alerts")
    if r.status_code == 200:
        alerts = r.json()
        print(f"     Total: {alerts['total_critical_alerts']}")
        for a in alerts["alerts"][:5]:
            print(f"     [!] [{a['severity'].upper()}] {a['title']}")
            print(f"         Asset: {a['asset_ip']} ({a['asset_type']}) - Risk: {a['asset_risk_score']}")

    # 6) Show recommendations for first asset
    print("\n[RECOMMENDATIONS] First asset:")
    r = requests.get(f"{BASE}/recommendations/asset/1")
    if r.status_code == 200:
        data = r.json()
        print(f"     Asset: {data['asset_ip']} ({data['asset_type']})")
        for rec in data["recommendations"][:5]:
            print(f"     [{rec['priority'].upper()}] {rec['action']}")

    print("\n[DONE] Seeding complete! Visit http://127.0.0.1:5000/api/dashboard/summary\n")


if __name__ == "__main__":
    seed()

"""
Configuration Recommendation Engine  (USP)
===========================================

Generates actionable, prioritized security recommendations
based on asset type, open ports, and detected findings.
"""
from typing import List, Dict, Any

# ── Rule database ──────────────────────────────────────────────────────────────
# Each rule matches a (port OR finding keyword) and an asset_type context.
# If asset_type is "*", the rule applies to all asset types.

RECOMMENDATION_RULES: List[Dict[str, Any]] = [
    # ── FTP ────────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-FTP-001",
        "match_port": 21,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Disable FTP and switch to SFTP or SCP for secure file transfer.",
        "priority": "high",
        "category": "network",
        "details": "FTP transmits credentials and data in cleartext. Replace with SFTP (port 22) or use FTPS with TLS.",
    },
    # ── Telnet ─────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-TELNET-001",
        "match_port": 23,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Disable Telnet immediately and use SSH for remote access.",
        "priority": "critical",
        "category": "network",
        "details": "Telnet sends all data (including passwords) in plaintext. It is a top attack vector for botnets (e.g., Mirai).",
    },
    # ── SMTP ───────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-SMTP-001",
        "match_port": 25,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Restrict SMTP relay; enable authentication and TLS.",
        "priority": "medium",
        "category": "email",
        "details": "An open SMTP relay can be abused to send spam. Configure SPF, DKIM, and DMARC.",
    },
    # ── DNS ────────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-DNS-001",
        "match_port": 53,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Restrict DNS zone transfers and enable DNSSEC.",
        "priority": "medium",
        "category": "network",
        "details": "Open DNS resolvers can be used for amplification attacks. Restrict zone transfers (AXFR) to authorized secondaries only.",
    },
    # ── NetBIOS / SMB ──────────────────────────────────────────────────────────
    {
        "rule_id": "REC-SMB-001",
        "match_port": 445,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Disable SMBv1; restrict SMB access to internal networks; apply latest patches.",
        "priority": "critical",
        "category": "network",
        "details": "SMB vulnerabilities (EternalBlue, WannaCry) are primary ransomware vectors. Block port 445 at the perimeter and enforce SMBv3 with signing.",
    },
    {
        "rule_id": "REC-NETBIOS-001",
        "match_port": 139,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Disable NetBIOS over TCP/IP if not required.",
        "priority": "high",
        "category": "network",
        "details": "NetBIOS exposes hostname and share information. Disable it in network adapter settings when only DNS is needed.",
    },
    # ── RDP ────────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-RDP-001",
        "match_port": 3389,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Enable Network Level Authentication (NLA); use VPN for RDP access; enforce MFA.",
        "priority": "high",
        "category": "access_control",
        "details": "RDP brute-force is one of the most common attack vectors. Never expose RDP to the internet without VPN + MFA.",
    },
    # ── Databases ──────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-MYSQL-001",
        "match_port": 3306,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Bind MySQL to localhost or private network; enforce strong passwords; disable remote root login.",
        "priority": "high",
        "category": "database",
        "details": "MySQL should never be exposed publicly. Use bind-address=127.0.0.1 and create least-privilege users.",
    },
    {
        "rule_id": "REC-PGSQL-001",
        "match_port": 5432,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Restrict PostgreSQL listen_addresses; configure pg_hba.conf to whitelist IPs; enable SSL.",
        "priority": "high",
        "category": "database",
        "details": "Edit postgresql.conf (listen_addresses) and pg_hba.conf to allow only authorized hosts.",
    },
    {
        "rule_id": "REC-MSSQL-001",
        "match_port": 1433,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Disable SQL Server Browser; enforce Windows Authentication; restrict network access.",
        "priority": "critical",
        "category": "database",
        "details": "MSSQL with SQL auth + weak passwords is a common target. Use Windows auth, disable sa account, and firewall the port.",
    },
    {
        "rule_id": "REC-REDIS-001",
        "match_port": 6379,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Enable Redis AUTH, bind to localhost, and disable dangerous commands (FLUSHALL, CONFIG).",
        "priority": "critical",
        "category": "database",
        "details": "Redis is unauthenticated by default. An exposed Redis instance can lead to full server compromise via SSH key injection.",
    },
    {
        "rule_id": "REC-MONGO-001",
        "match_port": 27017,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Enable MongoDB authentication; bind to private IP; enable TLS.",
        "priority": "critical",
        "category": "database",
        "details": "Thousands of MongoDB instances have been ransomed due to default no-auth config. Always enable --auth.",
    },
    # ── VNC ────────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-VNC-001",
        "match_port": 5900,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Tunnel VNC over SSH or VPN; set strong password; consider disabling if unused.",
        "priority": "high",
        "category": "access_control",
        "details": "VNC traffic is often unencrypted. Always tunnel through SSH (-L 5900:localhost:5900).",
    },
    # ── HTTP without HTTPS ─────────────────────────────────────────────────────
    {
        "rule_id": "REC-HTTP-001",
        "match_port": 80,
        "match_keyword": None,
        "asset_types": ["web_server", "*"],
        "action": "Enable HTTPS with a valid TLS certificate; redirect all HTTP traffic to HTTPS.",
        "priority": "high",
        "category": "encryption",
        "details": "Use Let's Encrypt for free TLS certificates. Set HSTS header for strict transport security.",
    },
    {
        "rule_id": "REC-HTTP-002",
        "match_port": 8080,
        "match_keyword": None,
        "asset_types": ["web_server", "*"],
        "action": "Restrict admin panels on port 8080 to internal networks; enforce authentication.",
        "priority": "medium",
        "category": "access_control",
        "details": "Port 8080 is commonly used for admin interfaces, proxies, and development servers.",
    },
    # ── MSRPC ──────────────────────────────────────────────────────────────────
    {
        "rule_id": "REC-RPC-001",
        "match_port": 135,
        "match_keyword": None,
        "asset_types": ["endpoint", "*"],
        "action": "Block MSRPC (port 135) at the perimeter firewall; restrict via Windows Firewall internally.",
        "priority": "high",
        "category": "network",
        "details": "MSRPC is exploited by worms and lateral-movement tools. Only allow between domain controllers and authorized hosts.",
    },
    # ── Web server specific ────────────────────────────────────────────────────
    {
        "rule_id": "REC-WEB-HEADERS-001",
        "match_port": None,
        "match_keyword": "web_server",
        "asset_types": ["web_server"],
        "action": "Add security headers: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy, Strict-Transport-Security.",
        "priority": "medium",
        "category": "web_security",
        "details": "Security headers prevent XSS, clickjacking, and MIME-type attacks with minimal effort.",
    },
    {
        "rule_id": "REC-WEB-UPDATE-001",
        "match_port": None,
        "match_keyword": "web_server",
        "asset_types": ["web_server"],
        "action": "Keep web server software up to date; disable server version disclosure.",
        "priority": "medium",
        "category": "patch_management",
        "details": "Set ServerTokens Prod (Apache) or server_tokens off (Nginx) to hide version info.",
    },
    # ── General / cleartext protocols ──────────────────────────────────────────
    {
        "rule_id": "REC-POP3-001",
        "match_port": 110,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Replace POP3 with POP3S (port 995) or switch to IMAPS (port 993).",
        "priority": "high",
        "category": "encryption",
        "details": "POP3 transmits emails and credentials in cleartext.",
    },
    {
        "rule_id": "REC-IMAP-001",
        "match_port": 143,
        "match_keyword": None,
        "asset_types": ["*"],
        "action": "Replace IMAP with IMAPS (port 993) for encrypted email retrieval.",
        "priority": "high",
        "category": "encryption",
        "details": "IMAP transmits credentials in cleartext unless wrapped in TLS (STARTTLS or port 993).",
    },
    {
        "rule_id": "REC-ORACLE-001",
        "match_port": 1521,
        "match_keyword": None,
        "asset_types": ["db_server", "*"],
        "action": "Restrict Oracle listener to authorized IPs; enforce strong passwords; enable encryption.",
        "priority": "critical",
        "category": "database",
        "details": "Oracle databases should never be publicly accessible. Use Oracle Net encryption and TCPS.",
    },
]


def generate_recommendations(
    open_ports: List[int],
    asset_type: str = "unknown",
    existing_findings: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """
    Given an asset's open ports and type, return matching recommendations
    sorted by priority (critical → high → medium → low).
    """
    existing_findings = existing_findings or []
    matched: List[Dict[str, Any]] = []
    seen_rules: set = set()

    for rule in RECOMMENDATION_RULES:
        if rule["rule_id"] in seen_rules:
            continue

        # Port-based matching
        if rule["match_port"] and rule["match_port"] in open_ports:
            if _type_matches(asset_type, rule["asset_types"]):
                matched.append(_format_rec(rule))
                seen_rules.add(rule["rule_id"])
                continue

        # Keyword-based matching (matches asset_type or finding titles)
        if rule["match_keyword"]:
            keyword = rule["match_keyword"].lower()
            if keyword in asset_type.lower():
                matched.append(_format_rec(rule))
                seen_rules.add(rule["rule_id"])
                continue
            for finding in existing_findings:
                if keyword in finding.lower():
                    matched.append(_format_rec(rule))
                    seen_rules.add(rule["rule_id"])
                    break

    # Sort by priority
    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    matched.sort(key=lambda r: priority_order.get(r["priority"], 99))
    return matched


def _type_matches(asset_type: str, rule_types: List[str]) -> bool:
    """Check if asset type matches the rule's target types."""
    if "*" in rule_types:
        return True
    return asset_type.lower() in [t.lower() for t in rule_types]


def _format_rec(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Format a rule into a recommendation output dict."""
    return {
        "rule_id": rule["rule_id"],
        "action": rule["action"],
        "priority": rule["priority"],
        "category": rule["category"],
        "details": rule["details"],
    }

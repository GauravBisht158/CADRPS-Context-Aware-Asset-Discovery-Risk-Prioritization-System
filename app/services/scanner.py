"""
Network scanner service — wraps Nmap via python-nmap.
Falls back to a simulation mode when Nmap is not installed so
the system remains fully testable in any environment.
"""
import os
import sys
import datetime
import nmap
from typing import List, Dict, Any

# ── Windows: inject Nmap install dir into PATH if needed ──────────────────────
_WIN_NMAP_DIRS = [
    r"C:\Program Files (x86)\Nmap",
    r"C:\Program Files\Nmap",
]
if sys.platform == "win32":
    for _d in _WIN_NMAP_DIRS:
        if os.path.isfile(os.path.join(_d, "nmap.exe")):
            os.environ["PATH"] = _d + os.pathsep + os.environ.get("PATH", "")
            break

# Well-known risky ports and their descriptions
RISKY_PORTS = {
    21: "FTP — cleartext file transfer",
    23: "Telnet — cleartext remote access",
    25: "SMTP — mail relay, may be open relay",
    53: "DNS — potential zone transfer",
    110: "POP3 — cleartext email retrieval",
    135: "MSRPC — Windows RPC, worm vector",
    139: "NetBIOS — SMB legacy, info leak",
    143: "IMAP — cleartext email",
    445: "SMB — ransomware / lateral movement",
    1433: "MSSQL — database exposure",
    1521: "Oracle DB — database exposure",
    3306: "MySQL — database exposure",
    3389: "RDP — remote desktop brute-force",
    5432: "PostgreSQL — database exposure",
    5900: "VNC — remote desktop, often unencrypted",
    6379: "Redis — unauthenticated by default",
    8080: "HTTP-Alt — potential proxy / admin panel",
    8443: "HTTPS-Alt — potential admin panel",
    27017: "MongoDB — NoSQL database exposure",
}


def run_nmap_scan(target: str, scan_type: str = "basic") -> Dict[str, Any]:
    """
    Run an Nmap scan against *target*.

    scan_type:
        basic   — TCP SYN scan of top 1000 ports  (-sS)
        full    — All ports + service detection    (-sS -sV -p-)
        quick   — Top 100 ports                    (-F)

    Returns a dict with:
        {
            "hosts": [
                {
                    "ip": "...",
                    "hostname": "...",
                    "state": "up",
                    "os": "...",
                    "ports": [
                        {"port": 80, "protocol": "tcp", "state": "open",
                         "service": "http", "version": "Apache 2.4.41"}
                    ]
                }
            ],
            "scan_info": {...},
            "elapsed": "...",
        }
    """
    try:
        scanner = nmap.PortScanner()
    except nmap.PortScannerError as exc:
        return _simulate_scan(target, str(exc))
    except Exception as exc:
        return _simulate_scan(target, str(exc))

    args_map = {
        "basic": "-sS -T4",
        "full": "-sS -sV -T4 -p-",
        "quick": "-F -T4",
    }
    arguments = args_map.get(scan_type, args_map["basic"])

    try:
        scanner.scan(hosts=target, arguments=arguments)
    except nmap.PortScannerError as exc:
        # Nmap not found or execution error - fall back to simulation
        return _simulate_scan(target, str(exc))
    except Exception as exc:
        return _simulate_scan(target, str(exc))

    hosts: List[Dict[str, Any]] = []
    for host in scanner.all_hosts():
        host_info: Dict[str, Any] = {
            "ip": host,
            "hostname": scanner[host].hostname() or "",
            "state": scanner[host].state(),
            "os": "",
            "ports": [],
        }
        # OS detection (if available)
        if "osmatch" in scanner[host]:
            matches = scanner[host]["osmatch"]
            if matches:
                host_info["os"] = matches[0].get("name", "")

        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                port_data = scanner[host][proto][port]
                host_info["ports"].append({
                    "port": port,
                    "protocol": proto,
                    "state": port_data.get("state", ""),
                    "service": port_data.get("name", ""),
                    "version": port_data.get("version", ""),
                })
        hosts.append(host_info)

    return {
        "hosts": hosts,
        "scan_info": scanner.scaninfo(),
        "elapsed": scanner.scanstats().get("elapsed", "0"),
    }


def _simulate_scan(target: str, error_reason: str = "") -> Dict[str, Any]:
    """
    Return realistic simulated scan results when Nmap is unavailable.
    Useful for demos, testing, and environments without Nmap installed.
    """
    import random
    import ipaddress

    simulated_hosts: List[Dict[str, Any]] = []

    # Try to expand the target into individual IPs
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            ips = [str(ip) for ip in list(network.hosts())[:10]]  # cap at 10
        else:
            ips = [target]
    except ValueError:
        ips = [target]

    service_profiles = [
        # Web server
        [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.9"},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": "Apache 2.4.52"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": "Apache 2.4.52"},
            {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-proxy", "version": ""},
        ],
        # Database server
        [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.2"},
            {"port": 3306, "protocol": "tcp", "state": "open", "service": "mysql", "version": "MySQL 8.0.28"},
            {"port": 6379, "protocol": "tcp", "state": "open", "service": "redis", "version": "Redis 6.2.6"},
        ],
        # Windows endpoint
        [
            {"port": 135, "protocol": "tcp", "state": "open", "service": "msrpc", "version": "Microsoft Windows RPC"},
            {"port": 139, "protocol": "tcp", "state": "open", "service": "netbios-ssn", "version": ""},
            {"port": 445, "protocol": "tcp", "state": "open", "service": "microsoft-ds", "version": ""},
            {"port": 3389, "protocol": "tcp", "state": "open", "service": "ms-wbt-server", "version": ""},
        ],
        # IoT / lightweight
        [
            {"port": 23, "protocol": "tcp", "state": "open", "service": "telnet", "version": ""},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": "lighttpd 1.4"},
            {"port": 5900, "protocol": "tcp", "state": "open", "service": "vnc", "version": "RealVNC 4.1"},
        ],
    ]

    os_names = [
        "Linux 5.15", "Ubuntu 22.04", "Windows Server 2019",
        "Windows 10", "Debian 11", "CentOS 8",
    ]

    for ip in ips:
        profile = random.choice(service_profiles)
        simulated_hosts.append({
            "ip": ip,
            "hostname": f"host-{ip.replace('.', '-')}",
            "state": "up",
            "os": random.choice(os_names),
            "ports": profile,
        })

    return {
        "hosts": simulated_hosts,
        "scan_info": {"simulation": True, "reason": error_reason or "nmap not available"},
        "elapsed": "0.5",
    }


def identify_risky_ports(ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return a list of ports that are considered risky."""
    risky = []
    for p in ports:
        port_num = p.get("port")
        if port_num in RISKY_PORTS and p.get("state") == "open":
            risky.append({**p, "risk_reason": RISKY_PORTS[port_num]})
    return risky

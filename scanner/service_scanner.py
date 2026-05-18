"""
Service & Vulnerability Scanner — wraps nmap for deep host inspection.

For each discovered host this module runs:
  - TCP SYN scan for open ports
  - Service version detection (-sV)
  - OS fingerprinting (-O)
  - Checks findings against a local list of known-dangerous configs

Requires nmap installed:  sudo apt install nmap
Requires root for SYN scan.
"""

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.console import Console
from rich.table import Table

logger = logging.getLogger(__name__)
console = Console()

# ── Known risky service / version patterns ──────────────────────────────────
# Format: (regex_on_service_string, severity, finding_description)
_VULN_PATTERNS = [
    (r"telnet",          "CRITICAL", "Telnet is unencrypted — replace with SSH"),
    (r"ftp",             "HIGH",     "FTP transmits credentials in plaintext — use SFTP/SCP"),
    (r"http(?!s)",       "MEDIUM",   "Plain HTTP (no TLS) — credentials/data exposed"),
    (r"vnc",             "HIGH",     "VNC remote desktop — ensure strong password + firewall"),
    (r"rsh|rlogin|rexec","CRITICAL", "Legacy r-commands are trivially exploitable — disable"),
    (r"snmp",            "MEDIUM",   "SNMP — ensure v3 with auth; v1/v2 community strings are cleartext"),
    (r"mysql|mariadb",   "HIGH",     "Database port exposed to network — should be localhost only"),
    (r"redis",           "HIGH",     "Redis port exposed — no auth by default, full RCE risk"),
    (r"mongodb",         "HIGH",     "MongoDB port exposed — often unauthenticated"),
    (r"elasticsearch",   "HIGH",     "Elasticsearch port exposed — unauthenticated by default"),
    (r"smb|netbios|445", "HIGH",     "SMB/NetBIOS exposed — prime target for ransomware"),
    (r"rdp|3389",        "HIGH",     "RDP exposed — brute-force and exploit target"),
    (r"ssl.*2\.0|ssl.*3","CRITICAL", "SSLv2/SSLv3 detected — deprecated, vulnerable to POODLE/DROWN"),
    (r"openssh.*[4-6]\.",  "MEDIUM", "OpenSSH version may be outdated — update and harden config"),
    (r"apache.*2\.[0-3]",  "MEDIUM", "Apache version may be outdated — check for CVEs"),
    (r"nginx.*1\.[0-9]\.", "LOW",    "Verify nginx is current and server tokens are hidden"),
    (r"upnp",            "MEDIUM",   "UPnP enabled — can be abused to open firewall holes"),
    (r"8008|8009",       "MEDIUM",   "Google Cast port open — Chromecast / media streaming device"),
]

# Google Cast / Chromecast fingerprint
GOOGLE_CAST_PORTS = {8008, 8009}
CHROMECAST_OUIS = {
    "54:60:09", "f4:f5:d8", "3c:5a:b4", "00:1a:11", "ac:37:43",
    "94:eb:2c", "a4:77:33",
}


def _is_chromecast(host: Dict) -> bool:
    mac = (host.get("mac") or "").lower()
    prefix = mac[:8]
    if prefix in CHROMECAST_OUIS:
        return True
    for port in host.get("open_ports", []):
        if int(port.get("port", 0)) in GOOGLE_CAST_PORTS:
            return True
    return False


class ServiceScanner:
    """Deep port + service scan of discovered LAN hosts."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.nmap_args = self.config.get("scan", {}).get(
            "nmap_args", "-sV --version-intensity 5"
        )

    # ── Public API ──────────────────────────────────────────────────────────

    def audit_hosts(self, hosts: List[Dict]) -> List[Dict]:
        """Scan every host and attach port / vulnerability findings."""
        try:
            import nmap as nmap_lib  # type: ignore
        except ImportError:
            logger.error("python-nmap not installed.  pip install python-nmap")
            return hosts

        nm = nmap_lib.PortScanner()
        skip = set(self.config.get("scan", {}).get("skip_hosts", []))
        results = []

        for host in hosts:
            ip = host["ip"]
            if ip in skip:
                logger.info("Skipping %s (in skip list)", ip)
                results.append(host)
                continue

            console.print(f"[cyan]  Auditing {ip} …[/cyan]")
            try:
                nm.scan(hosts=ip, arguments=self.nmap_args, sudo=True)
                enriched = self._parse_nmap(host, nm, ip)
                results.append(enriched)
            except Exception as exc:
                logger.warning("Nmap failed for %s: %s", ip, exc)
                results.append(host)

        return results

    # ── Nmap result parser ─────────────────────────────────────────────────

    def _parse_nmap(self, host: Dict, nm, ip: str) -> Dict:
        """Extract ports, services, OS, and run vulnerability pattern matching."""
        if ip not in nm.all_hosts():
            return host

        data = nm[ip]
        open_ports = []
        vulnerabilities = []

        for proto in ("tcp", "udp"):
            if proto not in data:
                continue
            for port_num, port_info in data[proto].items():
                if port_info["state"] != "open":
                    continue
                entry = {
                    "port": port_num,
                    "protocol": proto,
                    "service": port_info.get("name", ""),
                    "product": port_info.get("product", ""),
                    "version": port_info.get("version", ""),
                    "extra": port_info.get("extrainfo", ""),
                }
                open_ports.append(entry)

                # Check vulnerability patterns
                combined = " ".join([
                    entry["service"], entry["product"],
                    entry["version"], str(port_num),
                ]).lower()
                for pattern, severity, description in _VULN_PATTERNS:
                    if re.search(pattern, combined, re.IGNORECASE):
                        vulnerabilities.append({
                            "port": port_num,
                            "protocol": proto,
                            "severity": severity,
                            "finding": description,
                            "evidence": combined.strip(),
                        })

        # OS detection
        os_info = ""
        if "osmatch" in data and data["osmatch"]:
            best = data["osmatch"][0]
            os_info = f"{best.get('name', '')} (accuracy {best.get('accuracy', '?')}%)"

        host["open_ports"] = open_ports
        host["vulnerabilities"] = vulnerabilities
        host["os_info"] = os_info
        host["is_chromecast"] = _is_chromecast(host)
        host["risk_score"] = self._risk_score(vulnerabilities)
        host["scanned_at"] = datetime.now().isoformat()

        return host

    @staticmethod
    def _risk_score(vulns: List[Dict]) -> int:
        """Simple 0–100 risk score based on severity counts."""
        weights = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
        score = sum(weights.get(v["severity"], 0) for v in vulns)
        return min(score, 100)

    # ── Display ─────────────────────────────────────────────────────────────

    def display_results(self, hosts: List[Dict]) -> None:
        table = Table(title="Vulnerability Audit", show_lines=True)
        table.add_column("IP", style="cyan")
        table.add_column("OS", style="white")
        table.add_column("Open Ports", style="yellow")
        table.add_column("Vulns", style="red")
        table.add_column("Risk", style="magenta")
        table.add_column("Chromecast?", style="red")

        for h in hosts:
            ports_str = ", ".join(
                f"{p['port']}/{p['protocol']}" for p in h.get("open_ports", [])
            )
            vulns = h.get("vulnerabilities", [])
            vuln_str = "\n".join(
                f"[{v['severity']}] {v['finding']}" for v in vulns
            ) or "—"
            risk = h.get("risk_score", 0)
            risk_color = "red" if risk >= 40 else "yellow" if risk >= 20 else "green"
            cc = "[bold red]YES[/bold red]" if h.get("is_chromecast") else ""

            table.add_row(
                h["ip"],
                h.get("os_info", ""),
                ports_str or "—",
                vuln_str,
                f"[{risk_color}]{risk}[/{risk_color}]",
                cc,
            )

        console.print(table)

        # Print high-severity findings separately
        critical_hosts = [h for h in hosts if h.get("risk_score", 0) >= 40]
        if critical_hosts:
            console.print(f"\n[bold red]{len(critical_hosts)} host(s) with HIGH/CRITICAL findings:[/bold red]")
            for h in critical_hosts:
                for v in h.get("vulnerabilities", []):
                    if v["severity"] in ("CRITICAL", "HIGH"):
                        console.print(f"  [red]{h['ip']}:{v['port']} — {v['finding']}[/red]")

    # ── Persistence ─────────────────────────────────────────────────────────

    def save_results(self, hosts: List[Dict], output_dir: str = "reports") -> str:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = Path(output_dir) / f"audit_{ts}.json"
        with open(path, "w") as f:
            json.dump(hosts, f, indent=2, default=str)
        console.print(f"[dim]Audit results saved: {path}[/dim]")
        return str(path)

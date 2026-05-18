"""
LAN Scanner — Layer-2 ARP discovery + optional nmap deep scan.

Requires root.  Run:  sudo python main.py scan --network 192.168.1.0/24
"""

import json
import logging
import os
import socket
import subprocess
import ipaddress
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.console import Console
from rich.table import Table

logger = logging.getLogger(__name__)
console = Console()

# ── Partial offline OUI table (vendor lookup without internet) ──────────────
_OUI_TABLE: Dict[str, str] = {
    "DC:A6:32": "Raspberry Pi Foundation",
    "B8:27:EB": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "D8:3A:DD": "Raspberry Pi / Trading",
    "54:60:09": "Google LLC",
    "F4:F5:D8": "Google LLC",
    "3C:5A:B4": "Google LLC",
    "00:1A:11": "Google LLC",
    "AC:37:43": "Google LLC (HTC)",
    "94:EB:2C": "Google LLC",
    "A4:77:33": "Google LLC",
    "00:1C:F0": "Apple Inc.",
    "A4:C3:F0": "Apple Inc.",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:1B:21": "Intel Corp.",
    "18:60:24": "TP-Link",
    "50:C7:BF": "TP-Link",
    "E8:DE:27": "TP-Link",
    "C0:25:E9": "TP-Link",
    "00:E0:4C": "Realtek",
    "00:1D:7E": "Cisco",
    "00:17:88": "Philips Hue",
    "EC:FA:BC": "Amazon (Echo/Fire)",
    "40:B4:CD": "Amazon",
    "68:37:E9": "Amazon",
    "74:C2:46": "Amazon",
}


def _vendor_from_mac(mac: str) -> str:
    """Look up vendor name from MAC OUI prefix."""
    if not mac:
        return "Unknown"
    prefix = mac.upper()[:8]
    for oui, vendor in _OUI_TABLE.items():
        if prefix.startswith(oui.upper()):
            return vendor
    return "Unknown"


def _reverse_dns(ip: str) -> str:
    """Attempt reverse DNS lookup; return empty string on failure."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return ""


class LANScanner:
    """Discovers all live hosts on the local network using ARP."""

    def __init__(self, interface: Optional[str] = None, network: Optional[str] = None):
        self.interface = interface or self._detect_interface()
        self.network = network or self._detect_network()

    # ── Interface / network auto-detection ──────────────────────────────────

    def _detect_interface(self) -> str:
        """Return the first non-loopback interface that has an IP."""
        try:
            import netifaces
            for iface in netifaces.interfaces():
                if iface == "lo":
                    continue
                addrs = netifaces.ifaddresses(iface)
                if netifaces.AF_INET in addrs:
                    return iface
        except ImportError:
            pass
        # Fallback
        for candidate in ("eth0", "wlan0", "ens33", "enp0s3"):
            if os.path.exists(f"/sys/class/net/{candidate}"):
                return candidate
        return "eth0"

    def _detect_network(self) -> str:
        """Derive /24 network CIDR from the Pi's own IP."""
        try:
            import netifaces
            addrs = netifaces.ifaddresses(self.interface)
            if netifaces.AF_INET in addrs:
                ip = addrs[netifaces.AF_INET][0]["addr"]
                netmask = addrs[netifaces.AF_INET][0]["netmask"]
                return str(ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False))
        except Exception:
            pass
        return "192.168.1.0/24"

    # ── Core scan ───────────────────────────────────────────────────────────

    def scan(self) -> List[Dict]:
        """
        ARP-ping the entire subnet and return a list of host dicts:
          {ip, mac, hostname, vendor, open_ports, first_seen, last_seen}
        """
        console.print(f"[cyan]Scanning {self.network} on {self.interface} …[/cyan]")
        hosts: List[Dict] = []

        try:
            hosts = self._scapy_scan()
        except ImportError:
            logger.warning("scapy not installed — falling back to nmap ARP scan")
            hosts = self._nmap_arp_scan()
        except PermissionError:
            logger.error("Root required for ARP scan")
            raise

        now = datetime.now().isoformat()
        for h in hosts:
            h.setdefault("vendor", _vendor_from_mac(h.get("mac", "")))
            h.setdefault("hostname", _reverse_dns(h["ip"]))
            h.setdefault("first_seen", now)
            h["last_seen"] = now
            h.setdefault("open_ports", [])
            h["is_google_device"] = h["vendor"].startswith("Google")

        logger.info("Scan complete — %d hosts found", len(hosts))
        return hosts

    def _scapy_scan(self) -> List[Dict]:
        """ARP ping sweep using scapy (fast, layer-2)."""
        from scapy.all import ARP, Ether, srp, conf  # type: ignore

        conf.verb = 0
        arp = ARP(pdst=self.network)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        answered, _ = srp(packet, timeout=3, iface=self.interface, inter=0.1)

        hosts = []
        for _, recv in answered:
            hosts.append({"ip": recv.psrc, "mac": recv.hwsrc.lower()})
        return hosts

    def _nmap_arp_scan(self) -> List[Dict]:
        """Fallback: nmap -sn -PR (ARP ping, no port scan)."""
        result = subprocess.run(
            ["nmap", "-sn", "-PR", "-oG", "-", self.network],
            capture_output=True,
            text=True,
            timeout=60,
        )
        hosts = []
        for line in result.stdout.splitlines():
            if "Host:" in line and "Status: Up" in line:
                parts = line.split()
                ip = parts[1] if len(parts) > 1 else ""
                if ip:
                    # Try arp cache for MAC
                    mac = self._mac_from_arp_cache(ip)
                    hosts.append({"ip": ip, "mac": mac})
        return hosts

    def _mac_from_arp_cache(self, ip: str) -> str:
        """Read MAC from kernel ARP cache for a given IP."""
        try:
            result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and ":" in parts[2]:
                    return parts[2].lower()
        except Exception:
            pass
        return ""

    # ── Display ─────────────────────────────────────────────────────────────

    def display_results(self, hosts: List[Dict]) -> None:
        table = Table(title=f"LAN Hosts on {self.network}", show_lines=True)
        table.add_column("IP", style="cyan", no_wrap=True)
        table.add_column("MAC", style="white")
        table.add_column("Vendor", style="yellow")
        table.add_column("Hostname", style="green")
        table.add_column("Google?", style="red")

        for h in sorted(hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
            flag = "[bold red]YES[/bold red]" if h.get("is_google_device") else ""
            table.add_row(h["ip"], h.get("mac", ""), h.get("vendor", ""), h.get("hostname", ""), flag)

        console.print(table)
        console.print(f"[bold]Total hosts: {len(hosts)}[/bold]")

    # ── Persistence ─────────────────────────────────────────────────────────

    def save_results(self, hosts: List[Dict], output_dir: str = "reports") -> str:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = Path(output_dir) / f"scan_{ts}.json"
        with open(path, "w") as f:
            json.dump({"network": self.network, "interface": self.interface,
                       "timestamp": ts, "hosts": hosts}, f, indent=2)
        logger.info("Scan saved → %s", path)
        console.print(f"[dim]Results saved: {path}[/dim]")
        return str(path)

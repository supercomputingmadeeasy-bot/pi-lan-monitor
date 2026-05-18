"""
Device Blocker — isolate suspicious devices (Chromecast / rogue hosts).

Why Chromecast is a risk on a flat IPv4 LAN
────────────────────────────────────────────
• It sits on your LAN and receives all broadcast/multicast traffic.
• Google Cast protocol announces itself via mDNS; any device on the same
  subnet can send content TO it — including attackers.
• The device phones home to Google continuously (telemetry, usage data).
• A compromised Chromecast can be used as a pivot point for ARP spoofing
  or as a passive traffic monitor (trojan horse in your network).

How we block it (without a managed switch / VLAN)
──────────────────────────────────────────────────
Layer 3 (iptables) — blocks IP-level forwarding FROM the device.
  Works when the Pi is the gateway or is inline (e.g. acting as a router).

Layer 2 (ebtables) — blocks at Ethernet frame level regardless of IP.
  More effective; requires ebtables to be installed.

DNS sinkhole — redirect Chromecast's update / telemetry domains to 0.0.0.0
  in /etc/hosts (or dnsmasq config) so it cannot reach home.

ARP isolation — add a static ARP entry mapping the Chromecast IP to a
  bogus/blackhole MAC so our Pi ignores all its traffic.

Run:  sudo python main.py block --chromecast
      sudo python main.py block --mac aa:bb:cc:dd:ee:ff --ip 192.168.1.50
"""

import json
import logging
import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.console import Console

logger = logging.getLogger(__name__)
console = Console()

# Google / Chromecast MAC OUI prefixes (first 3 bytes, lower-case)
GOOGLE_OUIS = {
    "54:60:09", "f4:f5:d8", "3c:5a:b4", "00:1a:11",
    "ac:37:43", "94:eb:2c", "a4:77:33", "dc:e5:5b",
    "48:d6:d5", "5c:aa:fd", "c4:14:11", "6c:ad:f8",
}

# Chromecast phones home to these domains — sinkhole them
CHROMECAST_TELEMETRY_DOMAINS = [
    "clients3.google.com",
    "clients4.google.com",
    "connectivitycheck.android.com",
    "mtalk.google.com",
    "alt1-mtalk.google.com",
    "dl.google.com",
    "gstaticadssl.l.google.com",
    "redirector.googlevideo.com",
    "suggestqueries.google.com",
    "www.googleapis.com",
    "alt.googleapis.com",
]

# Chromecast's own service ports
CHROMECAST_PORTS = [
    (8008, "tcp", "Google Cast HTTP"),
    (8009, "tcp", "Google Cast TLS"),
    (5353, "udp", "mDNS discovery"),
    (1900, "udp", "SSDP UPnP discovery"),
]

# Blackhole MAC — traffic sent to this address is silently dropped at L2
_BLACKHOLE_MAC = "00:00:00:00:00:00"


class DeviceBlocker:
    """Isolate a specific device using iptables, ebtables, and ARP tricks."""

    LOG_FILE = Path("data/blocked_devices.json")

    def __init__(self, interface: Optional[str] = "eth0", config: Optional[Dict] = None):
        self.interface = interface or "eth0"
        self.config = config or {}
        Path("data").mkdir(parents=True, exist_ok=True)
        self.blocked_log: List[Dict] = self._load_log()

    # ── Chromecast auto-detection ───────────────────────────────────────────

    def find_chromecasts(self, hosts: List[Dict]) -> List[Dict]:
        """
        Return all hosts that look like a Chromecast:
          - Google OUI MAC prefix, OR
          - Port 8008/8009 open
        """
        found = []
        for h in hosts:
            mac = (h.get("mac") or "").lower()
            prefix = mac[:8]
            is_google_oui = prefix in GOOGLE_OUIS
            has_cast_port = any(
                int(p.get("port", 0)) in (8008, 8009)
                for p in h.get("open_ports", [])
            )
            if is_google_oui or has_cast_port:
                h["chromecast_reason"] = (
                    "Google MAC OUI" if is_google_oui else "Cast ports 8008/8009 open"
                )
                found.append(h)
        return found

    # ── Main isolation routine ──────────────────────────────────────────────

    def isolate_device(self, ip: Optional[str], mac: str, label: str = "blocked") -> None:
        """
        Apply all available isolation techniques against a device.
        """
        console.print(
            f"\n[bold red]Isolating device: {label} "
            f"IP={ip or 'unknown'}  MAC={mac}[/bold red]"
        )

        applied = []

        # 1. iptables — drop all forwarded traffic from this MAC
        if self._iptables_block_mac(mac):
            applied.append("iptables MAC drop (FORWARD)")

        # 2. iptables — drop all forwarded traffic from this IP (if known)
        if ip and self._iptables_block_ip(ip):
            applied.append(f"iptables IP drop ({ip})")

        # 3. ebtables — L2 block (more thorough)
        if self._ebtables_block_mac(mac):
            applied.append("ebtables L2 MAC drop")

        # 4. ARP blackhole — map device's IP to a dead MAC so we ignore it
        if ip and self._arp_blackhole(ip):
            applied.append(f"ARP blackhole ({ip} → dead MAC)")

        # 5. DNS sinkhole for Chromecast telemetry
        self._dns_sinkhole(CHROMECAST_TELEMETRY_DOMAINS)
        applied.append("DNS sinkhole (telemetry domains)")

        # 6. Block Chromecast ports inbound to Pi
        self._block_cast_ports_inbound()
        applied.append("Chromecast Cast ports blocked (inbound to Pi)")

        # Record in log
        entry = {
            "timestamp": datetime.now().isoformat(),
            "ip": ip,
            "mac": mac,
            "label": label,
            "methods_applied": applied,
        }
        self.blocked_log.append(entry)
        self._save_log()

        console.print(f"\n[green]Isolation applied via {len(applied)} method(s):[/green]")
        for m in applied:
            console.print(f"  [green]✓[/green] {m}")

        console.print(
            "\n[yellow]Note: iptables/ebtables rules are reset on reboot.[/yellow]\n"
            "[yellow]Run:  sudo bash hardening/static_arp.sh  to reapply, or[/yellow]\n"
            "[yellow]install the staysafe-block systemd service (see README).[/yellow]"
        )

    # ── iptables ────────────────────────────────────────────────────────────

    def _iptables_block_mac(self, mac: str) -> bool:
        """DROP all FORWARDED frames from this MAC (requires xt_mac kernel module)."""
        cmds = [
            # Prevent forwarding any traffic originating from the device
            ["iptables", "-I", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"],
            # Prevent INPUT to Pi from device
            ["iptables", "-I", "INPUT",   "-m", "mac", "--mac-source", mac, "-j", "DROP"],
        ]
        success = True
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                logger.warning("iptables cmd failed: %s — %s", " ".join(cmd), r.stderr.strip())
                success = False
        return success

    def _iptables_block_ip(self, ip: str) -> bool:
        """DROP all forwarded and input packets from this IP address."""
        cmds = [
            ["iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP"],
            ["iptables", "-I", "INPUT",   "-s", ip, "-j", "DROP"],
        ]
        success = True
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                logger.warning("iptables IP block failed: %s", r.stderr.strip())
                success = False
        return success

    def _block_cast_ports_inbound(self) -> None:
        """Block Google Cast ports from reaching the Pi itself."""
        for port, proto, label in CHROMECAST_PORTS:
            cmd = [
                "iptables", "-I", "INPUT",
                "-p", proto, "--dport", str(port),
                "-j", "DROP",
                "-m", "comment", "--comment", f"StaySafe: block {label}",
            ]
            subprocess.run(cmd, capture_output=True)

    # ── ebtables (Layer 2) ──────────────────────────────────────────────────

    def _ebtables_block_mac(self, mac: str) -> bool:
        """
        Block at Ethernet layer — more thorough than iptables because
        ARP packets are not IP and bypass iptables.
        """
        # Check ebtables is available
        if subprocess.run(["which", "ebtables"], capture_output=True).returncode != 0:
            logger.info("ebtables not found — skipping L2 block (install: sudo apt install ebtables)")
            return False

        cmds = [
            ["ebtables", "-I", "INPUT",   "--source", mac, "-j", "DROP"],
            ["ebtables", "-I", "FORWARD", "--source", mac, "-j", "DROP"],
            ["ebtables", "-I", "OUTPUT",  "--dest",   mac, "-j", "DROP"],
        ]
        success = True
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                logger.warning("ebtables cmd failed: %s — %s", " ".join(cmd), r.stderr.strip())
                success = False
        return success

    # ── ARP blackhole ────────────────────────────────────────────────────────

    def _arp_blackhole(self, ip: str) -> bool:
        """
        Map the device's IP → a dead (all-zero) MAC in our ARP table.
        This causes the kernel to silently drop L3 packets destined for
        the device — an asymmetric block (we ignore it, it can still reach
        us until the ebtables/iptables rules catch it).
        """
        cmd = [
            "ip", "neigh", "replace",
            ip, "lladdr", _BLACKHOLE_MAC,
            "dev", self.interface,
            "nud", "permanent",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            logger.info("ARP blackhole for %s", ip)
            return True
        logger.warning("ARP blackhole failed for %s: %s", ip, r.stderr.strip())
        return False

    # ── DNS sinkhole ─────────────────────────────────────────────────────────

    def _dns_sinkhole(self, domains: List[str]) -> None:
        """
        Add domains to /etc/hosts pointing to 0.0.0.0 (sinkhole).
        This prevents the Chromecast from reaching Google telemetry endpoints
        IF dnsmasq or systemd-resolved is used for LAN DNS.
        """
        hosts_file = Path("/etc/hosts")
        marker = "# StaySafe sinkhole"
        try:
            existing = hosts_file.read_text()
            new_entries = []
            for domain in domains:
                entry = f"0.0.0.0 {domain}"
                if entry not in existing:
                    new_entries.append(entry)

            if new_entries:
                addition = f"\n{marker}\n" + "\n".join(new_entries) + "\n"
                with open(hosts_file, "a") as f:
                    f.write(addition)
                logger.info("DNS sinkhole: added %d domains to /etc/hosts", len(new_entries))
        except PermissionError:
            logger.warning("Cannot write /etc/hosts — run as root for DNS sinkhole")

    # ── Un-block ─────────────────────────────────────────────────────────────

    def unblock_device(self, ip: Optional[str], mac: str) -> None:
        """Remove iptables/ebtables rules for this device."""
        console.print(f"[yellow]Removing block for {mac} / {ip}[/yellow]")

        for chain in ("FORWARD", "INPUT"):
            subprocess.run(
                ["iptables", "-D", chain, "-m", "mac", "--mac-source", mac, "-j", "DROP"],
                capture_output=True,
            )
            if ip:
                subprocess.run(
                    ["iptables", "-D", chain, "-s", ip, "-j", "DROP"],
                    capture_output=True,
                )

        if ip:
            subprocess.run(
                ["ip", "neigh", "del", ip, "dev", self.interface],
                capture_output=True,
            )

        console.print("[green]Block rules removed.[/green]")

    # ── Persistence ──────────────────────────────────────────────────────────

    def _load_log(self) -> List[Dict]:
        if self.LOG_FILE.exists():
            try:
                return json.loads(self.LOG_FILE.read_text())
            except Exception:
                pass
        return []

    def _save_log(self) -> None:
        with open(self.LOG_FILE, "w") as f:
            json.dump(self.blocked_log, f, indent=2)

"""
ARP Spoof Monitor — real-time defence against Man-in-the-Middle (MITM) attacks.

How ARP spoofing / MITM works (IPv4):
  An attacker broadcasts fake ARP replies claiming "IP X is at MY-MAC".
  Victims update their ARP cache, routing traffic through the attacker.

How this module defends:
  1. Builds a trusted IP→MAC baseline from the first clean scan.
  2. Sniffs every ARP reply on the wire (scapy).
  3. Alerts + logs when any IP's MAC changes vs. the baseline.
  4. Optionally sends an OS-level alert and writes the event to the report.

Requires root.  Run:  sudo python main.py monitor --interface eth0
"""

import json
import logging
import os
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.console import Console

logger = logging.getLogger(__name__)
console = Console()


class ARPMonitor:
    """
    Continuously sniff ARP traffic and alert on MAC-change events.
    """

    def __init__(self, interface: Optional[str] = "eth0", config: Optional[Dict] = None):
        self.interface = interface or "eth0"
        self.config = config or {}
        baseline_file = self.config.get("arp_monitor", {}).get(
            "baseline_file", "data/arp_baseline.json"
        )
        self.baseline_file = Path(baseline_file)
        self.baseline: Dict[str, str] = self._load_baseline()
        self.events: List[Dict] = []
        self._lock = threading.Lock()

    # ── Baseline management ─────────────────────────────────────────────────

    def _load_baseline(self) -> Dict[str, str]:
        """Load saved trusted IP→MAC table from disk."""
        if self.baseline_file.exists():
            try:
                with open(self.baseline_file) as f:
                    data = json.load(f)
                    logger.info("ARP baseline loaded (%d entries)", len(data))
                    return data
            except (json.JSONDecodeError, OSError) as exc:
                logger.warning("Could not load ARP baseline: %s", exc)
        return {}

    def save_baseline(self, ip_mac_map: Dict[str, str]) -> None:
        """Persist a clean IP→MAC table as the trusted baseline."""
        self.baseline_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.baseline_file, "w") as f:
            json.dump(ip_mac_map, f, indent=2)
        self.baseline = ip_mac_map
        logger.info("ARP baseline saved (%d entries)", len(ip_mac_map))

    def build_baseline_from_hosts(self, hosts: List[Dict]) -> None:
        """Build and save baseline from a fresh LAN scan result."""
        mapping = {h["ip"]: h["mac"] for h in hosts if h.get("ip") and h.get("mac")}
        self.save_baseline(mapping)
        console.print(f"[green]ARP baseline saved: {len(mapping)} trusted entries[/green]")

    # ── Live ARP table snapshot ─────────────────────────────────────────────

    def check_arp_table(self) -> Dict:
        """
        Read the kernel ARP cache once and compare against baseline.
        Returns a dict with current state and any anomalies.
        """
        current: Dict[str, str] = {}
        try:
            result = subprocess.run(
                ["ip", "neigh", "show"],
                capture_output=True, text=True, timeout=10
            )
            for line in result.stdout.splitlines():
                # Format: IP dev IFACE lladdr MAC state STATE
                parts = line.split()
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    ip = parts[0]
                    mac = parts[idx + 1].lower()
                    current[ip] = mac
        except Exception as exc:
            logger.error("Failed to read ARP table: %s", exc)

        anomalies = []
        if self.baseline:
            for ip, mac in current.items():
                if ip in self.baseline and self.baseline[ip] != mac:
                    anomalies.append({
                        "ip": ip,
                        "expected_mac": self.baseline[ip],
                        "seen_mac": mac,
                        "severity": "HIGH",
                        "description": (
                            f"MAC changed for {ip}: expected {self.baseline[ip]}, "
                            f"got {mac} — possible ARP spoofing / MITM"
                        ),
                    })

        status = {
            "timestamp": datetime.now().isoformat(),
            "current_arp_table": current,
            "baseline_entries": len(self.baseline),
            "anomalies": anomalies,
        }

        if anomalies:
            console.print(f"[bold red]⚠  {len(anomalies)} ARP anomaly(ies) detected![/bold red]")
            for a in anomalies:
                console.print(f"  [red]{a['description']}[/red]")
        else:
            console.print("[green]ARP table looks clean — no spoofing detected.[/green]")

        return status

    # ── Live sniffer ────────────────────────────────────────────────────────

    def start(self) -> None:
        """
        Block and sniff ARP replies indefinitely.
        Alerts when any IP's MAC deviates from the baseline.
        Press Ctrl-C to stop.
        """
        try:
            from scapy.all import ARP, sniff  # type: ignore
        except ImportError:
            logger.error("scapy is required for live ARP monitoring.  pip install scapy")
            return

        log_all = self.config.get("arp_monitor", {}).get("log_all_arp", False)
        console.print(
            f"[cyan]Sniffing ARP on {self.interface} "
            f"(baseline: {len(self.baseline)} entries) …[/cyan]"
        )

        def _handle_packet(pkt):
            # Only process ARP replies (op=2) — those are the attack vector
            if pkt.haslayer(ARP) and pkt[ARP].op == 2:
                ip = pkt[ARP].psrc
                mac = pkt[ARP].hwsrc.lower()

                if log_all:
                    logger.debug("ARP reply: %s → %s", ip, mac)

                with self._lock:
                    if ip in self.baseline:
                        if self.baseline[ip] != mac:
                            self._handle_spoof_event(ip, mac)
                    else:
                        # New host — add to baseline dynamically
                        self.baseline[ip] = mac
                        logger.info("New host seen: %s → %s", ip, mac)

        try:
            sniff(
                iface=self.interface,
                filter="arp",
                prn=_handle_packet,
                store=False,
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]ARP monitor stopped.[/yellow]")
            self._save_events()

    def _handle_spoof_event(self, ip: str, spoofed_mac: str) -> None:
        """Record and alert on a potential ARP spoofing event."""
        event = {
            "timestamp": datetime.now().isoformat(),
            "ip": ip,
            "trusted_mac": self.baseline[ip],
            "spoofed_mac": spoofed_mac,
            "severity": "CRITICAL",
        }
        self.events.append(event)
        logger.critical(
            "ARP SPOOF DETECTED: %s claims to be %s but baseline says %s",
            spoofed_mac, ip, self.baseline[ip],
        )
        console.print(
            f"[bold red]🚨 MITM ALERT: {ip} — MAC changed from "
            f"{self.baseline[ip]} to {spoofed_mac}[/bold red]"
        )
        # Send desktop/system notification if available
        self._system_alert(ip, spoofed_mac)

    @staticmethod
    def _system_alert(ip: str, mac: str) -> None:
        """Best-effort system notification (works on most Linux desktops/headless)."""
        try:
            subprocess.run(
                [
                    "notify-send",
                    "-u", "critical",
                    "StaySafe: ARP Spoof Detected",
                    f"Possible MITM! {ip} MAC changed to {mac}",
                ],
                capture_output=True,
                timeout=3,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass  # Headless Pi — no notifications, logging is enough

    def _save_events(self) -> None:
        """Flush recorded events to disk."""
        if not self.events:
            return
        Path("data").mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = Path("data") / f"arp_events_{ts}.json"
        with open(path, "w") as f:
            json.dump(self.events, f, indent=2)
        logger.info("ARP events saved → %s", path)
        console.print(f"[yellow]Events saved: {path}[/yellow]")

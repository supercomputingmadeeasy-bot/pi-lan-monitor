"""
ARP Hardening — static ARP entries + kernel tweaks to defeat spoofing.

Without IPv6 and without a managed switch, the most effective defence
against ARP poisoning on IPv4 is to make ARP entries PERMANENT in the
kernel's neighbour table.  A static (permanent) entry is never overwritten
by unsolicited ARP replies — the attacker's fake packet is silently ignored.

What this module does
─────────────────────
1. Writes permanent  ip neigh  entries for every trusted host.
2. Writes a shell script  hardening/static_arp.sh  that can be called
   from rc.local / a systemd service so the entries survive reboots.
3. Applies kernel sysctl settings that reduce ARP attack surface.
4. Optionally installs the entries as a systemd one-shot service.

Requires root.  Run:  sudo python main.py harden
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

# Kernel parameters that harden IPv4 against spoofing / MITM
# Each entry: (sysctl_key, recommended_value, explanation)
_SYSCTL_HARDENING = [
    (
        "net.ipv4.conf.all.arp_ignore",
        "1",
        "Only reply to ARP requests targeting the receiving interface's own IP",
    ),
    (
        "net.ipv4.conf.all.arp_announce",
        "2",
        "Always use the best local address for ARP announcements",
    ),
    (
        "net.ipv4.conf.all.rp_filter",
        "1",
        "Reverse-path filtering — drop packets whose source route is asymmetric",
    ),
    (
        "net.ipv4.conf.default.rp_filter",
        "1",
        "Same as above for new interfaces",
    ),
    (
        "net.ipv4.conf.all.accept_redirects",
        "0",
        "Do not accept ICMP redirects (can be used for routing attacks)",
    ),
    (
        "net.ipv4.conf.all.send_redirects",
        "0",
        "Do not send ICMP redirects",
    ),
    (
        "net.ipv4.icmp_ignore_bogus_error_responses",
        "1",
        "Ignore bogus ICMP error messages",
    ),
    (
        "net.ipv4.tcp_syncookies",
        "1",
        "Enable SYN cookies — defend against SYN flood DoS",
    ),
]


class ARPHardening:
    """Apply static ARP entries and kernel hardening to prevent MITM/spoofing."""

    SCRIPT_DIR = Path("hardening")
    STATIC_ARP_SCRIPT = SCRIPT_DIR / "static_arp.sh"
    SYSTEMD_UNIT = Path("/etc/systemd/system/staysafe-arp.service")

    def __init__(self, interface: Optional[str] = "eth0", config: Optional[Dict] = None):
        self.interface = interface or "eth0"
        self.config = config or {}
        self.SCRIPT_DIR.mkdir(parents=True, exist_ok=True)

    # ── Single static ARP entry ─────────────────────────────────────────────

    def add_static_arp(self, ip: str, mac: str) -> bool:
        """
        Install a permanent ARP entry for ip→mac.
        This entry is immune to ARP reply packets — the attacker's fake
        ARP reply cannot overwrite it.
        """
        cmd = [
            "ip", "neigh", "replace",
            ip, "lladdr", mac,
            "dev", self.interface,
            "nud", "permanent",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            logger.info("Static ARP entry added: %s → %s (permanent)", ip, mac)
            console.print(f"[green]  ✓ Static ARP: {ip} → {mac} (permanent)[/green]")
            return True
        else:
            logger.error("Failed to add static ARP for %s: %s", ip, result.stderr)
            console.print(f"[red]  ✗ Failed for {ip}: {result.stderr.strip()}[/red]")
            return False

    # ── Batch hardening ─────────────────────────────────────────────────────

    def harden_network(self, hosts: List[Dict], trusted_config: List[Dict]) -> None:
        """
        Add static ARP entries for:
          - hosts that appear in the config trusted_hosts list
          - OR all currently live hosts (safe if network is already clean)
        Also apply kernel hardening settings.
        """
        console.print("[bold cyan]── ARP Hardening ───────────────────────────────[/bold cyan]")

        # Build trusted set from config
        trusted: Dict[str, str] = {}
        for t in trusted_config:
            if t.get("ip") and t.get("mac"):
                trusted[t["ip"]] = t["mac"]

        # Merge with scanned hosts that match
        for h in hosts:
            ip, mac = h.get("ip", ""), h.get("mac", "")
            if ip and mac:
                if ip in trusted or not trusted_config:
                    trusted[ip] = mac

        if not trusted:
            console.print("[yellow]No trusted hosts to harden (check config trusted_hosts)[/yellow]")
            return

        console.print(f"Adding {len(trusted)} permanent ARP entries …")
        for ip, mac in sorted(trusted.items()):
            self.add_static_arp(ip, mac)

        # Write persistent script
        self._write_startup_script(trusted)

        # Apply kernel parameters
        self._apply_sysctl()

        # Optionally create systemd unit
        self._write_systemd_unit()

        console.print(
            "\n[bold green]Hardening complete.[/bold green]\n"
            "[dim]Static entries survive until reboot unless you install the systemd service.[/dim]\n"
            f"[dim]Run  sudo bash {self.STATIC_ARP_SCRIPT}  to reapply manually.[/dim]"
        )

    # ── Startup script ──────────────────────────────────────────────────────

    def _write_startup_script(self, trusted: Dict[str, str]) -> None:
        """Write a shell script that restores all static ARP entries."""
        lines = [
            "#!/bin/bash",
            "# Auto-generated by StaySafe — do not edit manually",
            f"# Generated: {datetime.now().isoformat()}",
            f"IFACE={self.interface}",
            "",
        ]
        for ip, mac in sorted(trusted.items()):
            lines.append(
                f"ip neigh replace {ip} lladdr {mac} dev $IFACE nud permanent"
            )

        # Sysctl lines too
        lines += ["", "# Kernel hardening"]
        for key, val, _ in _SYSCTL_HARDENING:
            lines.append(f"sysctl -w {key}={val} >/dev/null 2>&1")

        script = "\n".join(lines) + "\n"
        with open(self.STATIC_ARP_SCRIPT, "w") as f:
            f.write(script)
        os.chmod(self.STATIC_ARP_SCRIPT, 0o700)
        logger.info("Startup script written: %s", self.STATIC_ARP_SCRIPT)
        console.print(f"[dim]Startup script: {self.STATIC_ARP_SCRIPT}[/dim]")

    # ── Kernel sysctl ───────────────────────────────────────────────────────

    def _apply_sysctl(self) -> None:
        """Apply kernel parameters at runtime via sysctl."""
        console.print("\n[cyan]Applying kernel hardening (sysctl) …[/cyan]")
        for key, val, explanation in _SYSCTL_HARDENING:
            result = subprocess.run(
                ["sysctl", "-w", f"{key}={val}"],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                logger.info("sysctl %s=%s", key, val)
                console.print(f"  [green]✓[/green] {key}={val}  [dim]{explanation}[/dim]")
            else:
                logger.warning("sysctl failed %s: %s", key, result.stderr.strip())

        # Make sysctl settings permanent via /etc/sysctl.d/
        sysctl_conf = Path("/etc/sysctl.d/99-staysafe.conf")
        lines = [
            "# StaySafe network hardening",
            f"# Generated: {datetime.now().isoformat()}",
        ]
        for key, val, explanation in _SYSCTL_HARDENING:
            lines.append(f"# {explanation}")
            lines.append(f"{key} = {val}")
            lines.append("")
        try:
            with open(sysctl_conf, "w") as f:
                f.write("\n".join(lines))
            logger.info("Persistent sysctl config written: %s", sysctl_conf)
            console.print(f"[dim]Persistent sysctl: {sysctl_conf}[/dim]")
        except PermissionError:
            logger.warning("Could not write %s — run as root to persist sysctl", sysctl_conf)

    # ── Systemd service ─────────────────────────────────────────────────────

    def _write_systemd_unit(self) -> None:
        """Write a systemd one-shot unit that restores ARP entries on boot."""
        unit_content = f"""[Unit]
Description=StaySafe — restore static ARP entries and kernel hardening
After=network.target
Wants=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash {self.STATIC_ARP_SCRIPT.resolve()}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
        try:
            with open(self.SYSTEMD_UNIT, "w") as f:
                f.write(unit_content)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            subprocess.run(
                ["systemctl", "enable", "staysafe-arp.service"],
                capture_output=True,
            )
            logger.info("Systemd unit installed and enabled")
            console.print("[green]Systemd service staysafe-arp.service enabled (runs at boot)[/green]")
        except PermissionError:
            logger.warning("Could not install systemd unit — run as root")
            console.print(
                f"[yellow]To install boot service manually:[/yellow]\n"
                f"  sudo cp {self.SYSTEMD_UNIT.name} /etc/systemd/system/\n"
                "  sudo systemctl daemon-reload && sudo systemctl enable staysafe-arp.service"
            )

    # ── Remove entries ──────────────────────────────────────────────────────

    def remove_static_arp(self, ip: str) -> None:
        """Remove a static ARP entry (revert to dynamic)."""
        subprocess.run(
            ["ip", "neigh", "del", ip, "dev", self.interface],
            capture_output=True,
        )
        logger.info("Static ARP removed: %s", ip)
        console.print(f"[yellow]Static ARP removed: {ip}[/yellow]")

"""
Network Topology Drawer
━━━━━━━━━━━━━━━━━━━━━━
Renders a human-readable ASCII / Rich tree of every device on the LAN,
then saves a plain-text copy to reports/.

Example output
──────────────
╔══════════════════════════════════════════════════════════════════════╗
║         NETWORK MAP  ─  192.168.1.0/24                              ║
║         Scanned: 2025-05-18 14:32:11   ─   7 devices               ║
╚══════════════════════════════════════════════════════════════════════╝

  Legend
  Icons   🔀 Router  💻 PC  🍓 Pi  📱 Phone  📺 IoT
          💡 Smart   🔊 Speaker  📷 Camera  💾 NAS  ❓ Unknown
  Status  ✓ GATEWAY  ✓ TRUSTED  ○ OK  ⚠ RISK  ⚠ CHECK  ? REVIEW

  🔀 ROUTER   192.168.1.1    aa:bb:cc:11:22:33   TP-Link          ✓ GATEWAY
  │
  ├── 💻 PC       192.168.1.10   11:22:33:44:55:66   Intel Corp.      ○ OK
  ├── 🍓 PI       192.168.1.11   dc:a6:32:xx:xx:xx   Raspberry Pi     ✓ TRUSTED
  ├── 📺 IOT      192.168.1.20   54:60:09:xx:xx:xx   Google LLC       ⚠ RISK
  ├── 📱 PHONE    192.168.1.30   a4:c3:f0:xx:xx:xx   Apple Inc.       ○ OK
  ├── 💡 IOT      192.168.1.40   00:17:88:xx:xx:xx   Philips Hue      ⚠ RISK
  └── ❓ UNKNOWN  192.168.1.99   00:00:00:xx:xx:xx   Unknown          ? REVIEW

  ⚠  Devices requiring attention
  ┌───────────────┬────────────────────┬──────────────────────┬────────┬──────────────────────┐
  │ IP            │ MAC                │ Vendor               │ Type   │ Reason               │
  ├───────────────┼────────────────────┼──────────────────────┼────────┼──────────────────────┤
  │ 192.168.1.20  │ 54:60:09:xx:xx:xx  │ Google LLC           │ 📺 IOT │ IoT may spy on LAN   │
  └───────────────┴────────────────────┴──────────────────────┴────────┴──────────────────────┘
"""

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

# ── Display helpers ──────────────────────────────────────────────────────────

_TYPE_LABEL: Dict[str, str] = {
    "router":  "ROUTER ",
    "pi":      "PI     ",
    "pc":      "PC     ",
    "vm":      "VM     ",
    "phone":   "PHONE  ",
    "tablet":  "TABLET ",
    "printer": "PRINTER",
    "storage": "STORAGE",
    "iot":     "IOT    ",
    "camera":  "CAMERA ",
    "gaming":  "GAMING ",
    "unknown": "UNKNOWN",
}

# (rich markup badge, plain-text badge)
_BADGE: Dict[str, tuple] = {
    "GATEWAY": ("[bold green]✓ GATEWAY[/bold green]", "✓ GATEWAY"),
    "TRUSTED": ("[green]✓ TRUSTED[/green]",           "✓ TRUSTED"),
    "OK":      ("[cyan]○ OK     [/cyan]",              "○ OK     "),
    "CHECK":   ("[yellow]⚠ CHECK  [/yellow]",          "⚠ CHECK  "),
    "RISK":    ("[bold yellow]⚠ RISK   [/bold yellow]","⚠ RISK   "),
    "REVIEW":  ("[bold red]? REVIEW [/bold red]",      "? REVIEW "),
}

_RISK_REASON: Dict[str, str] = {
    "iot":     "IoT — may exfiltrate data; consider VLAN isolation",
    "camera":  "Camera — stream may be unencrypted or unauthenticated",
    "storage": "Exposed storage — verify access controls",
    "unknown": "Unidentified device — confirm it belongs on your network",
    "CHECK":   "Review recommended",
}

_LEGEND_ICONS = (
    "🔀 Router  💻 PC/Mac  🍓 Pi  📱 Phone/Tablet  📺 IoT/Cast  "
    "💡 Smart-home  🔊 Speaker  📷 Camera  💾 NAS/Storage  🎮 Gaming  ❓ Unknown"
)
_LEGEND_STATUS = (
    "[bold green]✓ GATEWAY[/bold green]  "
    "[green]✓ TRUSTED[/green]  "
    "[cyan]○ OK[/cyan]  "
    "[yellow]⚠ RISK / ⚠ CHECK[/yellow]  "
    "[bold red]? REVIEW[/bold red]"
)


class TopologyDrawer:
    """Render a network topology tree and save it to a plain-text file."""

    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ── Public API ────────────────────────────────────────────────────────

    def draw(
        self,
        hosts: List[Dict],
        network: str = "",
        gateway_ip: str = "",
        ai_summary: Optional[str] = None,
        save: bool = True,
    ) -> str:
        """
        Print the full map to the terminal.
        If *save* is True, also write a plain-text copy to reports/.
        Returns the saved file path (or "" when save=False).
        """
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # ── Header ────────────────────────────────────────────────────
        console.print()
        console.print(Panel(
            f"[bold cyan]NETWORK MAP[/bold cyan]  ─  [white]{network or 'LAN'}[/white]\n"
            f"Scanned: [dim]{now}[/dim]   ─   "
            f"[bold]{len(hosts)}[/bold] device(s) discovered",
            box=box.DOUBLE_EDGE,
            style="cyan",
            width=74,
        ))
        console.print()

        # ── Legend ─────────────────────────────────────────────────────
        legend = Table(box=None, show_header=False, padding=(0, 1))
        legend.add_column(style="bold dim", min_width=8)
        legend.add_column()
        legend.add_row("Icons  ", _LEGEND_ICONS)
        legend.add_row("Status ", _LEGEND_STATUS)
        console.print(legend)
        console.print()

        # ── Tree ───────────────────────────────────────────────────────
        gateway = next((h for h in hosts if h.get("is_gateway")), None)
        others  = [h for h in hosts if not h.get("is_gateway")]

        if gateway:
            self._print_row(gateway, prefix="  ", is_gateway=True)
            console.print("  │")
        else:
            console.print("  [yellow](Gateway not identified — set gateway_ip in config.yaml)[/yellow]")

        for idx, host in enumerate(others):
            is_last = idx == len(others) - 1
            branch  = "└──" if is_last else "├──"
            self._print_row(host, prefix=f"  {branch} ", is_gateway=False)

        console.print()

        # ── Stats bar ─────────────────────────────────────────────────
        self._print_stats(hosts)
        console.print()

        # ── Risk table ─────────────────────────────────────────────────
        risky = [
            h for h in hosts
            if h.get("risk", "OK") in ("RISK", "REVIEW", "CHECK")
        ]
        if risky:
            self._print_risk_table(risky)
            console.print()

        # ── AI panel ──────────────────────────────────────────────────
        if ai_summary:
            console.print(Panel(
                ai_summary,
                title="[bold cyan]AI Security Analysis[/bold cyan]",
                box=box.ROUNDED,
                style="cyan",
                width=74,
            ))
            console.print()

        # ── Save plain-text ───────────────────────────────────────────
        if save:
            ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = self.output_dir / f"topology_{ts}.txt"
            path.write_text(
                self._plain_text(hosts, network, now, ai_summary),
                encoding="utf-8",
            )
            console.print(f"[dim]Map saved → {path}[/dim]")
            return str(path)

        return ""

    # ── Row printer ───────────────────────────────────────────────────

    def _print_row(self, host: Dict, prefix: str, is_gateway: bool) -> None:
        icon   = host.get("device_icon", "❓")
        dtype  = host.get("device_type", "unknown")
        risk   = host.get("risk", "REVIEW")
        if is_gateway:
            risk = "GATEWAY"
        elif dtype == "pi":
            risk = "TRUSTED"

        ip     = host["ip"].ljust(16)
        mac    = (host.get("mac") or "─" * 17).ljust(18)
        vendor = (host.get("vendor") or "")[:22].ljust(22)
        name   = _best_name(host)[:18].ljust(18)
        label  = _TYPE_LABEL.get(dtype, "UNKNOWN")
        rich_badge, _ = _BADGE.get(risk, _BADGE["REVIEW"])

        console.print(
            f"{prefix}{icon} [bold]{label}[/bold]  "
            f"[cyan]{ip}[/cyan]  [dim]{mac}[/dim]  "
            f"{vendor}  [italic]{name}[/italic]  {rich_badge}"
        )

    # ── Stats bar ─────────────────────────────────────────────────────

    def _print_stats(self, hosts: List[Dict]) -> None:
        from collections import Counter
        counts = Counter(h.get("device_type", "unknown") for h in hosts)
        parts  = []
        for dtype, icon in [
            ("router", "🔀"), ("pc", "💻"), ("pi", "🍓"), ("phone", "📱"),
            ("tablet", "📱"), ("iot", "📺"), ("camera", "📷"), ("storage", "💾"),
            ("gaming", "🎮"), ("printer", "🖨️"), ("vm", "🖥️"), ("unknown", "❓"),
        ]:
            if counts[dtype]:
                parts.append(f"{icon} {counts[dtype]}")
        console.print("  " + "   ".join(parts))

    # ── Risk table ────────────────────────────────────────────────────

    def _print_risk_table(self, risky: List[Dict]) -> None:
        console.print("[bold yellow]⚠  Devices requiring attention:[/bold yellow]")
        t = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold yellow")
        t.add_column("IP",           style="cyan",       min_width=15)
        t.add_column("MAC",          style="dim",        min_width=18)
        t.add_column("Vendor",                           min_width=20)
        t.add_column("Type",         style="bold",       min_width=12)
        t.add_column("Reason",       style="yellow")
        for h in risky:
            dtype  = h.get("device_type", "unknown")
            risk   = h.get("risk", "REVIEW")
            reason = _RISK_REASON.get(dtype, _RISK_REASON.get(risk, "Review recommended"))
            rich_badge, _ = _BADGE.get(risk, _BADGE["REVIEW"])
            t.add_row(
                h["ip"],
                h.get("mac") or "─" * 17,
                (h.get("vendor") or "")[:22],
                f"{h.get('device_icon','❓')} {dtype.upper()}",
                reason,
            )
        console.print(t)

    # ── Plain-text renderer ───────────────────────────────────────────

    def _plain_text(
        self,
        hosts: List[Dict],
        network: str,
        timestamp: str,
        ai_summary: Optional[str],
    ) -> str:
        W  = 100
        HR = "─" * W
        lines = [
            "=" * W,
            f"  NETWORK MAP  -  {network or 'LAN'}",
            f"  Scanned: {timestamp}   -   {len(hosts)} device(s)",
            "=" * W,
            "",
            "  Icon   Type     IP               MAC                Vendor                 Name               Status",
            "  " + HR,
        ]

        gateway = next((h for h in hosts if h.get("is_gateway")), None)
        others  = [h for h in hosts if not h.get("is_gateway")]
        ordered = ([gateway] if gateway else []) + others

        for idx, host in enumerate(ordered):
            is_gw   = host.get("is_gateway", False)
            is_last = not is_gw and idx == len(ordered) - 1
            dtype   = host.get("device_type", "unknown")
            risk    = "GATEWAY" if is_gw else ("TRUSTED" if dtype == "pi" else host.get("risk", "REVIEW"))
            icon    = host.get("device_icon", "?")
            ip      = host["ip"].ljust(16)
            mac     = (host.get("mac") or "─" * 17).ljust(18)
            vendor  = (host.get("vendor") or "")[:22].ljust(22)
            name    = _best_name(host)[:17].ljust(17)
            label   = _TYPE_LABEL.get(dtype, "UNKNOWN")
            _, badge = _BADGE.get(risk, _BADGE["REVIEW"])

            if is_gw:
                pre = "  [GW]"
            elif is_last:
                pre = "   └──"
            else:
                pre = "   ├──"

            lines.append(
                f"{pre} {icon}  {label}  {ip}  {mac}  {vendor}  {name}  {badge}"
            )

        # Stats
        from collections import Counter
        counts = Counter(h.get("device_type", "unknown") for h in hosts)
        lines += ["", HR, "  Device counts:"]
        for dtype, cnt in counts.most_common():
            lines.append(f"    {dtype.upper():10} : {cnt}")

        # Risk summary
        risky = [h for h in hosts if h.get("risk", "OK") in ("RISK", "REVIEW", "CHECK")]
        if risky:
            lines += ["", HR, "  Devices requiring attention:"]
            for h in risky:
                dtype  = h.get("device_type", "unknown")
                risk   = h.get("risk", "REVIEW")
                reason = _RISK_REASON.get(dtype, "Review recommended")
                lines.append(
                    f"    {h['ip']:<16}  {(h.get('mac') or ''):<18}  "
                    f"{dtype.upper():<10}  {reason}"
                )

        # AI section
        if ai_summary:
            lines += ["", "=" * W, "  AI SECURITY ANALYSIS", "=" * W, "", ai_summary]

        lines += [
            "",
            "=" * W,
            "  Report by StaySafe — authorized use only.",
            "=" * W,
        ]
        return "\n".join(lines)


# ── Helper ────────────────────────────────────────────────────────────────────

def _best_name(host: Dict) -> str:
    """Return the most human-friendly name available for this host."""
    for key in ("hostname", "netbios_name", "mdns_name", "upnp_name"):
        v = host.get(key)
        if v:
            return v
    return ""

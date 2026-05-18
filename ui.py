#!/usr/bin/env python3
"""
StaySafe — Interactive Terminal UI
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Every action shown here can also be run directly from the CLI.
The equivalent command is displayed next to each menu item.

Usage:
  sudo python ui.py
  sudo python ui.py --config /path/to/config.yaml
"""

import argparse
import logging
import os
import sys
import types
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml
from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

# ── bootstrap so we can import main's helpers without running main() ─────────
sys.path.insert(0, str(Path(__file__).parent))

console = Console()

_BANNER = """\
[bold cyan]StaySafe[/bold cyan] [dim]—[/dim] [white]LAN Security Monitor[/white]
[dim]Authorized use only — your own networks only[/dim]"""

_CLI = "sudo python main.py"


# ─────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _load_config(config_path: str) -> dict:
    if not os.path.exists(config_path):
        console.print(
            f"[red]Config not found: {config_path}[/red]\n"
            "[yellow]Copy config.yaml.example → config.yaml and fill in your details.[/yellow]"
        )
        sys.exit(1)
    with open(config_path) as f:
        return yaml.safe_load(f) or {}


def _setup_logging(log_dir: str) -> None:
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_file = Path(log_dir) / f"staysafe_{datetime.now().strftime('%Y%m%d')}.log"
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.FileHandler(log_file)],
    )


def _cli_hint(cmd: str) -> str:
    """Return a dim right-aligned CLI hint string."""
    return f"[dim]{_CLI} {cmd}[/dim]"


def _press_enter() -> None:
    console.print()
    Prompt.ask("[dim]Press Enter to return to menu[/dim]", default="")


def _make_args(**kwargs) -> types.SimpleNamespace:
    """Build a minimal args namespace to pass to main.py command handlers."""
    defaults = dict(
        interface=None, network=None, mac=None, ip=None,
        output="reports", ai=False, chromecast=False, verbose=False,
        config="config.yaml",
    )
    defaults.update(kwargs)
    return types.SimpleNamespace(**defaults)


# ─────────────────────────────────────────────────────────────────────────────
#  Status bar (shows current config)
# ─────────────────────────────────────────────────────────────────────────────

def _status_bar(config: dict) -> None:
    net   = config.get("network", "[red]not set[/red]")
    iface = config.get("interface", "[red]not set[/red]")
    gw    = config.get("gateway_ip", "[dim]─[/dim]")
    token = "✓ set" if (config.get("github_token") or os.environ.get("GITHUB_TOKEN")) else "[yellow]not set[/yellow]"

    t = Table(box=None, show_header=False, padding=(0, 2))
    t.add_column(style="dim")
    t.add_column()
    t.add_column(style="dim")
    t.add_column()
    t.add_column(style="dim")
    t.add_column()
    t.add_column(style="dim")
    t.add_column()
    t.add_row(
        "Network", f"[cyan]{net}[/cyan]",
        "Interface", f"[cyan]{iface}[/cyan]",
        "Gateway", f"[cyan]{gw}[/cyan]",
        "AI token", token,
    )
    console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
#  Main menu
# ─────────────────────────────────────────────────────────────────────────────

def _draw_menu(config: dict) -> None:
    console.clear()
    console.print(Panel(_BANNER, box=box.DOUBLE_EDGE, style="cyan", width=74))
    _status_bar(config)
    console.print()

    t = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold cyan",
        width=74,
        padding=(0, 1),
    )
    t.add_column("#",        style="bold cyan",  width=3)
    t.add_column("Action",   style="bold white", min_width=28)
    t.add_column("Description",                  min_width=26)
    t.add_column("CLI equivalent",  style="dim", min_width=36)

    rows = [
        ("1", "Discover  [bold green]★ recommended[/bold green]",
         "Full auto-discovery + topology map",
         f"{_CLI} discover"),
        ("2", "Scan",
         "ARP sweep — list all devices",
         f"{_CLI} scan"),
        ("3", "Monitor",
         "Live ARP/MITM attack detection",
         f"{_CLI} monitor"),
        ("4", "Audit",
         "Deep port + vulnerability scan",
         f"{_CLI} audit"),
        ("5", "Block",
         "Isolate a suspicious device",
         f"{_CLI} block --chromecast"),
        ("6", "Harden",
         "Static ARP + kernel hardening",
         f"{_CLI} harden"),
        ("7", "Report  + AI",
         "Full report with AI analysis",
         f"{_CLI} report --ai"),
        ("8", "Settings",
         "View / reload config",
         "nano config.yaml"),
        ("q", "Quit", "", ""),
    ]
    for num, action, desc, cli in rows:
        t.add_row(num, action, desc, f"[dim]{cli}[/dim]")

    console.print(t)
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
#  Per-action screens
# ─────────────────────────────────────────────────────────────────────────────

def _section(title: str, cli_cmd: str) -> None:
    """Print a section header with the CLI hint."""
    console.print()
    console.print(Rule(f"[bold cyan]{title}[/bold cyan]", style="cyan"))
    console.print(f"  CLI equivalent: [bold yellow]{_CLI} {cli_cmd}[/bold yellow]")
    console.print()


def _ask_network(config: dict) -> str:
    default = config.get("network", "192.168.1.0/24")
    return Prompt.ask("  Network CIDR", default=default)


def _ask_interface(config: dict) -> str:
    default = config.get("interface", "eth0")
    return Prompt.ask("  Interface", default=default)


def _ask_ai(config: dict) -> bool:
    has_token = bool(
        config.get("github_token") or os.environ.get("GITHUB_TOKEN")
    )
    if not has_token:
        console.print("  [yellow]No GitHub token configured — AI analysis unavailable.[/yellow]")
        console.print("  [dim]Set GITHUB_TOKEN env var or add github_token to config.yaml[/dim]")
        return False
    return Confirm.ask("  Include AI analysis?", default=True)


# ── Action 1: Discover ────────────────────────────────────────────────────────

def action_discover(config: dict) -> None:
    cli_flags = "discover [--network CIDR] [--interface IF] [--ai]"
    _section("Discover — Full Automated Network Discovery", cli_flags)

    console.print(
        "  Runs five discovery methods in sequence:\n"
        "  [dim]ARP sweep → ICMP ping → mDNS/Bonjour → SSDP/UPnP → NetBIOS[/dim]\n"
        "  Then classifies every device and renders a topology map.\n"
    )

    network   = _ask_network(config)
    interface = _ask_interface(config)
    use_ai    = _ask_ai(config)

    flags = f"discover --network {network} --interface {interface}"
    if use_ai:
        flags += " --ai"
    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} {flags}\n")

    from main import cmd_discover
    cmd_discover(_make_args(network=network, interface=interface, ai=use_ai), config)
    _press_enter()


# ── Action 2: Scan ────────────────────────────────────────────────────────────

def action_scan(config: dict) -> None:
    _section("Scan — ARP Discovery", "scan [--network CIDR] [--interface IF]")

    console.print("  ARP-ping sweeps the subnet and lists every live host.\n")

    network   = _ask_network(config)
    interface = _ask_interface(config)

    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} scan --network {network} --interface {interface}\n")

    from main import cmd_scan
    cmd_scan(_make_args(network=network, interface=interface), config)
    _press_enter()


# ── Action 3: Monitor ─────────────────────────────────────────────────────────

def action_monitor(config: dict) -> None:
    _section("Monitor — Live ARP / MITM Detection", "monitor [--interface IF]")

    console.print(
        "  Continuously sniffs ARP traffic and alerts on MAC changes.\n"
        "  [dim]Press Ctrl+C inside the monitor to stop it.[/dim]\n"
    )

    interface = _ask_interface(config)

    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} monitor --interface {interface}\n")

    from main import cmd_monitor
    try:
        cmd_monitor(_make_args(interface=interface), config)
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitor stopped.[/yellow]")
    _press_enter()


# ── Action 4: Audit ───────────────────────────────────────────────────────────

def action_audit(config: dict) -> None:
    _section("Audit — Deep Port + Vulnerability Scan", "audit [--network CIDR] [--interface IF]")

    console.print(
        "  Runs nmap service detection and OS fingerprinting on every host.\n"
        "  [dim]This may take several minutes for a large subnet.[/dim]\n"
    )

    network   = _ask_network(config)
    interface = _ask_interface(config)

    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} audit --network {network} --interface {interface}\n")

    from main import cmd_audit
    cmd_audit(_make_args(network=network, interface=interface), config)
    _press_enter()


# ── Action 5: Block ───────────────────────────────────────────────────────────

def action_block(config: dict) -> None:
    _section("Block — Isolate a Device", "block [--chromecast] [--ip IP --mac MAC]")

    console.print(
        "  Adds iptables DROP rules to cut off a device from the network.\n"
    )

    mode = Prompt.ask(
        "  Block mode",
        choices=["chromecast", "manual"],
        default="chromecast",
    )

    if mode == "chromecast":
        cli = "block --chromecast"
        console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} {cli}\n")
        from main import cmd_block
        cmd_block(_make_args(chromecast=True, network=config.get("network"),
                             interface=config.get("interface")), config)
    else:
        ip  = Prompt.ask("  Device IP to block")
        mac = Prompt.ask("  Device MAC to block")
        cli = f"block --ip {ip} --mac {mac}"
        console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} {cli}\n")
        from main import cmd_block
        cmd_block(_make_args(ip=ip, mac=mac), config)

    _press_enter()


# ── Action 6: Harden ──────────────────────────────────────────────────────────

def action_harden(config: dict) -> None:
    _section("Harden — Static ARP + Kernel Tweaks", "harden")

    console.print(
        "  Writes permanent ARP entries for trusted hosts so spoofed ARP\n"
        "  replies are silently ignored by the kernel.\n"
        "  Also applies sysctl hardening (rp_filter, arp_ignore, …).\n"
    )

    if not Confirm.ask("  Proceed with ARP hardening?", default=True):
        return

    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} harden\n")

    from main import cmd_harden
    cmd_harden(_make_args(network=config.get("network"),
                          interface=config.get("interface")), config)
    _press_enter()


# ── Action 7: Report ──────────────────────────────────────────────────────────

def action_report(config: dict) -> None:
    _section("Report — Full Security Assessment + AI", "report [--ai]")

    console.print(
        "  Runs scan + audit + ARP check, then generates a Markdown report.\n"
        "  With AI enabled, GitHub Models provides expert remediation advice.\n"
    )

    network   = _ask_network(config)
    interface = _ask_interface(config)
    use_ai    = _ask_ai(config)

    flags = f"report --network {network} --interface {interface}"
    if use_ai:
        flags += " --ai"
    console.print(f"\n  [bold yellow]Running:[/bold yellow] {_CLI} {flags}\n")

    from main import cmd_report
    cmd_report(_make_args(network=network, interface=interface, ai=use_ai), config)
    _press_enter()


# ── Action 8: Settings ────────────────────────────────────────────────────────

def action_settings(config: dict, config_path: str) -> dict:
    _section("Settings — Current Configuration", "—  edit config.yaml directly")

    # Show config as a table
    t = Table(box=box.SIMPLE_HEAD, show_header=True,
              header_style="bold cyan", width=74)
    t.add_column("Key",   style="cyan", min_width=20)
    t.add_column("Value", min_width=40)

    def _flat(d: dict, prefix: str = "") -> list:
        rows = []
        for k, v in d.items():
            key = f"{prefix}{k}" if not prefix else f"{prefix}.{k}"
            if isinstance(v, dict):
                rows += _flat(v, key)
            elif isinstance(v, list):
                rows.append((key, ", ".join(str(i) for i in v) or "[dim]─[/dim]"))
            else:
                rows.append((key, str(v) if v else "[dim]─[/dim]"))
        return rows

    for key, val in _flat(config):
        # Mask any token value
        if "token" in key.lower() and val and val != "[dim]─[/dim]":
            val = val[:6] + "…" + val[-4:]
        t.add_row(key, val)

    console.print(t)
    console.print(f"\n  [dim]Edit:  nano config.yaml   or   vi config.yaml[/dim]")

    if Confirm.ask("\n  Reload config from disk now?", default=False):
        config = _load_config(config_path)
        console.print("[green]Config reloaded.[/green]")

    _press_enter()
    return config


# ─────────────────────────────────────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────────────────────────────────────

def run(config_path: str) -> None:
    config = _load_config(config_path)
    _setup_logging(config.get("log_dir", "logs"))

    while True:
        _draw_menu(config)
        choice = Prompt.ask(
            "  [bold cyan]Enter choice[/bold cyan]",
            choices=["1","2","3","4","5","6","7","8","q"],
            show_choices=False,
        )

        if choice == "q":
            console.print("\n[dim]Goodbye.[/dim]\n")
            break
        elif choice == "1":
            action_discover(config)
        elif choice == "2":
            action_scan(config)
        elif choice == "3":
            action_monitor(config)
        elif choice == "4":
            action_audit(config)
        elif choice == "5":
            action_block(config)
        elif choice == "6":
            action_harden(config)
        elif choice == "7":
            action_report(config)
        elif choice == "8":
            config = action_settings(config, config_path)


# ─────────────────────────────────────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    p = argparse.ArgumentParser(
        description="StaySafe — Interactive Terminal UI",
        epilog="All actions are also available as CLI commands via main.py",
    )
    p.add_argument(
        "--config", "-c",
        default="config.yaml",
        help="Config file path (default: config.yaml)",
    )
    args = p.parse_args()

    if os.geteuid() != 0:
        console.print(
            "[bold red]StaySafe requires root privileges.[/bold red]\n"
            "[yellow]Re-run with:  sudo python ui.py[/yellow]"
        )
        sys.exit(1)

    run(args.config)


if __name__ == "__main__":
    main()
